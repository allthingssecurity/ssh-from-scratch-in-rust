//! Ed25519 (RFC 8032, section 5.1), from scratch: signatures on the
//! twisted Edwards curve -x^2 + y^2 = 1 + d*x^2*y^2, on the same clock
//! of p = 2^255 - 19 hours as X25519 (chapter 3), so the field
//! arithmetic is x25519.rs's `Fe`, used as it is.
//!
//! Checking and signing share the curve, the encoding, SHA-512 and the
//! arithmetic mod L; signing adds about fifteen lines. conch checks a
//! server's signature (chapter 4), and Nikhil's man in the middle signs
//! with his own key in the same chapter, so both are built here.
//! Learning code: not audited, never for real secrets.

use crate::sha512::Sha512;
use crate::x25519::{Fe, clamp};
use std::fmt;
use std::sync::OnceLock;

/// Bytes in a seed (the private key), a public key, and a signature.
pub const LEN: usize = 32;
pub const SIG_LEN: usize = 64;

// ---- Numbers on the clock of p (x25519.rs's Fe) ----

fn small(n: u64) -> Fe {
    Fe::ONE * n
}

fn same(a: Fe, b: Fe) -> bool {
    a.to_bytes() == b.to_bytes()
}

fn is_odd(a: Fe) -> bool {
    a.to_bytes()[0] & 1 == 1
}

/// a^e, with e as 32 bytes, little-endian: square and multiply.
fn pow(a: Fe, e: &[u8; 32]) -> Fe {
    let mut r = Fe::ONE;
    for i in (0..256).rev() {
        r = r.square();
        if (e[i / 8] >> (i % 8)) & 1 == 1 {
            r = r * a;
        }
    }
    r
}

/// p = 2^255 - 19 plus or minus a small number, little-endian.
fn p_plus(delta: i32) -> [u8; 32] {
    let mut p = [0xff; 32];
    p[31] = 0x7f;
    p[0] = (0xed_i32 + delta) as u8; // 0xed + delta stays in one byte
    p
}

/// (p - 5) / 8 and (p - 1) / 4, the two powers the curve needs.
fn shift_right(mut n: [u8; 32], bits: u32) -> [u8; 32] {
    for _ in 0..bits {
        for i in 0..32 {
            let next = if i < 31 { n[i + 1] & 1 } else { 0 };
            n[i] = (n[i] >> 1) | (next << 7);
        }
    }
    n
}

/// RFC 8032 5.1: d = -121665 / 121666, the curve's one constant,
/// worked out once and kept.
fn d() -> Fe {
    static D: OnceLock<Fe> = OnceLock::new();
    *D.get_or_init(|| Fe::ZERO - small(121665) * small(121666).invert())
}

/// RFC 8032 5.1: a square root of -1, which is 2^((p-1)/4).
fn sqrt_m1() -> Fe {
    pow(small(2), &shift_right(p_plus(-1), 2))
}

// ---- Points ----

/// A point in extended coordinates (RFC 8032 5.1.4): x = X/Z, y = Y/Z,
/// and T = X*Y/Z, kept so that adding needs no division.
#[derive(Clone, Copy)]
pub struct Point {
    x: Fe,
    y: Fe,
    z: Fe,
    t: Fe,
}

impl Point {
    /// The neutral point (0, 1): adding it changes nothing.
    fn zero() -> Point {
        Point {
            x: Fe::ZERO,
            y: Fe::ONE,
            z: Fe::ONE,
            t: Fe::ZERO,
        }
    }

    /// RFC 8032 5.1.4: one formula adds any two points, a point to
    /// itself included.
    fn add(self, q: Point) -> Point {
        let a = (self.y - self.x) * (q.y - q.x);
        let b = (self.y + self.x) * (q.y + q.x);
        let c = self.t * d() * 2 * q.t;
        let dd = self.z * q.z * 2;
        let (e, f, g, h) = (b - a, dd - c, dd + c, b + a);
        Point {
            x: e * f,
            y: g * h,
            t: e * h,
            z: f * g,
        }
    }

    fn neg(self) -> Point {
        Point {
            x: Fe::ZERO - self.x,
            t: Fe::ZERO - self.t,
            ..self
        }
    }

    /// n times this point, n as 32 bytes little-endian: double, and add
    /// where n has a 1 bit. Every step does both and keeps one, so the
    /// time taken does not depend on the bits of a secret n.
    pub fn times(self, n: &[u8; 32]) -> Point {
        let mut q = Point::zero();
        for i in (0..256).rev() {
            q = q.add(q);
            let added = q.add(self);
            let bit = ((n[i / 8] >> (i % 8)) & 1) as u64;
            q = Point {
                x: added.x * bit + q.x * (1 - bit),
                y: added.y * bit + q.y * (1 - bit),
                z: added.z * bit + q.z * (1 - bit),
                t: added.t * bit + q.t * (1 - bit),
            };
        }
        q
    }

    /// RFC 8032 5.1.2: 32 bytes, y little-endian, and in the top bit
    /// (bit 255, which y never needs) whether x is odd.
    pub fn encode(self) -> [u8; 32] {
        let zinv = self.z.invert();
        let (x, y) = (self.x * zinv, self.y * zinv);
        let mut out = y.to_bytes();
        out[31] |= (is_odd(x) as u8) << 7;
        out
    }

    /// RFC 8032 5.1.3: y from the 32 bytes, then x from the curve's
    /// equation, x^2 = (y^2 - 1) / (d*y^2 + 1), and the top bit picks
    /// which of the two square roots.
    pub fn decode(bytes: &[u8; 32]) -> Option<Point> {
        let x_odd = bytes[31] >> 7 == 1;
        let mut yb = *bytes;
        yb[31] &= 0x7f;
        let y = Fe::from_bytes(&yb);
        if y.to_bytes() != yb {
            return None; // y was p or more: not a number on the clock
        }
        let yy = y.square();
        let (u, v) = (yy - Fe::ONE, d() * yy + Fe::ONE);
        // x = u * v^3 * (u * v^7)^((p-5)/8), one square-root candidate
        let v3 = v.square() * v;
        let mut x = u * v3 * pow(u * v3 * v3 * v, &shift_right(p_plus(-5), 3));
        let vxx = v * x.square();
        if same(vxx, Fe::ZERO - u) {
            x = x * sqrt_m1(); // the other candidate
        } else if !same(vxx, u) {
            return None; // no square root: not on the curve
        }
        if same(x, Fe::ZERO) && x_odd {
            return None;
        }
        if is_odd(x) != x_odd {
            x = Fe::ZERO - x;
        }
        Some(Point {
            x,
            y,
            z: Fe::ONE,
            t: x * y,
        })
    }

    /// RFC 8032 5.1: the base point B, the one with y = 4/5 and an even
    /// x. Everyone starts from it.
    pub fn base() -> Point {
        let mut y = (small(4) * small(5).invert()).to_bytes();
        y[31] &= 0x7f;
        Point::decode(&y).expect("4/5 is on the curve")
    }
}

// ---- Numbers mod L, the number of points the base point visits ----

/// L = 2^252 + 27742317777372353535851937790883648493 (RFC 8032 5.1),
/// as four 64-bit digits, little-endian.
const L: [u64; 4] = [
    0x5812631a5cf5d3ed,
    0x14def9dea2f79cd6,
    0x0000000000000000,
    0x1000000000000000,
];

fn at_least_l(r: &[u64; 4]) -> bool {
    for i in (0..4).rev() {
        if r[i] != L[i] {
            return r[i] > L[i];
        }
    }
    true
}

fn minus_l(r: &mut [u64; 4]) {
    let mut borrow = 0u64;
    for i in 0..4 {
        let (a, b1) = r[i].overflowing_sub(L[i]);
        let (a, b2) = a.overflowing_sub(borrow);
        r[i] = a;
        borrow = (b1 || b2) as u64;
    }
}

/// The remainder after dividing a big number (bytes, little-endian) by
/// L, the way school division keeps only the remainder: bring down one
/// bit at a time, and take L away whenever the remainder reaches it.
fn mod_l(n: &[u8]) -> [u8; 32] {
    let mut r = [0u64; 4];
    for i in (0..n.len() * 8).rev() {
        let bit = ((n[i / 8] >> (i % 8)) & 1) as u64;
        // r = 2r + bit; r < L < 2^253, so this fits in 256 bits
        for j in (1..4).rev() {
            r[j] = (r[j] << 1) | (r[j - 1] >> 63);
        }
        r[0] = (r[0] << 1) | bit;
        if at_least_l(&r) {
            minus_l(&mut r);
        }
    }
    let mut out = [0u8; 32];
    for (i, digit) in r.iter().enumerate() {
        out[i * 8..i * 8 + 8].copy_from_slice(&digit.to_le_bytes());
    }
    out
}

/// (a * b + c) mod L, all little-endian.
fn mul_add_mod_l(a: &[u8; 32], b: &[u8; 32], c: &[u8; 32]) -> [u8; 32] {
    // schoolbook, byte by byte, into 64 bytes: a*b + c < 2^510
    let mut t = [0u32; 64];
    for i in 0..32 {
        for j in 0..32 {
            t[i + j] += a[i] as u32 * b[j] as u32;
        }
        t[i] += c[i] as u32;
    }
    let mut out = [0u8; 64];
    let mut carry = 0u32;
    for i in 0..64 {
        let v = t[i] + carry;
        out[i] = v as u8;
        carry = v >> 8;
    }
    mod_l(&out)
}

fn below_l(s: &[u8; 32]) -> bool {
    let mut r = [0u64; 4];
    for (i, digit) in r.iter_mut().enumerate() {
        *digit = u64::from_le_bytes(s[i * 8..i * 8 + 8].try_into().unwrap());
    }
    !at_least_l(&r)
}

/// SHA-512 of the pieces, one after another, reduced mod L.
fn hash_mod_l(pieces: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha512::new();
    for p in pieces {
        h.update(p);
    }
    mod_l(&h.finish())
}

// ---- Keys, signing and checking ----

/// A private key: the 32-byte seed, and what RFC 8032 5.1.5 makes from
/// it with SHA-512: the secret number a, the 32-byte prefix that
/// signing hashes with each message, and the public key A = [a]B.
#[derive(Clone)]
pub struct SigningKey {
    a: [u8; 32],
    prefix: [u8; 32],
    public: [u8; 32],
}

impl SigningKey {
    /// RFC 8032 5.1.5: hash the seed; the first half, clamped as in
    /// X25519, is a; the second half is the prefix.
    pub fn from_seed(seed: &[u8; LEN]) -> SigningKey {
        let mut h = Sha512::new();
        h.update(seed);
        let h = h.finish();
        let a = clamp(h[..32].try_into().unwrap());
        let prefix = h[32..].try_into().unwrap();
        let public = Point::base().times(&a).encode();
        SigningKey { a, prefix, public }
    }

    pub fn public(&self) -> [u8; LEN] {
        self.public
    }

    /// RFC 8032 5.1.6: R = [r]B with r from the prefix and the message,
    /// k = SHA-512(R || A || M) mod L, S = (r + k*a) mod L.
    pub fn sign(&self, msg: &[u8]) -> [u8; SIG_LEN] {
        let r = hash_mod_l(&[&self.prefix, msg]);
        let big_r = Point::base().times(&r).encode();
        let k = hash_mod_l(&[&big_r, &self.public, msg]);
        let s = mul_add_mod_l(&k, &self.a, &r);
        let mut sig = [0u8; SIG_LEN];
        sig[..32].copy_from_slice(&big_r);
        sig[32..].copy_from_slice(&s);
        sig
    }
}

/// Why a signature was refused.
#[derive(Debug, PartialEq, Eq)]
pub struct BadSignature(pub &'static str);

impl fmt::Display for BadSignature {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for BadSignature {}

/// RFC 8032 5.1.7: the signature (R, S) on `msg` is good for the public
/// key A when [S]B = R + [k]A, k = SHA-512(R || A || M) mod L. conch
/// works out [S]B - [k]A and compares its 32 bytes with R's (RFC 8032
/// allows this form in place of the one multiplied by 8).
pub fn verify(
    public: &[u8; LEN],
    msg: &[u8],
    sig: &[u8; SIG_LEN],
) -> Result<(), BadSignature> {
    let (big_r, s): (&[u8; 32], &[u8; 32]) =
        (sig[..32].try_into().unwrap(), sig[32..].try_into().unwrap());
    if !below_l(s) {
        return Err(BadSignature("S is L or more (RFC 8032 5.1.7)"));
    }
    let a = Point::decode(public)
        .ok_or(BadSignature("the public key is not a point on the curve"))?;
    let k = hash_mod_l(&[big_r, public, msg]);
    let check = Point::base().times(s).add(a.times(&k).neg());
    if check.encode() == *big_r {
        Ok(())
    } else {
        Err(BadSignature("[S]B - [k]A is not R: the signature is wrong"))
    }
}

#[cfg(test)]
#[path = "ed25519_vectors.rs"]
mod vectors;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::hex;

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    fn hx(b: &[u8]) -> String {
        hex(b).replace(' ', "")
    }

    /// RFC 8032 7.1: for each of the five, the public key from the seed,
    /// the signature from the seed and the message, and the check.
    #[test]
    fn rfc8032_vectors() {
        for (name, sk, pk, msg, sig) in vectors::RFC8032 {
            let key = SigningKey::from_seed(&unhex(sk).try_into().unwrap());
            assert_eq!(hx(&key.public()), pk, "{name}: public key");
            let m = unhex(msg);
            let s = key.sign(&m);
            assert_eq!(hx(&s), sig, "{name}: signature");
            let pk: [u8; 32] = unhex(pk).try_into().unwrap();
            assert_eq!(verify(&pk, &m, &s), Ok(()), "{name}: check");
        }
    }

    /// One flipped bit anywhere, in the message, R, S or the key, and
    /// the check fails.
    #[test]
    fn one_bit_changed() {
        let (_, _, pk, msg, sig) = vectors::RFC8032[2]; // TEST 3
        let pk: [u8; 32] = unhex(pk).try_into().unwrap();
        let m = unhex(msg);
        let sig: [u8; 64] = unhex(sig).try_into().unwrap();
        let mut m2 = m.clone();
        m2[0] ^= 1;
        assert!(verify(&pk, &m2, &sig).is_err());
        for i in [0, 31, 32, 63] {
            let mut s2 = sig;
            s2[i] ^= 1;
            assert!(verify(&pk, &m, &s2).is_err(), "byte {i}");
        }
        let mut pk2 = pk;
        pk2[0] ^= 1;
        assert!(verify(&pk2, &m, &sig).is_err());
    }

    /// S + L would pass the curve check (L times B is the neutral
    /// point), so RFC 8032 refuses any S that is L or more.
    #[test]
    fn s_plus_l_refused() {
        let (_, _, pk, msg, sig) = vectors::RFC8032[0];
        let pk: [u8; 32] = unhex(pk).try_into().unwrap();
        let mut sig: [u8; 64] = unhex(sig).try_into().unwrap();
        let mut s = [0u64; 4];
        for (i, d) in s.iter_mut().enumerate() {
            *d = u64::from_le_bytes(
                sig[32 + i * 8..40 + i * 8].try_into().unwrap(),
            );
        }
        let mut carry = 0u128;
        for i in 0..4 {
            let v = s[i] as u128 + L[i] as u128 + carry;
            s[i] = v as u64;
            carry = v >> 64;
        }
        for (i, d) in s.iter().enumerate() {
            sig[32 + i * 8..40 + i * 8].copy_from_slice(&d.to_le_bytes());
        }
        assert_eq!(
            verify(&pk, &unhex(msg), &sig),
            Err(BadSignature("S is L or more (RFC 8032 5.1.7)"))
        );
    }

    /// The base point's y is 4/5: 46316835694926478169428394003475163141
    /// 307993866256225615783033603165251855960 (RFC 8032 5.1).
    #[test]
    fn base_point() {
        let b = Point::base().encode();
        assert_eq!(
            hx(&b),
            "5866666666666666666666666666666666666666666666666666666666666666"
        );
        // L times B is the neutral point (0, 1).
        let mut l = [0u8; 32];
        for (i, d) in L.iter().enumerate() {
            l[i * 8..i * 8 + 8].copy_from_slice(&d.to_le_bytes());
        }
        assert_eq!(Point::base().times(&l).encode(), Point::zero().encode());
    }

    /// mod L against small numbers worked by hand.
    #[test]
    fn mod_l_small() {
        let mut n = [0u8; 64];
        n[0] = 200;
        assert_eq!(mod_l(&n)[0], 200);
        let one = {
            let mut o = [0u8; 32];
            o[0] = 1;
            o
        };
        let mut seven = [0u8; 32];
        seven[0] = 7;
        // 7 * 1 + 1 = 8
        assert_eq!(mul_add_mod_l(&seven, &one, &one)[0], 8);
    }
}
