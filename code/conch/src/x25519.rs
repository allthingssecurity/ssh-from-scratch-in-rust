// Copied unchanged from the VPN book's pouch (MIT, the author's own
// code): vpn-book commit c4b4fab6768c28b90f49727c568b436406977e24,
// code/pouch/src/x25519.rs, itself copied unchanged from the TLS book's
// veil (tls-book commit 82b8016f702d8271c13612243f05c83e9b491709).

//! X25519 (RFC 7748): Diffie-Hellman on Curve25519, the curve
//! v^2 = u^3 + 486662*u^2 + u on the clock of p = 2^255 - 19 hours.
//! Only the u coordinate is ever sent or computed.
//! For learning: not audited, never for real secrets.

use std::fmt;
use std::ops::{Add, Mul, Sub};

/// Bytes in a private key, a public key and a shared secret.
pub const LEN: usize = 32;

/// RFC 7748 4.1: the base point's u coordinate is 9.
pub const BASE: [u8; LEN] = {
    let mut u = [0; LEN];
    u[0] = 9;
    u
};

const MASK: u64 = (1 << 51) - 1;

/// A field element: a number on the clock of p = 2^255 - 19 hours, kept
/// as five 51-bit digits, n = d[0] + d[1]*2^51 + ... + d[4]*2^204.
/// A u64 holds 64 bits, so each digit has 13 bits of room to grow before
/// it must be carried.
#[derive(Clone, Copy, Debug)]
pub struct Fe([u64; 5]);

impl Fe {
    pub const ZERO: Fe = Fe([0; 5]);
    pub const ONE: Fe = Fe([1, 0, 0, 0, 0]);

    /// 32 bytes, little-endian (RFC 7748 5). Bit 255 is ignored: the RFC
    /// says to mask it. Bit i goes to digit i / 51, place i % 51.
    pub fn from_bytes(bytes: &[u8; LEN]) -> Fe {
        let mut d = [0u64; 5];
        for i in 0..255 {
            let bit = (bytes[i / 8] >> (i % 8)) as u64 & 1;
            d[i / 51] |= bit << (i % 51);
        }
        Fe(d)
    }

    /// The number as 32 bytes, little-endian, brought fully onto the
    /// clock first: from 0 to p - 1.
    pub fn to_bytes(self) -> [u8; LEN] {
        let mut d = self.0;
        // carry until every digit is below 2^51: then n < 2^255
        while d.iter().any(|&x| x > MASK) {
            d = carry(d.map(u128::from)).0;
        }
        // n < 2^255 = p + 19, so at most one p to take away
        if d[0] >= MASK - 18 && d[1..].iter().all(|&x| x == MASK) {
            d = [d[0] - (MASK - 18), 0, 0, 0, 0];
        }
        let mut out = [0u8; LEN];
        for i in 0..255 {
            let bit = (d[i / 51] >> (i % 51)) as u8 & 1;
            out[i / 8] |= bit << (i % 8);
        }
        out
    }

    pub fn square(self) -> Fe {
        self * self
    }

    /// self^(p-2), the inverse on the clock: n^(p-1) is 1 for any n that
    /// is not 0, so n^(p-2) times n is 1. Square-and-multiply over the
    /// 255 bits of p - 2 = 2^255 - 21.
    pub fn invert(self) -> Fe {
        let mut e = P_BYTES;
        e[0] -= 2; // p ends in 0xed, so p - 2 ends in 0xeb
        let mut result = Fe::ONE;
        for i in (0..255).rev() {
            result = result.square();
            if (e[i / 8] >> (i % 8)) & 1 == 1 {
                result = result * self;
            }
        }
        result
    }
}

/// p = 2^255 - 19, little-endian: ed ff ff ... ff 7f.
const P_BYTES: [u8; LEN] = {
    let mut p = [0xff; LEN];
    p[0] = 0xed;
    p[31] = 0x7f;
    p
};

/// Carry each digit's overflow into the next one. What overflows the top
/// digit is a multiple of 2^255, and 2^255 is 19 on this clock (p + 19),
/// so it comes back in at the bottom, times 19.
fn carry(t: [u128; 5]) -> Fe {
    let mut d = [0u64; 5];
    let mut c: u128 = 0;
    for i in 0..5 {
        let v = t[i] + c;
        d[i] = v as u64 & MASK;
        c = v >> 51;
    }
    let v = d[0] as u128 + c * 19;
    d[0] = v as u64 & MASK;
    d[1] += (v >> 51) as u64;
    Fe(d)
}

impl Add for Fe {
    type Output = Fe;
    fn add(self, o: Fe) -> Fe {
        let (a, b) = (self.0, o.0);
        carry([0, 1, 2, 3, 4].map(|i| a[i] as u128 + b[i] as u128))
    }
}

/// 2p as five digits: adding it first keeps every digit from going
/// below zero, and changes nothing on the clock.
const TWO_P: [u64; 5] =
    [2 * (MASK - 18), 2 * MASK, 2 * MASK, 2 * MASK, 2 * MASK];

impl Sub for Fe {
    type Output = Fe;
    fn sub(self, o: Fe) -> Fe {
        let (a, b) = (self.0, o.0);
        carry([0, 1, 2, 3, 4].map(|i| (a[i] + TWO_P[i] - b[i]) as u128))
    }
}

impl Mul for Fe {
    type Output = Fe;
    /// Schoolbook multiplication, digit by digit. Digit i times digit j
    /// belongs at place i + j; places 5 to 8 are 2^255 and up, so they
    /// wrap around to place i + j - 5, times 19.
    fn mul(self, o: Fe) -> Fe {
        let (a, b) = (self.0, o.0);
        let mut t = [0u128; 5];
        for i in 0..5 {
            for j in 0..5 {
                let product = a[i] as u128 * b[j] as u128;
                if i + j < 5 {
                    t[i + j] += product;
                } else {
                    t[i + j - 5] += product * 19;
                }
            }
        }
        carry(t)
    }
}

impl Mul<u64> for Fe {
    type Output = Fe;
    fn mul(self, n: u64) -> Fe {
        carry(self.0.map(|d| d as u128 * n as u128))
    }
}

/// RFC 7748 5: swap a and b if `swap` is 1, leave them if it is 0, with
/// the same instructions either way: a mask of all ones or all zeros.
fn cswap(swap: u64, a: &mut Fe, b: &mut Fe) {
    let mask = 0u64.wrapping_sub(swap);
    for i in 0..5 {
        let dummy = mask & (a.0[i] ^ b.0[i]);
        a.0[i] ^= dummy;
        b.0[i] ^= dummy;
    }
}

/// RFC 7748 5, decodeScalar25519: clear the 3 low bits (a multiple of
/// 8), clear the top bit, set the bit below it (bit 254).
pub fn clamp(mut k: [u8; LEN]) -> [u8; LEN] {
    k[0] &= 248;
    k[31] &= 127;
    k[31] |= 64;
    k
}

/// RFC 7748 5: the u coordinate of k times the point with u coordinate
/// `u`, by the Montgomery ladder.
pub fn x25519(k: &[u8; LEN], u: &[u8; LEN]) -> [u8; LEN] {
    let k = clamp(*k);
    let x1 = Fe::from_bytes(u);
    // two points as fractions X/Z: (x2/z2) starts as zero, (x3/z3) as u
    let (mut x2, mut z2, mut x3, mut z3) = (Fe::ONE, Fe::ZERO, x1, Fe::ONE);
    let mut swap = 0;
    for t in (0..255).rev() {
        let bit = (k[t / 8] >> (t % 8)) as u64 & 1;
        swap ^= bit;
        cswap(swap, &mut x2, &mut x3);
        cswap(swap, &mut z2, &mut z3);
        swap = bit;
        // one addition and one doubling, the same for a 0 bit and a 1
        let a = x2 + z2;
        let aa = a.square();
        let b = x2 - z2;
        let bb = b.square();
        let e = aa - bb;
        let c = x3 + z3;
        let d = x3 - z3;
        let da = d * a;
        let cb = c * b;
        x3 = (da + cb).square();
        z3 = x1 * (da - cb).square();
        x2 = aa * bb;
        z2 = e * (aa + e * 121665); // a24 = (486662 - 2) / 4
    }
    cswap(swap, &mut x2, &mut x3);
    cswap(swap, &mut z2, &mut z3);
    (x2 * z2.invert()).to_bytes() // one division, at the very end
}

/// A private key's public key: k times the base point.
pub fn public_key(private: &[u8; LEN]) -> [u8; LEN] {
    x25519(private, &BASE)
}

/// The shared secret: k times the other side's public key.
pub fn shared_secret(
    private: &[u8; LEN],
    theirs: &[u8; LEN],
) -> Result<[u8; LEN], ZeroSecret> {
    let k = x25519(private, theirs);
    // RFC 7748 6.1: a public key from one of the curve's small loops
    // gives all zeros, which anyone can guess. Refuse it.
    if k.iter().fold(0, |acc, b| acc | b) == 0 {
        return Err(ZeroSecret);
    }
    Ok(k)
}

/// The other side's public key gave a shared secret of all zeros.
#[derive(Debug, PartialEq, Eq)]
pub struct ZeroSecret;

impl fmt::Display for ZeroSecret {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "shared secret is all zeros: bad public key")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h(s: &str) -> [u8; LEN] {
        let mut out = [0u8; LEN];
        for (i, b) in out.iter_mut().enumerate() {
            *b = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap();
        }
        out
    }

    fn small(n: u64) -> Fe {
        let mut b = [0u8; LEN];
        b[..8].copy_from_slice(&n.to_le_bytes());
        Fe::from_bytes(&b)
    }

    #[test]
    fn two_to_the_255_is_19() {
        // On a 13-hour clock (2^4 - 3), 16 is 3: 42 = 2*16 + 10 -> 2*3 + 10
        // = 16 -> 3, and 42 = 3 * 13 + 3.
        assert_eq!(42 % 13, (2 * 3 + 10) % 13);
        // Here 2^254 doubled is 2^255, which is 19.
        let mut b = [0u8; LEN];
        b[31] = 0x40;
        let two_254 = Fe::from_bytes(&b);
        assert_eq!((two_254 + two_254).to_bytes(), small(19).to_bytes());
        assert_eq!((two_254 * 2).to_bytes(), small(19).to_bytes());
        // p itself is 0, and p - 1 plus 1 is 0
        assert_eq!(Fe::from_bytes(&P_BYTES).to_bytes(), [0; LEN]);
        let mut p_minus_1 = P_BYTES;
        p_minus_1[0] -= 1;
        let wrapped = Fe::from_bytes(&p_minus_1) + Fe::ONE;
        assert_eq!(wrapped.to_bytes(), [0; LEN]);
    }

    #[test]
    fn field_arithmetic() {
        assert_eq!((small(6) * small(7)).to_bytes(), small(42).to_bytes());
        // 3 - 5 is p - 2
        let mut p_minus_2 = P_BYTES;
        p_minus_2[0] -= 2;
        assert_eq!((small(3) - small(5)).to_bytes(), p_minus_2);
        // an inverse times the number is 1
        let x = Fe::from_bytes(&h(
            "e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c",
        ));
        assert_eq!((x * x.invert()).to_bytes(), Fe::ONE.to_bytes());
    }

    #[test]
    fn clamping() {
        let k = clamp([0xff; LEN]);
        assert_eq!((k[0], k[31]), (0xf8, 0x7f));
        let k = clamp([0; LEN]);
        assert_eq!((k[0], k[31]), (0x00, 0x40));
    }

    // RFC 7748 5.2: two test values, (k, u, X25519(k, u))
    const TEST_1: [&str; 3] = [
        "a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4",
        "e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c",
        "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552",
    ];
    // the second u has its top bit set (last byte 93): it must be masked
    const TEST_2: [&str; 3] = [
        "4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d",
        "e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493",
        "95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957",
    ];

    #[test]
    fn rfc7748_5_2() {
        for [k, u, out] in [TEST_1, TEST_2] {
            assert_eq!(x25519(&h(k), &h(u)), h(out));
        }
    }

    /// RFC 7748 5.2, the iterated test: k = u = 9, then each round
    /// k becomes X25519(k, u) and u the old k.
    fn iterate(n: usize) -> [u8; LEN] {
        let (mut k, mut u) = (BASE, BASE);
        for _ in 0..n {
            (k, u) = (x25519(&k, &u), k);
        }
        k
    }

    const AFTER_1: &str =
        "422c8e7a6227d7bca1350b3e2bb7279f7897b87bb6854b783c60e80311ae3079";
    const AFTER_1000: &str =
        "684cf59ba83309552800ef566f2f4d3c1c3887c49360e3875f2eb94d99532c51";
    const AFTER_1000000: &str =
        "7c3911e0ab2586fd864497297e575e6f3bc601c0883c30df5f4dd2d24f665424";

    #[test]
    fn rfc7748_5_2_iterated() {
        assert_eq!(iterate(1), h(AFTER_1));
        assert_eq!(iterate(1000), h(AFTER_1000));
    }

    #[test]
    #[ignore = "a million X25519s: cargo test --release -- --ignored"]
    fn rfc7748_5_2_a_million() {
        assert_eq!(iterate(1_000_000), h(AFTER_1000000));
    }

    // RFC 7748 6.1: Alice's and Bob's private and public keys, and the
    // shared secret
    const ALICE: [&str; 2] = [
        "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
        "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a",
    ];
    const BOB: [&str; 2] = [
        "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb",
        "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f",
    ];
    const SHARED: &str =
        "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742";

    #[test]
    fn rfc7748_6_1() {
        let (a, b) = (h(ALICE[0]), h(BOB[0]));
        assert_eq!(public_key(&a), h(ALICE[1]));
        assert_eq!(public_key(&b), h(BOB[1]));
        assert_eq!(shared_secret(&a, &h(BOB[1])), Ok(h(SHARED)));
        assert_eq!(shared_secret(&b, &h(ALICE[1])), Ok(h(SHARED)));
    }

    #[test]
    fn zero_is_refused() {
        let a = [7u8; LEN];
        assert_eq!(shared_secret(&a, &[0; LEN]), Err(ZeroSecret));
    }
}
