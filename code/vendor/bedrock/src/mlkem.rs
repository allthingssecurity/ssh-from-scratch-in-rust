// Copied unchanged from the PQ book's bedrock (MIT, the author's own
// code): pq-book commit 1d0ccf07582431f8ca5e8f79b09ba9f040a2516a,
// code/bedrock/src/mlkem.rs.

//! Chapter 8: ML-KEM (FIPS 203), K-PKE with the checks around it.
//!
//! - KeyGen_internal, Encaps_internal, Decaps_internal (Algorithms 16 to
//!   18) take every random input as an argument (d, z, m), so every byte
//!   can be matched against NIST's test files.
//! - KeyGen, Encaps, Decaps (Algorithms 19 to 21) draw d, z and m from
//!   the operating system (veil) and run the input checks of sections 7.2
//!   and 7.3 first.
//!
//! The re-encryption check (Decaps_internal, lines 8 to 11) is the
//! Fujisaki-Okamoto transform; a ciphertext that fails it gets the
//! implicit-rejection key J(z || c), never an error.
//!
//! Learning code: not audited, not certified, never for real secrets.

use crate::kpke::{self, Params};
use crate::sha3::{sha3_256, sha3_512, shake256};

/// The shared secret K: 32 bytes for every size (FIPS 203, Table 3).
pub type SharedKey = [u8; 32];

impl Params {
    /// The decapsulation key: dk_PKE || ek || H(ek) || z (Algorithm 16).
    pub fn mlkem_dk_bytes(&self) -> usize {
        self.dk_bytes() + self.ek_bytes() + 32 + 32
    }
}

/// H(s) = SHA3-256(s) (section 4.1).
pub fn h(s: &[u8]) -> [u8; 32] {
    sha3_256(s)
}

/// G(c) = SHA3-512(c), cut into two 32-byte halves (section 4.1).
pub fn g(c: &[u8]) -> ([u8; 32], [u8; 32]) {
    let out = sha3_512(c);
    let (mut a, mut b) = ([0u8; 32], [0u8; 32]);
    a.copy_from_slice(&out[..32]);
    b.copy_from_slice(&out[32..]);
    (a, b)
}

/// J(s) = SHAKE256(s), 32 bytes (section 4.1): the rejection key.
pub fn j(s: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(&shake256(s, 32));
    out
}

/// The four pieces of a decapsulation key, as Algorithm 18 cuts them.
pub struct DkParts<'a> {
    pub dk_pke: &'a [u8],
    pub ek: &'a [u8],
    pub h: &'a [u8],
    pub z: &'a [u8],
}

/// Cut dk into dk_PKE (384k), ek (384k + 32), H(ek) (32) and z (32).
pub fn split_dk<'a>(p: &Params, dk: &'a [u8]) -> Result<DkParts<'a>, String> {
    if dk.len() != p.mlkem_dk_bytes() {
        return Err(format!(
            "a decapsulation key for {} is {} bytes, got {}",
            p.name,
            p.mlkem_dk_bytes(),
            dk.len()
        ));
    }
    let a = p.dk_bytes();
    let b = a + p.ek_bytes();
    Ok(DkParts {
        dk_pke: &dk[..a],
        ek: &dk[a..b],
        h: &dk[b..b + 32],
        z: &dk[b + 32..],
    })
}

/// Algorithm 16, ML-KEM.KeyGen_internal(d, z): (ek, dk).
pub fn keygen_internal(
    p: &Params,
    d: &[u8; 32],
    z: &[u8; 32],
) -> (Vec<u8>, Vec<u8>) {
    let (ek, dk_pke) = kpke::keygen(p, d);
    // dk = dk_PKE || ek || H(ek) || z
    let mut dk = dk_pke;
    dk.extend_from_slice(&ek);
    dk.extend_from_slice(&h(&ek));
    dk.extend_from_slice(z);
    (ek, dk)
}

/// Algorithm 17, ML-KEM.Encaps_internal(ek, m): (K, c). No input checks:
/// the standard runs them in Algorithm 20, before this.
pub fn encaps_internal(
    p: &Params,
    ek: &[u8],
    m: &[u8; 32],
) -> Result<(SharedKey, Vec<u8>), String> {
    // (K, r) = G(m || H(ek)): the randomness comes from the message
    let mut input = m.to_vec();
    input.extend_from_slice(&h(ek));
    let (key, r) = g(&input);
    let c = kpke::encrypt(p, ek, m, &r)?;
    Ok((key, c))
}

/// Everything Algorithm 18 computes, for the runs that show its insides.
/// A server prints none of this: FIPS 203 says the result of the
/// comparison "shall be destroyed" (section 6.3).
pub struct DecapsSteps {
    /// m', what K-PKE.Decrypt read
    pub m: [u8; 32],
    /// K' and r', from G(m' || h)
    pub k_prime: SharedKey,
    pub r_prime: [u8; 32],
    /// the rejection key J(z || c)
    pub k_bar: SharedKey,
    /// c', the ciphertext locked again from m' and r'
    pub c_prime: Vec<u8>,
    /// the key returned: K' if c' == c, otherwise K_bar
    pub key: SharedKey,
}

/// Algorithm 18, ML-KEM.Decaps_internal(dk, c), step by step.
pub fn decaps_steps(
    p: &Params,
    dk: &[u8],
    c: &[u8],
) -> Result<DecapsSteps, String> {
    let parts = split_dk(p, dk)?;
    let m = kpke::decrypt(p, parts.dk_pke, c)?;
    let mut input = m.to_vec();
    input.extend_from_slice(parts.h);
    let (k_prime, r_prime) = g(&input);
    let mut zc = parts.z.to_vec();
    zc.extend_from_slice(c);
    let k_bar = j(&zc);
    // lock it twice: the same m' and r' must give the same bytes
    let c_prime = kpke::encrypt(p, parts.ek, &m, &r_prime)?;
    let key = pick(Compare::EveryByte, &c_prime, c, &k_prime, &k_bar);
    Ok(DecapsSteps {
        m,
        k_prime,
        r_prime,
        k_bar,
        c_prime,
        key,
    })
}

/// Three ways to compare c' with c and choose the key (chapter 9).
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Compare {
    /// Bhaskar's loop: stop at the first byte that differs.
    StopEarly,
    /// Chapter 8's `c_prime == c` and `if`: Rust's slice comparison.
    Slices,
    /// veil's `ct::eq` (every byte, every time) and a mask instead of an
    /// `if`: what bedrock uses from chapter 9 on.
    EveryByte,
}

/// c' against c, then K' if they match and K_bar if not, the chosen way.
pub fn pick(
    how: Compare,
    c_prime: &[u8],
    c: &[u8],
    k_prime: &SharedKey,
    k_bar: &SharedKey,
) -> SharedKey {
    match how {
        Compare::StopEarly => {
            for (x, y) in c_prime.iter().zip(c) {
                if x != y {
                    return *k_bar;
                }
            }
            *k_prime
        }
        Compare::Slices => {
            if c_prime == c {
                *k_prime
            } else {
                *k_bar
            }
        }
        Compare::EveryByte => {
            // same: 1 or 0; mask: 0xff or 0x00; then each byte is
            // K_bar ^ (mask & (K' ^ K_bar)): K' under 0xff, K_bar under 0
            let same = veil::ct::eq(c_prime, c) as u8;
            let mask = 0u8.wrapping_sub(same);
            let mut key = *k_bar;
            for (o, x) in key.iter_mut().zip(k_prime) {
                *o ^= mask & (*o ^ x);
            }
            key
        }
    }
}

/// Algorithm 18 with the comparison chosen: the stopwatch's test subject
/// (chapter 9). It returns only the key, as a server would.
pub fn decaps_with(
    p: &Params,
    dk: &[u8],
    c: &[u8],
    how: Compare,
) -> Result<SharedKey, String> {
    let parts = split_dk(p, dk)?;
    let m = kpke::decrypt(p, parts.dk_pke, c)?;
    let mut input = m.to_vec();
    input.extend_from_slice(parts.h);
    let (k_prime, r_prime) = g(&input);
    let mut zc = parts.z.to_vec();
    zc.extend_from_slice(c);
    let k_bar = j(&zc);
    let c_prime = kpke::encrypt(p, parts.ek, &m, &r_prime)?;
    Ok(pick(how, &c_prime, c, &k_prime, &k_bar))
}

/// Algorithm 18, ML-KEM.Decaps_internal(dk, c): K. No input checks.
pub fn decaps_internal(
    p: &Params,
    dk: &[u8],
    c: &[u8],
) -> Result<SharedKey, String> {
    Ok(decaps_steps(p, dk, c)?.key)
}

/// Section 7.2, the encapsulation key check: the right length (type
/// check), and every 12-bit number below q (modulus check): ByteDecode
/// then ByteEncode must give back the same bytes.
pub fn check_ek(p: &Params, ek: &[u8]) -> Result<(), String> {
    if ek.len() != p.ek_bytes() {
        return Err(format!(
            "an encapsulation key for {} is {} bytes, got {}",
            p.name,
            p.ek_bytes(),
            ek.len()
        ));
    }
    for i in 0..p.k {
        let part = &ek[384 * i..384 * (i + 1)];
        let f = kpke::byte_decode(12, part)?;
        if kpke::byte_encode(12, &f) != part {
            // find the number that is past the clock, to say where
            let raw = raw12(part);
            let seat = raw.iter().position(|&x| x >= crate::sample::Q);
            return Err(format!(
                "encapsulation key: polynomial {i}, seat {}: {} is not \
                 below q = 3329 (modulus check, FIPS 203 section 7.2)",
                seat.unwrap_or(0),
                seat.map_or(0, |s| raw[s])
            ));
        }
    }
    Ok(())
}

/// The 256 twelve-bit numbers of 384 bytes, before any "mod q".
pub fn raw12(b: &[u8]) -> Vec<u32> {
    b.chunks(3)
        .flat_map(|c| {
            let (x, y) = (c[0] as u32, c[1] as u32);
            let z = c[2] as u32;
            [x | (y & 15) << 8, y >> 4 | z << 4]
        })
        .collect()
}

/// Section 7.3, the decapsulation key check: the right lengths, and the
/// stored H(ek) equal to the hash of the stored ek (hash check).
pub fn check_dk(p: &Params, dk: &[u8], c: &[u8]) -> Result<(), String> {
    if c.len() != p.ct_bytes() {
        return Err(format!(
            "a ciphertext for {} is {} bytes, got {}",
            p.name,
            p.ct_bytes(),
            c.len()
        ));
    }
    let parts = split_dk(p, dk)?;
    if h(parts.ek) != parts.h {
        return Err("decapsulation key: the stored H(ek) is not the hash of \
                    the stored ek (hash check, FIPS 203 section 7.3)"
            .to_string());
    }
    Ok(())
}

fn os_random() -> Result<[u8; 32], String> {
    let b = veil::random::random_bytes(32).map_err(|e| e.to_string())?;
    let mut out = [0u8; 32];
    out.copy_from_slice(&b);
    Ok(out)
}

/// Algorithm 19, ML-KEM.KeyGen: d and z from the operating system.
pub fn keygen(p: &Params) -> Result<(Vec<u8>, Vec<u8>), String> {
    let (d, z) = (os_random()?, os_random()?);
    Ok(keygen_internal(p, &d, &z))
}

/// Algorithm 20, ML-KEM.Encaps: check ek, then m from the operating
/// system.
pub fn encaps(p: &Params, ek: &[u8]) -> Result<(SharedKey, Vec<u8>), String> {
    check_ek(p, ek)?;
    encaps_internal(p, ek, &os_random()?)
}

/// Algorithm 21, ML-KEM.Decaps: check dk and c, then decapsulate. A
/// ciphertext that fails the re-encryption check is not an error: it gets
/// the rejection key.
pub fn decaps(p: &Params, dk: &[u8], c: &[u8]) -> Result<SharedKey, String> {
    check_dk(p, dk, c)?;
    decaps_internal(p, dk, c)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kpke::{MIDDLE, SIZES};

    #[test]
    fn three_comparisons_agree() {
        let (k1, k2) = ([1u8; 32], [2u8; 32]);
        for how in [Compare::StopEarly, Compare::Slices, Compare::EveryByte] {
            assert_eq!(pick(how, b"same", b"same", &k1, &k2), k1);
            assert_eq!(pick(how, b"same", b"sane", &k1, &k2), k2);
            assert_eq!(pick(how, b"same", b"xame", &k1, &k2), k2);
        }
    }

    #[test]
    fn sizes_are_table_3() {
        let got: Vec<_> = SIZES.iter().map(|p| p.mlkem_dk_bytes()).collect();
        assert_eq!(got, [1632, 2400, 3168]);
        // 2400 = 1152 + 1184 + 32 + 32
        assert_eq!(1152 + 1184 + 32 + 32, 2400);
    }

    #[test]
    fn round_trip_and_rejection() {
        for p in SIZES {
            let (ek, dk) = keygen_internal(&p, &[1; 32], &[2; 32]);
            let (k, c) = encaps_internal(&p, &ek, &[3; 32]).unwrap();
            assert_eq!(decaps(&p, &dk, &c).unwrap(), k);
            // one bit flipped: K-PKE still reads the same m, but the
            // re-encryption differs, so the key is J(z || c)
            let mut bad = c.clone();
            bad[0] ^= 1;
            let s = decaps_steps(&p, &dk, &bad).unwrap();
            assert_eq!(s.m, [3; 32]);
            assert_ne!(s.key, k);
            let mut zc = vec![2u8; 32];
            zc.extend_from_slice(&bad);
            assert_eq!(s.key, j(&zc));
        }
    }

    #[test]
    fn os_random_keys_agree() {
        let (ek, dk) = keygen(&MIDDLE).unwrap();
        let (k, c) = encaps(&MIDDLE, &ek).unwrap();
        assert_eq!(decaps(&MIDDLE, &dk, &c).unwrap(), k);
    }

    #[test]
    fn input_checks() {
        let p = MIDDLE;
        let (mut ek, mut dk) = keygen_internal(&p, &[1; 32], &[2; 32]);
        assert!(check_ek(&p, &ek).is_ok());
        // seat 0 of polynomial 0 set to 4095: past the clock
        ek[0] = 0xff;
        ek[1] |= 0x0f;
        let why = check_ek(&p, &ek).unwrap_err();
        assert!(why.contains("4095"), "{why}");
        assert!(check_ek(&p, &ek[..100]).is_err());
        // one byte of the stored H(ek) changed
        assert!(check_dk(&p, &dk, &[0; 1088]).is_ok());
        dk[1152 + 1184] ^= 1;
        assert!(check_dk(&p, &dk, &[0; 1088]).is_err());
        assert!(check_dk(&p, &dk[..10], &[0; 1088]).is_err());
        assert!(check_dk(&p, &dk, &[0; 10]).is_err());
    }

    #[test]
    fn raw12_reads_before_mod() {
        assert_eq!(raw12(&[0x1d, 0xbb, 0x0e])[..], [2845, 235]);
        assert_eq!(raw12(&[0xff, 0x0f, 0x00])[..], [4095, 0]);
    }
}
