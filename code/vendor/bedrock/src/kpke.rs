// Copied unchanged from the PQ book's bedrock (MIT, the author's own
// code): pq-book commit 1d0ccf07582431f8ca5e8f79b09ba9f040a2516a,
// code/bedrock/src/kpke.rs.

//! Chapter 7: K-PKE, the encryption inside the standard (Algorithms 13 to
//! 15), with its byte formats: packing 12-bit numbers (ByteEncode and
//! ByteDecode, Algorithms 5 and 6) and rounding to fewer bits (Compress
//! and Decompress, section 4.2.1).
//!
//! Everything random comes in as a seed: d for the key, r for each
//! locked message, so every byte repeats and can be checked against the
//! standard's test files. Learning code, never for real secrets.

use crate::ntt::Ntt;
use crate::ring::STANDARD;
use crate::sample::{N, Q, entry_input, noise, sample_ntt};
use crate::sha3::sha3_512;

/// One of the standard's three sizes (its section 8, Table 2).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Params {
    pub name: &'static str,
    /// the table is k by k polynomials
    pub k: usize,
    /// coins per side for the secret and the key's noise
    pub eta1: usize,
    /// coins per side for the locked message's noise
    pub eta2: usize,
    /// bits kept per number of u, and of v
    pub du: u32,
    pub dv: u32,
}

/// Table 2's rows. The book uses the middle one, k = 3.
pub const SIZES: [Params; 3] = [
    Params {
        name: "k = 2",
        k: 2,
        eta1: 3,
        eta2: 2,
        du: 10,
        dv: 4,
    },
    Params {
        name: "k = 3",
        k: 3,
        eta1: 2,
        eta2: 2,
        du: 10,
        dv: 4,
    },
    Params {
        name: "k = 4",
        k: 4,
        eta1: 2,
        eta2: 2,
        du: 11,
        dv: 5,
    },
];
pub const MIDDLE: Params = SIZES[1];

impl Params {
    /// The encryption key: k packed polynomials of 384 bytes, then the
    /// 32-byte public seed.
    pub fn ek_bytes(&self) -> usize {
        384 * self.k + 32
    }
    /// The decryption key: k packed polynomials.
    pub fn dk_bytes(&self) -> usize {
        384 * self.k
    }
    /// The locked message: k polynomials at du bits, one at dv bits.
    pub fn ct_bytes(&self) -> usize {
        32 * (self.du as usize * self.k + self.dv as usize)
    }
    pub fn by_k(k: usize) -> Option<Params> {
        SIZES.iter().copied().find(|p| p.k == k)
    }
}

// --- Byte formats ---

/// Algorithm 5, ByteEncode_d: 256 numbers of d bits each, written bit by
/// bit, lowest bit first, eight bits to a byte. With d = 12, two numbers
/// fill exactly three bytes.
pub fn byte_encode(d: u32, f: &[u32]) -> Vec<u8> {
    let mut out = vec![0u8; 32 * d as usize];
    for (i, &a) in f.iter().enumerate() {
        for j in 0..d as usize {
            let bit = i * d as usize + j;
            out[bit / 8] |= (((a >> j) & 1) as u8) << (bit % 8);
        }
    }
    out
}

/// Algorithm 6, ByteDecode_d: the reverse. With d = 12 a number can come
/// out as large as 4,095; the standard takes it mod q.
pub fn byte_decode(d: u32, b: &[u8]) -> Result<Vec<u32>, String> {
    if b.len() != 32 * d as usize {
        return Err(format!(
            "ByteDecode_{d} wants {} bytes, got {}",
            32 * d,
            b.len()
        ));
    }
    let f = (0..N).map(|i| {
        let x = (0..d as usize).fold(0u32, |x, j| {
            let bit = i * d as usize + j;
            x | (((b[bit / 8] >> (bit % 8)) & 1) as u32) << j
        });
        if d == 12 { x % Q } else { x }
    });
    Ok(f.collect())
}

/// Compress_d (section 4.2.1): x times 2^d / q, rounded to the nearest
/// whole number, then wrapped at 2^d. The dial with 2^d marks.
///
/// x is often secret, so there is no `/ q` here (chapter 9, KyberSlash):
/// dividing by 3329 is multiplying by 645084 / 2^31, and the shift by 31
/// only drops bits. The patched reference code uses this constant for
/// d = 11; a test checks it against the division for every x and d.
pub fn compress(d: u32, x: u32) -> u32 {
    let a = ((x as u64) << d) + 1664;
    ((a * 645_084) >> 31) as u32 & ((1 << d) - 1)
}

/// Chapter 7's Compress_d, with the division by q that chapter 9 removes.
/// Kept for the test that the new `compress` gives the same answers.
pub fn compress_by_division(d: u32, x: u32) -> u32 {
    // round(a / q) = (a + (q - 1) / 2) / q, as q is odd
    ((x << d) + Q / 2) / Q % (1 << d)
}

/// Decompress_d: y times q / 2^d, rounded (a half goes up).
pub fn decompress(d: u32, y: u32) -> u32 {
    (y * Q + (1 << (d - 1))) >> d
}

fn compress_poly(d: u32, f: &[u32]) -> Vec<u32> {
    f.iter().map(|&x| compress(d, x)).collect()
}

fn decompress_poly(d: u32, f: &[u32]) -> Vec<u32> {
    f.iter().map(|&y| decompress(d, y)).collect()
}

// --- The three algorithms ---

/// G(d || k) = SHA3-512, cut in two (Algorithm 13, line 1): the public
/// seed rho for the table, the noise seed sigma for s and e. The byte k
/// keeps the three sizes' keys apart even from the same d.
pub fn seeds(d: &[u8; 32], k: usize) -> ([u8; 32], [u8; 32]) {
    let mut input = d.to_vec();
    input.push(k as u8);
    let g = sha3_512(&input);
    let mut rho = [0u8; 32];
    let mut sigma = [0u8; 32];
    rho.copy_from_slice(&g[..32]);
    sigma.copy_from_slice(&g[32..]);
    (rho, sigma)
}

/// The k-by-k table A_hat, entry (i, j) from SampleNTT(rho || j || i).
pub fn table(rho: &[u8; 32], k: usize) -> Vec<Vec<Vec<u32>>> {
    (0..k)
        .map(|i| {
            (0..k)
                .map(|j| sample_ntt(&entry_input(rho, i as u8, j as u8)).0)
                .collect()
        })
        .collect()
}

/// One row of the table times a column of polynomials, all in the NTT
/// form: the sum of the pair products (Algorithm 11, added up).
fn dot(t: &Ntt, row: &[&Vec<u32>], col: &[Vec<u32>]) -> Vec<u32> {
    let mut c = 0;
    row.iter().zip(col).fold(vec![0; N], |acc, (a, b)| {
        STANDARD.add(&acc, &t.multiply(a, b, &mut c))
    })
}

fn ntt_all(t: &Ntt, v: &[Vec<u32>]) -> Vec<Vec<u32>> {
    v.iter().map(|f| t.forward(f, &mut 0)).collect()
}

/// Everything key generation made, for the runs that show its insides.
pub struct KeyParts {
    pub rho: [u8; 32],
    pub sigma: [u8; 32],
    pub s: Vec<Vec<u32>>,
    pub e: Vec<Vec<u32>>,
    pub t_hat: Vec<Vec<u32>>,
    pub ek: Vec<u8>,
    pub dk: Vec<u8>,
}

/// Algorithm 13, K-PKE.KeyGen(d): t_hat = A_hat * s_hat + e_hat, and the
/// two keys as bytes.
pub fn keygen_parts(p: &Params, d: &[u8; 32]) -> KeyParts {
    let t = Ntt::standard();
    let (rho, sigma) = seeds(d, p.k);
    let a = table(&rho, p.k);
    // counters 0 .. k-1 for s, then k .. 2k-1 for e
    let s: Vec<_> = (0..p.k).map(|i| noise(p.eta1, &sigma, i as u8)).collect();
    let e: Vec<_> = (0..p.k)
        .map(|i| noise(p.eta1, &sigma, (p.k + i) as u8))
        .collect();
    let (s_hat, e_hat) = (ntt_all(&t, &s), ntt_all(&t, &e));
    let t_hat: Vec<_> = (0..p.k)
        .map(|i| {
            let row: Vec<_> = a[i].iter().collect();
            STANDARD.add(&dot(&t, &row, &s_hat), &e_hat[i])
        })
        .collect();
    let mut ek: Vec<u8> =
        t_hat.iter().flat_map(|f| byte_encode(12, f)).collect();
    ek.extend_from_slice(&rho);
    let dk = s_hat.iter().flat_map(|f| byte_encode(12, f)).collect();
    KeyParts {
        rho,
        sigma,
        s,
        e,
        t_hat,
        ek,
        dk,
    }
}

/// K-PKE.KeyGen(d): the encryption key and the decryption key.
pub fn keygen(p: &Params, d: &[u8; 32]) -> (Vec<u8>, Vec<u8>) {
    let k = keygen_parts(p, d);
    (k.ek, k.dk)
}

/// The 32-byte message as 256 numbers: each bit becomes 0 or
/// Decompress_1(1) = 1665, about half the clock.
pub fn message_poly(m: &[u8; 32]) -> Vec<u32> {
    let bits = byte_decode(1, m).unwrap_or_default();
    decompress_poly(1, &bits)
}

/// Algorithm 14, K-PKE.Encrypt(ek, m, r).
pub fn encrypt(
    p: &Params,
    ek: &[u8],
    m: &[u8; 32],
    r: &[u8; 32],
) -> Result<Vec<u8>, String> {
    if ek.len() != p.ek_bytes() {
        return Err(format!(
            "an encryption key for {} is {} bytes, got {}",
            p.name,
            p.ek_bytes(),
            ek.len()
        ));
    }
    let t = Ntt::standard();
    let t_hat = (0..p.k)
        .map(|i| byte_decode(12, &ek[384 * i..384 * (i + 1)]))
        .collect::<Result<Vec<_>, _>>()?;
    let mut rho = [0u8; 32];
    rho.copy_from_slice(&ek[384 * p.k..]);
    let a = table(&rho, p.k);
    // counters: 0 .. k-1 for y, k .. 2k-1 for e1, 2k for e2
    let y: Vec<_> = (0..p.k).map(|i| noise(p.eta1, r, i as u8)).collect();
    let e1: Vec<_> = (0..p.k)
        .map(|i| noise(p.eta2, r, (p.k + i) as u8))
        .collect();
    let e2 = noise(p.eta2, r, (2 * p.k) as u8);
    let y_hat = ntt_all(&t, &y);
    let mut c = Vec::with_capacity(p.ct_bytes());
    for i in 0..p.k {
        // u = NTT^-1(A_hat transposed times y_hat) + e1: column i
        let col: Vec<_> = (0..p.k).map(|j| &a[j][i]).collect();
        let u =
            STANDARD.add(&t.inverse(&dot(&t, &col, &y_hat), &mut 0), &e1[i]);
        c.extend(byte_encode(p.du, &compress_poly(p.du, &u)));
    }
    let row: Vec<_> = t_hat.iter().collect();
    let v = STANDARD.add(
        &STANDARD.add(&t.inverse(&dot(&t, &row, &y_hat), &mut 0), &e2),
        &message_poly(m),
    );
    c.extend(byte_encode(p.dv, &compress_poly(p.dv, &v)));
    Ok(c)
}

/// What Asha computes before the last rounding: w = v - s * u, seat by
/// seat on the clock. Each seat is near 0 for a 0 bit, near 1665 for a 1.
pub fn decrypt_w(p: &Params, dk: &[u8], c: &[u8]) -> Result<Vec<u32>, String> {
    if dk.len() != p.dk_bytes() || c.len() != p.ct_bytes() {
        return Err(format!(
            "{}: a decryption key is {} bytes and a locked message {}; \
             got {} and {}",
            p.name,
            p.dk_bytes(),
            p.ct_bytes(),
            dk.len(),
            c.len()
        ));
    }
    let t = Ntt::standard();
    let ub = 32 * p.du as usize;
    let u = (0..p.k)
        .map(|i| {
            let f = byte_decode(p.du, &c[ub * i..ub * (i + 1)])?;
            Ok(decompress_poly(p.du, &f))
        })
        .collect::<Result<Vec<_>, String>>()?;
    let v = decompress_poly(p.dv, &byte_decode(p.dv, &c[ub * p.k..])?);
    let s_hat = (0..p.k)
        .map(|i| byte_decode(12, &dk[384 * i..384 * (i + 1)]))
        .collect::<Result<Vec<_>, _>>()?;
    let row: Vec<_> = s_hat.iter().collect();
    let su = t.inverse(&dot(&t, &row, &ntt_all(&t, &u)), &mut 0);
    Ok(STANDARD.sub(&v, &su))
}

/// Algorithm 15, K-PKE.Decrypt(dk, c): w, then each seat read on the
/// two-mark dial (Compress_1), packed back into 32 bytes.
pub fn decrypt(p: &Params, dk: &[u8], c: &[u8]) -> Result<[u8; 32], String> {
    let w = decrypt_w(p, dk, c)?;
    let bytes = byte_encode(1, &compress_poly(1, &w));
    let mut m = [0u8; 32];
    m.copy_from_slice(&bytes);
    Ok(m)
}

/// How far seat i of w sits from where the message bit put it: the noise
/// that the dial must round away.
pub fn noise_of(w: &[u32], m: &[u8; 32]) -> Vec<i64> {
    let mu = message_poly(m);
    let d = STANDARD.sub(w, &mu);
    d.iter().map(|&h| STANDARD.signed(h)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The chapter's by-hand numbers (sections 7.2 and 7.3).
    #[test]
    fn tiny_clock() {
        // two 12-bit numbers in three bytes, lowest bits first: the first
        // pair of the book's key (section 7.2)
        assert_eq!(byte_encode(12, &[2845, 235])[..3], [0x1d, 0xbb, 0x0e]);
        let mut b = vec![0u8; 384];
        b[..3].copy_from_slice(&[0x1d, 0xbb, 0x0e]);
        assert_eq!(byte_decode(12, &b).unwrap()[..2], [2845, 235]);
        // a 12-bit number past the clock comes back mod q
        b[..3].copy_from_slice(&[0xff, 0x0f, 0x00]);
        assert_eq!(byte_decode(12, &b).unwrap()[0], 4095 - 3329);
        // the 16-mark dial
        assert_eq!(compress(4, 1000), 5);
        assert_eq!(decompress(4, 5), 1040);
        assert_eq!(compress(4, 3300), 0);
        // the two-mark dial is chapter 3's: 833 to 2496 read as a 1
        assert_eq!(compress(1, 832), 0);
        assert_eq!(compress(1, 833), 1);
        assert_eq!(compress(1, 2496), 1);
        assert_eq!(compress(1, 2497), 0);
        assert_eq!(decompress(1, 1), 1665);
    }

    /// Chapter 9: the multiply-and-shift gives the division's answer for
    /// every hour on the clock and every dial the standard uses (and more).
    #[test]
    fn compress_without_division() {
        for d in 1..=11 {
            for x in 0..Q {
                assert_eq!(compress(d, x), compress_by_division(d, x));
            }
        }
        // section 9.5 by hand: 3664 * 645084 = 2363587776, / 2^31 = 1
        assert_eq!(3664u64 * 645_084, 2_363_587_776);
        assert_eq!(compress(1, 1000), 1);
    }

    #[test]
    fn sizes_are_table_3() {
        let got: Vec<_> =
            SIZES.iter().map(|p| (p.ek_bytes(), p.ct_bytes())).collect();
        assert_eq!(got, [(800, 768), (1184, 1088), (1568, 1568)]);
    }

    #[test]
    fn encode_decode_round_trip() {
        for d in 1..=12 {
            let f: Vec<u32> =
                (0..N as u32).map(|i| (i * 2_654_435) % (1 << d)).collect();
            let f: Vec<u32> =
                f.iter().map(|&x| if d == 12 { x % Q } else { x }).collect();
            assert_eq!(byte_decode(d, &byte_encode(d, &f)).unwrap(), f);
        }
    }

    #[test]
    fn compress_error_is_at_most_half_a_mark() {
        for d in [1, 4, 5, 10, 11] {
            let half = (Q as f64 / (1u32 << d) as f64 / 2.0).ceil() as i64;
            for x in 0..Q {
                let back = decompress(d, compress(d, x)) as i64;
                let diff = (back - x as i64).rem_euclid(Q as i64);
                let diff = diff.min(Q as i64 - diff);
                assert!(diff <= half, "d {d} x {x}");
            }
        }
    }

    #[test]
    fn round_trip_all_sizes() {
        for p in SIZES {
            let (ek, dk) = keygen(&p, &[7; 32]);
            assert_eq!((ek.len(), dk.len()), (p.ek_bytes(), p.dk_bytes()));
            for n in 0..20u8 {
                let m = [n.wrapping_mul(37); 32];
                let c = encrypt(&p, &ek, &m, &[n; 32]).unwrap();
                assert_eq!(c.len(), p.ct_bytes());
                assert_eq!(decrypt(&p, &dk, &c).unwrap(), m);
            }
        }
    }

    #[test]
    fn wrong_sizes_are_errors() {
        assert!(encrypt(&MIDDLE, &[0; 10], &[0; 32], &[0; 32]).is_err());
        assert!(decrypt(&MIDDLE, &[0; 10], &[0; 1088]).is_err());
        assert!(byte_decode(12, &[0; 3]).is_err());
    }
}
