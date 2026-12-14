// Copied unchanged from the PQ book's bedrock (MIT, the author's own
// code): pq-book commit 1d0ccf07582431f8ca5e8f79b09ba9f040a2516a,
// code/bedrock/src/sample.rs.

//! Chapter 6: turning a hash's bytes into the numbers a lock needs.
//!
//! - SampleNTT (the standard's Algorithm 7): read SHAKE128's output three
//!   bytes at a time as two 12-bit numbers, keep each one below 3329,
//!   throw the rest away. What is kept is uniform on the clock, and the
//!   standard takes it as a row already in the NTT form.
//! - SamplePolyCBD (Algorithm 8): small noise from coin flips, eta heads
//!   counted minus eta more.
//! - PRF (the standard's section 4.1): SHAKE256 of a secret seed and a
//!   one-byte counter, 64 * eta bytes, so one seed gives many noise rows.
//!
//! Also Bhaskar's quick fix (chapter 4's lock with the time of day as the
//! seed of an ordinary generator) and Eshan's search through one day.
//!
//! For learning: not constant-time, not audited, never for real secrets.

use crate::ntt::Ntt;
use crate::regev::{Spinner, nearer};
use crate::ring::{self, Key, Ring, STANDARD};
use crate::sha3::{Kind, shake256};

pub const Q: u32 = 3329;
pub const N: usize = 256;

/// Three bytes read as two 12-bit numbers (Algorithm 7, lines 5 and 6):
/// the first byte and the low half of the second, then the high half of
/// the second and the third byte.
pub fn chunks(c: [u8; 3]) -> (u32, u32) {
    let (c0, c1, c2) = (c[0] as u32, c[1] as u32, c[2] as u32);
    (c0 + 256 * (c1 % 16), c1 / 16 + 16 * c2)
}

/// What one SampleNTT read: chunks kept, chunks thrown away, bytes read.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Draws {
    pub kept: usize,
    pub rejected: usize,
    pub bytes: usize,
}

impl Draws {
    pub fn add(&mut self, d: Draws) {
        self.kept += d.kept;
        self.rejected += d.rejected;
        self.bytes += d.bytes;
    }
}

/// Algorithm 7, SampleNTT: 34 bytes (a 32-byte seed and two index bytes)
/// into 256 numbers on the 3329-hour clock, uniform, in the NTT form.
pub fn sample_ntt(b: &[u8; 34]) -> (Vec<u32>, Draws) {
    let mut xof = Kind::Shake128.sponge();
    xof.absorb(b);
    let mut a = Vec::with_capacity(N);
    let mut d = Draws::default();
    while a.len() < N {
        let c = xof.squeeze(3);
        d.bytes += 3;
        let (d1, d2) = chunks([c[0], c[1], c[2]]);
        // keep a chunk only if it is on the clock: below 3329
        for x in [d1, d2] {
            if x < Q && a.len() < N {
                a.push(x);
                d.kept += 1;
            } else if x >= Q {
                d.rejected += 1;
            }
        }
    }
    (a, d)
}

/// The bits of `bytes`, lowest bit of each byte first (BytesToBits,
/// Algorithm 4).
pub fn bits(bytes: &[u8]) -> Vec<u8> {
    bytes
        .iter()
        .flat_map(|&b| (0..8).map(move |k| (b >> k) & 1))
        .collect()
}

/// Algorithm 8, SamplePolyCBD_eta: 64 * eta bytes into 256 small numbers.
/// Each number takes 2 * eta bits: eta coins counted (x), eta more
/// counted (y), and x - y kept, from -eta to eta.
pub fn sample_cbd(bytes: &[u8], eta: usize) -> Result<Vec<u32>, String> {
    if bytes.len() != 64 * eta {
        return Err(format!(
            "SamplePolyCBD with eta {eta} wants {} bytes, got {}",
            64 * eta,
            bytes.len()
        ));
    }
    let b = bits(bytes);
    let f = (0..N).map(|i| {
        let coins = &b[2 * i * eta..2 * (i + 1) * eta];
        let x: u32 = coins[..eta].iter().map(|&c| c as u32).sum();
        let y: u32 = coins[eta..].iter().map(|&c| c as u32).sum();
        (x + Q - y) % Q
    });
    Ok(f.collect())
}

/// PRF_eta(s, n) = SHAKE256(s || n), 64 * eta bytes (the standard's
/// section 4.1): one secret seed and a counter byte n give a fresh
/// stream for each row.
pub fn prf(eta: usize, s: &[u8; 32], n: u8) -> Vec<u8> {
    let mut input = s.to_vec();
    input.push(n);
    shake256(&input, 64 * eta)
}

/// One noise row: SamplePolyCBD(PRF(s, n)).
pub fn noise(eta: usize, s: &[u8; 32], n: u8) -> Vec<u32> {
    // PRF gives exactly 64 * eta bytes, so this cannot fail
    sample_cbd(&prf(eta, s, n), eta).unwrap_or_default()
}

/// The 34 bytes SampleNTT reads for entry (i, j): seed || j || i, as the
/// standard orders them (row i, column j; the column byte first).
pub fn entry_input(seed: &[u8; 32], i: u8, j: u8) -> [u8; 34] {
    let mut b = [0u8; 34];
    b[..32].copy_from_slice(seed);
    b[32] = j;
    b[33] = i;
    b
}

/// A k-by-k table of rows, every one made from the same 32-byte seed.
pub fn table(seed: &[u8; 32], k: u8) -> (Vec<Vec<Vec<u32>>>, Draws) {
    let mut d = Draws::default();
    let t = (0..k)
        .map(|i| {
            (0..k)
                .map(|j| {
                    let (row, dj) = sample_ntt(&entry_input(seed, i, j));
                    d.add(dj);
                    row
                })
                .collect()
        })
        .collect();
    (t, d)
}

/// How many of each value from -eta to eta, over `rows`.
pub fn tally(rows: &[Vec<u32>], eta: usize) -> Vec<usize> {
    let mut t = vec![0; 2 * eta + 1];
    for &x in rows.iter().flatten() {
        let v = if x > Q / 2 {
            x as i64 - Q as i64
        } else {
            x as i64
        };
        t[(v + eta as i64) as usize] += 1;
    }
    t
}

// --- Chapter 4's ring lock, with every number made from a seed ---

/// Asha's key now: the 32-byte table seed (the row is rebuilt from it)
/// and b, as before.
pub struct SeededKey {
    pub seed: [u8; 32],
    pub b: Vec<u32>,
}

/// The row a, in the NTT form, from the table seed: entry (0, 0).
pub fn row_from(seed: &[u8; 32]) -> Vec<u32> {
    sample_ntt(&entry_input(seed, 0, 0)).0
}

/// Asha's key: a from the table seed, s and e from her noise seed with
/// counters 0 and 1. a is already in the NTT form, so a·s is one NTT of
/// s, the pair products, and one NTT^-1.
pub fn seeded_keygen(
    t: &Ntt,
    table_seed: &[u8; 32],
    noise_seed: &[u8; 32],
) -> (Vec<u32>, SeededKey) {
    let a_hat = row_from(table_seed);
    let (s, e) = (noise(2, noise_seed, 0), noise(2, noise_seed, 1));
    let mut c = 0;
    let s_hat = t.forward(&s, &mut c);
    let as_ = t.inverse(&t.multiply(&a_hat, &s_hat, &mut c), &mut c);
    let b = STANDARD.add(&as_, &e);
    (
        s,
        SeededKey {
            seed: *table_seed,
            b,
        },
    )
}

/// Bhaskar's lock: r, e1 and e2 from his own seed, counters 0, 1, 2.
pub fn seeded_lock(
    t: &Ntt,
    key: &SeededKey,
    bits: &[u8],
    his_seed: &[u8; 32],
) -> ring::Locked {
    let a_hat = row_from(&key.seed);
    let r = noise(2, his_seed, 0);
    let (e1, e2) = (noise(2, his_seed, 1), noise(2, his_seed, 2));
    let mut c = 0;
    let r_hat = t.forward(&r, &mut c);
    let ar = t.inverse(&t.multiply(&a_hat, &r_hat, &mut c), &mut c);
    let br = t.mul(&key.b, &r);
    let m: Vec<u32> = bits.iter().map(|&b| b as u32 * (Q / 2)).collect();
    let u = STANDARD.add(&ar, &e1);
    let v = STANDARD.add(&STANDARD.add(&br, &e2), &m);
    ring::Locked { u, v }
}

pub fn seeded_unlock(t: &Ntt, s: &[u32], c: &ring::Locked) -> Vec<u8> {
    let left = STANDARD.sub(&c.v, &t.mul(&c.u, s));
    left.iter().map(|&h| nearer(h, Q)).collect()
}

// --- Bhaskar's quick fix, and Eshan's day of tries ---

/// Bhaskar's key: chapter 4's lock with chapter 3's ordinary generator,
/// seeded with the time in seconds when the key was made.
pub fn clock_keygen(ring: &Ring, seconds: u64) -> (Vec<u32>, Key) {
    ring::keygen(ring, 2, &mut Spinner::new(seconds))
}

/// Eshan tries every second from `from` for `count` seconds: he seeds
/// the same generator, draws a row the way Bhaskar's code does, and
/// stops at the first number that differs from the a in his file.
/// Returns the second that matches and the number of tries.
pub fn search(
    ring: &Ring,
    a: &[u32],
    from: u64,
    count: u64,
) -> Option<(u64, u64)> {
    for (tries, t) in (from..from + count).enumerate() {
        let mut r = Spinner::new(t);
        if a.iter().all(|&x| r.hour(ring.q) == x) {
            return Some((t, tries as u64 + 1));
        }
    }
    None
}

// --- A referee: a file of intermediate values for the draft standard ---

/// The numbers of a line "name = {1, 2, 3}" (the file may add " = hex"
/// after the closing brace: the same row, packed).
pub fn braces(v: &str) -> Result<Vec<u32>, String> {
    let open = v.find('{').ok_or("no {")?;
    let close = v.find('}').ok_or("no }")?;
    v[open + 1..close]
        .split(',')
        .map(|x| x.trim().parse().map_err(|_| format!("number {x:?}")))
        .collect()
}

/// The first value of `name` in a "name = value" file.
pub fn field<'a>(text: &'a str, name: &str) -> Result<&'a str, String> {
    text.lines()
        .find_map(|l| {
            let (k, v) = l.split_once(" = ")?;
            (k == name).then_some(v)
        })
        .ok_or(format!("no line {name}"))
}

pub fn seed32(hex: &str) -> Result<[u8; 32], String> {
    let b = crate::json::unhex(hex.trim())?;
    b.try_into().map_err(|_| "a seed is 32 bytes".to_string())
}

/// Entry (0, 0) of the table from the file's table seed, and the first
/// secret row from its noise seed, against the file's own numbers.
pub fn check_intermediate(text: &str, eta: usize) -> Result<[bool; 2], String> {
    let (rho, sigma) = (field(text, "ρ")?, field(text, "σ")?);
    let a00 = braces(field(text, "A[0, 0]")?)?;
    let s0 = braces(field(text, "s[0]")?)?;
    let ours_a = row_from(&seed32(rho)?);
    let ours_s = noise(eta, &seed32(sigma)?, 0);
    Ok([ours_a == a00, ours_s == s0])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tiny_chunks() {
        // Section 6.4 by hand: the first 12 bytes of the book's table row.
        // 24 3e 19: 36 + 256 * 14 = 3620, thrown away; 3 + 16 * 25 = 403.
        assert_eq!(chunks([0x24, 0x3e, 0x19]), (3620, 403));
        assert_eq!(chunks([0x72, 0x5d, 0xa7]), (3442, 2677));
        assert_eq!(chunks([0x7e, 0x95, 0xe9]), (1406, 3737));
        assert_eq!(chunks([0xa3, 0xfa, 0x1a]), (2723, 431));
        assert_eq!(chunks([0xff, 0xff, 0xff]), (4095, 4095));
    }

    #[test]
    fn tiny_row_from_the_book_seed() {
        // bedrock sample --seed 20261211: the table seed is the first 32
        // bytes of SHAKE256("bedrock chapter 6, seed 20261211").
        let b = crate::sha3::shake256(b"bedrock chapter 6, seed 20261211", 32);
        let seed: [u8; 32] = b.try_into().unwrap();
        let (row, d) = sample_ntt(&entry_input(&seed, 0, 0));
        assert_eq!(&row[..8], &[403, 2677, 1406, 2723, 431, 2890, 2056, 34]);
        assert_eq!((d.kept + d.rejected, d.rejected, d.bytes), (319, 63, 480));
    }

    #[test]
    fn your_turn() {
        // Section 6.9, exercise 1 (code/ch06-sponge/answers/README.md).
        assert_eq!(chunks([0x10, 0x4d, 0xd1]), (3344, 3348));
        assert_eq!(chunks([0x01, 0xd0, 0xcf]), (1, 3325));
        // Exercise 2: eta 3 counted over all 64 ways six coins fall.
        let mut count = [0; 7];
        for b in 0u8..64 {
            let mut bytes = vec![0u8; 192];
            bytes[0] = b;
            let v = sample_cbd(&bytes, 3).unwrap()[0];
            let v = if v > Q / 2 {
                v as i64 - Q as i64
            } else {
                v as i64
            };
            count[(v + 3) as usize] += 1;
        }
        assert_eq!(count, [1, 6, 15, 20, 15, 6, 1]);
        // Exercise 3: a day in milliseconds.
        assert_eq!(86_400u64 * 1000, 86_400_000);
    }

    #[test]
    fn tiny_cbd() {
        // One byte gives two numbers with eta 2: bits from the lowest.
        // 0xb4 = 1011 0100: bits 0,0,1,0 then 1,1,0,1.
        // (0 + 0) - (1 + 0) = -1; (1 + 1) - (0 + 1) = 1.
        let mut bytes = vec![0u8; 128];
        bytes[0] = 0xb4;
        let f = sample_cbd(&bytes, 2).unwrap();
        assert_eq!(&f[..3], &[Q - 1, 1, 0]);
        assert!(sample_cbd(&bytes, 3).is_err());
    }

    #[test]
    fn cbd_chances_by_counting() {
        // All 16 ways four coins fall: -2 once, -1 four times, 0 six.
        let mut count = [0; 5];
        for b in 0u8..16 {
            let mut bytes = vec![0u8; 128];
            bytes[0] = b;
            let v = sample_cbd(&bytes, 2).unwrap()[0];
            let v = if v > Q / 2 {
                v as i64 - Q as i64
            } else {
                v as i64
            };
            count[(v + 2) as usize] += 1;
        }
        assert_eq!(count, [1, 4, 6, 4, 1]);
    }

    #[test]
    fn sample_ntt_is_on_the_clock() {
        let (a, d) = sample_ntt(&entry_input(&[7; 32], 0, 0));
        assert_eq!(a.len(), 256);
        assert!(a.iter().all(|&x| x < Q));
        assert_eq!(d.bytes, 3 * (d.kept + d.rejected).div_ceil(2));
    }

    #[test]
    fn same_seed_same_rows() {
        let (t1, _) = table(&[1; 32], 3);
        let (t2, _) = table(&[1; 32], 3);
        let (t3, _) = table(&[2; 32], 3);
        assert_eq!(t1, t2);
        assert_ne!(t1, t3);
        assert_ne!(t1[0][1], t1[1][0]);
    }

    #[test]
    fn seeded_lock_round_trip() {
        let t = Ntt::standard();
        let (s, key) = seeded_keygen(&t, &[3; 32], &[4; 32]);
        let bits: Vec<u8> = (0..256).map(|i| (i % 3 == 0) as u8).collect();
        let c = seeded_lock(&t, &key, &bits, &[5; 32]);
        assert_eq!(seeded_unlock(&t, &s, &c), bits);
    }

    #[test]
    fn eshan_finds_the_second() {
        let (_, key) = clock_keygen(&STANDARD, 1_000_123);
        let found = search(&STANDARD, &key.a, 1_000_000, 1000);
        assert_eq!(found, Some((1_000_123, 124)));
    }
}
