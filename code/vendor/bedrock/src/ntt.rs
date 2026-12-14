// Copied unchanged from the PQ book's bedrock (MIT, the author's own
// code): pq-book commit 1d0ccf07582431f8ca5e8f79b09ba9f040a2516a,
// code/bedrock/src/ntt.rs.

//! Chapter 5: fast multiplication (the NTT).
//!
//! A polynomial's coefficients are one way to write it down; its values at
//! the points where x^n = -1 really holds are another, and in that second
//! form multiplying is one small multiplication per point. The butterfly
//! gets there in n/2 multiplications a layer, halving the problem each
//! time.
//!
//! On the 3329-hour clock the standard (NIST's key-exchange standard of
//! 13 August 2024, FIPS 203, section 4.3) cannot go all the way to single
//! points: 17 comes back to 1 after 256 steps, and no number comes back
//! after 512. So its transform stops at pairs, and the last step multiplies
//! pairs (Algorithms 9 to 12, followed line by line below). The same code
//! runs Nandini's pad: 4 numbers on the 17-hour clock, all the way down
//! with 2, or stopping at pairs with 4.
//!
//! For learning only: `%` divides by q, which fast libraries avoid; never
//! for a real secret.

use crate::regev::Spinner;
use crate::ring::{Key, Locked, Ring, once};

/// The transform for one size of row, one clock and one special number.
#[derive(Clone, Debug, PartialEq)]
pub struct Ntt {
    pub n: usize,
    pub q: u32,
    /// The special number: its powers come back to 1 after n steps (when
    /// stopping at pairs) or 2n steps (all the way down).
    pub zeta: u32,
    /// Stop at pairs (the standard), or go down to single numbers.
    pub pairs: bool,
    /// zeta^BitRev(i) for each i: one number per group of butterflies.
    pub zetas: Vec<u32>,
    /// zeta^(2 BitRev(i) + 1): what x^2 is in pair i, for the base case.
    pub gammas: Vec<u32>,
}

/// Read i's lowest `bits` bits backwards: BitRev7(1) = 64, as 0000001
/// read from the other end is 1000000.
pub fn bit_rev(i: usize, bits: u32) -> usize {
    (0..bits).fold(0, |r, k| r | ((i >> k) & 1) << (bits - 1 - k))
}

pub fn pow_mod(base: u32, exp: u64, q: u32) -> u32 {
    let (mut r, mut b, mut e) = (1u64, base as u64 % q as u64, exp);
    while e > 0 {
        if e & 1 == 1 {
            r = r * b % q as u64;
        }
        b = b * b % q as u64;
        e >>= 1;
    }
    r as u32
}

/// One small multiplication on the clock, counted. For q = 3329 the
/// remainder is found without a division (chapter 9): x / 3329 is about
/// x * 1290167 / 2^32, a guess that is right or one too small, so one
/// subtraction of q at most finishes the job. For ML-DSA's 8380417
/// hours (chapter 12) the remainder is by a number fixed when the program
/// is built, which the compiler turns into multiplications and shifts, no
/// divide instruction. Other clocks (the pad's 17 hours) keep `%`: they
/// hold no secrets.
fn mul(a: u32, b: u32, q: u32, count: &mut u64) -> u32 {
    *count += 1;
    let x = a as u64 * b as u64;
    if q == 3329 {
        let guess = (x * 1_290_167) >> 32;
        once((x - guess * 3329) as u32, 3329)
    } else if q == 8_380_417 {
        (x % 8_380_417) as u32
    } else {
        (x % q as u64) as u32
    }
}

/// Adding on the clock needs no division: a + b is less than 2q. Chapter 9
/// takes out the `if` too (`ring::once`).
fn add(a: u32, b: u32, q: u32) -> u32 {
    once(a + b, q)
}

fn sub(a: u32, b: u32, q: u32) -> u32 {
    add(a, q - b, q)
}

impl Ntt {
    /// The standard's transform: 256 numbers on the 3329-hour clock,
    /// zeta = 17, stopping at pairs.
    pub fn standard() -> Ntt {
        Ntt::new(256, 3329, 17, true)
    }

    /// Nandini's pad, all the way down: 4 numbers on the 17-hour clock,
    /// zeta = 2 (its powers come back to 1 after 8 steps).
    pub fn pad() -> Ntt {
        Ntt::new(4, 17, 2, false)
    }

    /// Nandini's pad, stopping at pairs as the standard does: zeta = 4
    /// (4^2 = 16, which is -1, so 4 comes back to 1 after 4 steps).
    pub fn pad_pairs() -> Ntt {
        Ntt::new(4, 17, 4, true)
    }

    pub fn new(n: usize, q: u32, zeta: u32, pairs: bool) -> Ntt {
        let groups = if pairs { n / 2 } else { n };
        let bits = groups.trailing_zeros();
        let zetas = (0..groups)
            .map(|i| pow_mod(zeta, bit_rev(i, bits) as u64, q))
            .collect();
        let gammas = if pairs {
            let g = |i| pow_mod(zeta, 2 * bit_rev(i, bits) as u64 + 1, q);
            (0..n / 2).map(g).collect()
        } else {
            Vec::new()
        };
        Ntt {
            n,
            q,
            zeta,
            pairs,
            zetas,
            gammas,
        }
    }

    /// The smallest half the butterflies reach: 2 (pairs) or 1.
    fn last(&self) -> usize {
        if self.pairs { 2 } else { 1 }
    }

    /// What NTT^-1 multiplies by at the end: 1 / (number of groups),
    /// 128^-1 = 3303 on the 3329-hour clock.
    pub fn scale(&self) -> u32 {
        let groups = (self.n / self.last()) as u64;
        pow_mod(groups as u32, self.q as u64 - 2, self.q)
    }

    /// Algorithm 9, NTT: layers of butterflies, halves of 128, 64, ..., 2.
    pub fn forward(&self, f: &[u32], count: &mut u64) -> Vec<u32> {
        let (n, q) = (self.n, self.q);
        let mut f = f.to_vec();
        let mut i = 1;
        let mut len = n / 2;
        while len >= self.last() {
            for start in (0..n).step_by(2 * len) {
                let zeta = self.zetas[i];
                i += 1;
                for j in start..start + len {
                    // the butterfly: (u, v) becomes (u + zeta v, u - zeta v)
                    let t = mul(zeta, f[j + len], q, count);
                    f[j + len] = sub(f[j], t, q);
                    f[j] = add(f[j], t, q);
                }
            }
            len /= 2;
        }
        f
    }

    /// Algorithm 10, lines 1 to 13: the butterflies run backwards. Each
    /// layer leaves every number twice too big; `inverse` fixes that.
    pub fn inverse_layers(&self, f: &[u32], count: &mut u64) -> Vec<u32> {
        let (n, q) = (self.n, self.q);
        let mut f = f.to_vec();
        let mut i = self.zetas.len() - 1;
        let mut len = self.last();
        while len <= n / 2 {
            for start in (0..n).step_by(2 * len) {
                let zeta = self.zetas[i];
                i -= 1;
                for j in start..start + len {
                    let t = f[j];
                    f[j] = add(t, f[j + len], q);
                    f[j + len] = mul(zeta, sub(f[j + len], t, q), q, count);
                }
            }
            len *= 2;
        }
        f
    }

    /// Algorithm 10, NTT^-1: the layers, then every number times 3303.
    pub fn inverse(&self, f: &[u32], count: &mut u64) -> Vec<u32> {
        let scale = self.scale();
        let f = self.inverse_layers(f, count);
        f.iter().map(|&x| mul(x, scale, self.q, count)).collect()
    }

    /// Algorithm 11, MultiplyNTTs: pair i times pair i, with x^2 = gamma_i.
    /// All the way down, it is one number times one number.
    pub fn multiply(&self, f: &[u32], g: &[u32], count: &mut u64) -> Vec<u32> {
        if !self.pairs {
            let each = f.iter().zip(g);
            return each.map(|(&a, &b)| mul(a, b, self.q, count)).collect();
        }
        let mut h = Vec::with_capacity(self.n);
        for (i, &gamma) in self.gammas.iter().enumerate() {
            let (a, b) = (&f[2 * i..2 * i + 2], &g[2 * i..2 * i + 2]);
            let (c0, c1) = base_case(a, b, gamma, self.q, count);
            h.extend([c0, c1]);
        }
        h
    }

    /// A whole product the NTT way: both rows across, multiply, back.
    pub fn mul_counted(&self, a: &[u32], b: &[u32]) -> (Vec<u32>, u64) {
        let mut count = 0;
        let (fa, fb) =
            (self.forward(a, &mut count), self.forward(b, &mut count));
        let h = self.multiply(&fa, &fb, &mut count);
        (self.inverse(&h, &mut count), count)
    }

    pub fn mul(&self, a: &[u32], b: &[u32]) -> Vec<u32> {
        self.mul_counted(a, b).0
    }
}

/// Algorithm 12, BaseCaseMultiply: (a0 + a1 x)(b0 + b1 x) where x^2 counts
/// as gamma. Five small multiplications.
pub fn base_case(
    a: &[u32],
    b: &[u32],
    gamma: u32,
    q: u32,
    count: &mut u64,
) -> (u32, u32) {
    let a1b1 = mul(a[1], b[1], q, count);
    let c0 = add(mul(a[0], b[0], q, count), mul(a1b1, gamma, q, count), q);
    let c1 = add(mul(a[0], b[1], q, count), mul(a[1], b[0], q, count), q);
    (c0, c1)
}

/// The value of a polynomial at one point on the clock (Nandini's
/// readings, section 5.2): a0 + a1 p + a2 p^2 + ...
pub fn value_at(a: &[u32], p: u32, q: u32) -> u32 {
    let mut power = 1u64;
    let mut sum = 0u64;
    for &c in a {
        sum = (sum + c as u64 * power) % q as u64;
        power = power * p as u64 % q as u64;
    }
    sum as u32
}

/// A way to multiply two rows: `ring.mul` (schoolbook) or `t.mul` (NTT).
pub type Mul<'a> = &'a dyn Fn(&[u32], &[u32]) -> Vec<u32>;

/// Chapter 4's ring lock with the multiplying passed in: the same steps as
/// `ring::keygen`, `ring::lock` and `ring::unlock`, drawing the same
/// numbers in the same order.
pub fn keygen(
    mul: Mul,
    ring: &Ring,
    w: u32,
    r: &mut Spinner,
) -> (Vec<u32>, Key) {
    let a = ring.random(r);
    let (s, e) = (ring.small(w, r), ring.small(w, r));
    let b = ring.add(&mul(&a, &s), &e);
    (s, Key { a, b })
}

pub fn lock(
    mul: Mul,
    ring: &Ring,
    key: &Key,
    bits: &[u8],
    small: [&[u32]; 3],
) -> Locked {
    let [r, e1, e2] = small;
    let half = ring.q / 2;
    let m: Vec<u32> = bits.iter().map(|&b| b as u32 * half).collect();
    let u = ring.add(&mul(&key.a, r), e1);
    let v = ring.add(&ring.add(&mul(&key.b, r), e2), &m);
    Locked { u, v }
}

pub fn unlock(mul: Mul, ring: &Ring, s: &[u32], c: &Locked) -> Vec<u8> {
    let left = ring.sub(&c.v, &mul(&c.u, s));
    left.iter()
        .map(|&h| crate::regev::nearer(h, ring.q))
        .collect()
}

/// The two tables of the standard's Appendix A, read from the copy in
/// `bedrock/tests/appendix-a.txt`: (zetas, gammas), each 128 numbers,
/// the gammas' minus signs turned into hours (-17 is q - 17).
pub fn read_appendix_a(text: &str, q: u32) -> Result<[Vec<u32>; 2], String> {
    let mut tables: [Vec<u32>; 2] = [Vec::new(), Vec::new()];
    let mut at = None;
    for (k, line) in text.lines().enumerate() {
        let line = line.trim();
        match line {
            "" => continue,
            _ if line.starts_with('#') => continue,
            "zetas" => at = Some(0),
            "gammas" => at = Some(1),
            _ => {
                let t = at
                    .ok_or(format!("line {}: a number before a name", k + 1))?;
                for word in line.split_whitespace() {
                    let x: i64 = word.parse().map_err(|_| {
                        format!("line {}: not a number: {word}", k + 1)
                    })?;
                    tables[t].push(x.rem_euclid(q as i64) as u32);
                }
            }
        }
    }
    match tables.iter().map(Vec::len).collect::<Vec<_>>()[..] {
        [128, 128] => Ok(tables),
        [z, g] => {
            Err(format!("want 128 zetas and 128 gammas, found {z} and {g}"))
        }
        _ => unreachable!(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::regev::Spinner;
    use crate::ring::{PAD, STANDARD};

    const A: [u32; 4] = [3, 1, 4, 2];
    const S: [u32; 4] = [1, 2, 0, 1];

    /// Every number sections 5.2 to 5.6 work on the pad.
    #[test]
    fn tiny_clock() {
        // 5.2: the points where x^4 = -1, and the readings
        let points: Vec<u32> =
            (0..17).filter(|&x| pow_mod(x, 4, 17) == 16).collect();
        assert_eq!(points, vec![2, 8, 9, 15]);
        let powers: Vec<u32> = (1..=8).map(|k| pow_mod(2, k, 17)).collect();
        assert_eq!(powers, vec![2, 4, 8, 16, 15, 13, 9, 1]);
        let ra: Vec<u32> =
            points.iter().map(|&p| value_at(&A, p, 17)).collect();
        let rs: Vec<u32> =
            points.iter().map(|&p| value_at(&S, p, 17)).collect();
        assert_eq!(ra, vec![3, 16, 9, 1]);
        assert_eq!(rs, vec![13, 2, 0, 6]);
        let product = PAD.mul(&A, &S);
        assert_eq!(product, vec![15, 3, 4, 13]);
        let rp: Vec<u32> =
            points.iter().map(|&p| value_at(&product, p, 17)).collect();
        assert_eq!(rp, vec![5, 15, 0, 6]);
        // 5.4: the butterflies, all the way down, outputs at 2, 15, 8, 9
        let full = Ntt::pad();
        assert_eq!(full.zetas, vec![1, 4, 2, 8]);
        let mut count = 0;
        assert_eq!(full.forward(&A, &mut count), vec![3, 1, 16, 9]);
        assert_eq!(count, 4);
        assert_eq!(full.forward(&S, &mut 0), vec![13, 6, 2, 0]);
        assert_eq!(
            full.multiply(&[3, 1, 16, 9], &[13, 6, 2, 0], &mut 0),
            vec![5, 6, 15, 0]
        );
        assert_eq!(full.scale(), 13);
        assert_eq!(full.inverse(&[5, 6, 15, 0], &mut 0), vec![15, 3, 4, 13]);
        // 5.6: stopping at pairs, with x^2 = 4 and x^2 = 13
        let half = Ntt::pad_pairs();
        assert_eq!(half.zetas, vec![1, 4]);
        assert_eq!(half.gammas, vec![4, 13]);
        assert_eq!(half.forward(&A, &mut 0), vec![2, 9, 4, 10]);
        assert_eq!(half.forward(&S, &mut 0), vec![1, 6, 1, 15]);
        let mut count = 0;
        assert_eq!(base_case(&[2, 9], &[1, 6], 4, 17, &mut count), (14, 4));
        assert_eq!(count, 5);
        assert_eq!(base_case(&[4, 10], &[1, 15], 13, 17, &mut 0), (16, 2));
        assert_eq!(
            half.inverse_layers(&[14, 4, 16, 2], &mut 0),
            vec![13, 6, 8, 9]
        );
        assert_eq!(half.scale(), 9);
        assert_eq!(half.mul(&A, &S), vec![15, 3, 4, 13]);
    }

    /// Chapter 9: the division-free remainder agrees with `%` for every
    /// product of two hours on the 3329-hour clock.
    #[test]
    fn mul_without_division() {
        let mut c = 0;
        for a in 0..3329 {
            for b in 0..3329 {
                let want = (a as u64 * b as u64 % 3329) as u32;
                assert_eq!(mul(a, b, 3329, &mut c), want);
            }
        }
        // the largest product, 3328 * 3328, and every sum below 2q
        assert_eq!(mul(3328, 3328, 3329, &mut c), 1);
        for s in 0..2 * 3329 {
            assert_eq!(once(s, 3329), s % 3329);
        }
    }

    #[test]
    fn bit_reversal() {
        assert_eq!(bit_rev(1, 7), 64);
        assert_eq!(bit_rev(3, 3), 6);
        assert_eq!(bit_rev(64, 7), 1);
        assert_eq!(bit_rev(127, 7), 127);
    }

    #[test]
    fn seventeen_at_the_standard_size() {
        assert_eq!(pow_mod(17, 128, 3329), 3328);
        assert_eq!(pow_mod(17, 256, 3329), 1);
        let t = Ntt::standard();
        assert_eq!(t.zetas.len(), 128);
        assert_eq!(t.zetas[..4], [1, 1729, 2580, 3289]);
        assert_eq!(t.scale(), 3303);
        // no number on the 3329-hour clock comes back after exactly 512
        let found = (2..3329)
            .any(|x| pow_mod(x, 512, 3329) == 1 && pow_mod(x, 256, 3329) != 1);
        assert!(!found);
    }

    #[test]
    fn agrees_with_schoolbook() {
        let t = Ntt::standard();
        let mut r = Spinner::new(5);
        for _ in 0..50 {
            let (a, b) = (STANDARD.random(&mut r), STANDARD.random(&mut r));
            assert_eq!(t.mul(&a, &b), STANDARD.mul(&a, &b));
        }
    }

    #[test]
    fn round_trip() {
        let t = Ntt::standard();
        let mut r = Spinner::new(6);
        for _ in 0..50 {
            let f = STANDARD.random(&mut r);
            assert_eq!(t.inverse(&t.forward(&f, &mut 0), &mut 0), f);
        }
    }

    #[test]
    fn counts() {
        let t = Ntt::standard();
        let mut c = 0;
        t.forward(&[1; 256], &mut c);
        assert_eq!(c, 896);
        let (_, all) = t.mul_counted(&[1; 256], &[1; 256]);
        assert_eq!(all, 896 + 896 + 640 + 896 + 256);
    }

    /// The "Your turn" answers (code/ch05-ntt/answers/).
    #[test]
    fn your_turn() {
        // 1: a second product on the pad, both ways
        let (a, b) = ([1, 2, 3, 4], [1, 1, 0, 0]);
        assert_eq!(Ntt::pad().forward(&a, &mut 0), vec![15, 11, 13, 16]);
        assert_eq!(Ntt::pad().mul(&a, &b), PAD.mul(&a, &b));
        // 2: on the 13-hour clock, x^4 = -1 has no answer, x^2 = -1 has
        let fourth: Vec<u32> =
            (0..13).filter(|&x| pow_mod(x, 4, 13) == 12).collect();
        let second: Vec<u32> =
            (0..13).filter(|&x| pow_mod(x, 2, 13) == 12).collect();
        assert!(fourth.is_empty());
        assert_eq!(second, vec![5, 8]);
        let t = Ntt::new(4, 13, 5, true);
        let ring = crate::ring::Ring { q: 13, ..PAD };
        assert_eq!(t.mul(&A, &S), ring.mul(&A, &S));
    }
}
