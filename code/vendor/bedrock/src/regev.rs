// Copied unchanged from the PQ book's bedrock (MIT, the author's own
// code): pq-book commit 1d0ccf07582431f8ca5e8f79b09ba9f040a2516a,
// code/bedrock/src/regev.rs.

//! Chapter 3: equations with a little noise, and Regev's one-bit
//! encryption built on them (Regev, "On Lattices, Learning with Errors,
//! Random Linear Codes, and Cryptography", STOC 2005; section 5 of the
//! 2009 journal version).
//!
//! Asha's public key is a table of rows. Each row is n numbers a picked at
//! random on the q-hour clock, and one answer b = a·s + e: the row's
//! numbers times her secret s, added up, plus a small error e. To lock one
//! bit, Bhaskar adds up a random handful of rows, and adds half the clock
//! if the bit is 1. Asha takes away her part a·s and looks at what is left:
//! near 0 means 0, near half the clock means 1.
//!
//! For learning only. The numbers come from an ordinary generator with a
//! seed, so every run repeats; nothing here is fit for a real secret.

/// The q-hour clock: arithmetic that keeps only the remainder after
/// dividing by q.
fn on_clock(x: u64, q: u64) -> u32 {
    (x % q) as u32
}

/// The table and the secret on Nandini's pad (section 3.5): six rows of
/// two numbers on the 17-hour clock, the secret (3, 5), and each row's
/// error, which only Asha knows.
pub mod pad {
    pub const Q: u32 = 17;
    pub const SECRET: [u32; 2] = [3, 5];
    pub const ROWS: [[u32; 2]; 6] =
        [[1, 2], [1, 5], [4, 3], [6, 9], [11, 7], [15, 4]];
    pub const ERRORS: [i64; 6] = [1, -1, 0, 1, -1, 1];
}

/// The sizes of one Regev key: n numbers in the secret, the q-hour clock,
/// m rows in the public table, errors from -noise to +noise.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Sizes {
    pub n: usize,
    pub q: u32,
    pub m: usize,
    pub noise: u32,
}

impl Sizes {
    /// Regev's recipe (2009 version, section 5): q a prime between n^2 and
    /// 2n^2 (we take the first one), m = (1 + e)(n + 1) log2 q rows with
    /// e = 0.1, and an error width of alpha·q with alpha = 1 / (sqrt(n)
    /// log2(n)^2). bedrock draws each error evenly from -width to +width;
    /// the paper uses a rounded bell curve of the same width.
    pub fn recipe(n: usize) -> Sizes {
        let mut q = (n * n) as u32;
        while !is_prime(q) {
            q += 1;
        }
        let rows = 1.1 * (n + 1) as f64 * (q as f64).log2();
        let lg = (n as f64).log2();
        let width = q as f64 / ((n as f64).sqrt() * lg * lg);
        Sizes {
            n,
            q,
            m: rows.ceil() as usize,
            noise: width.round() as u32,
        }
    }

    /// Bits for one number on the clock: enough for q - 1.
    pub fn bits(&self) -> u32 {
        32 - (self.q - 1).leading_zeros()
    }

    /// The public key in bytes: m rows of n + 1 numbers, packed tight.
    pub fn public_key_bytes(&self) -> u64 {
        let numbers = (self.m * (self.n + 1)) as u64;
        (numbers * self.bits() as u64).div_ceil(8)
    }

    /// One locked bit in bytes: n + 1 numbers, packed tight.
    pub fn ciphertext_bytes(&self) -> u64 {
        ((self.n + 1) as u64 * self.bits() as u64).div_ceil(8)
    }
}

/// Trial division: plenty for clocks of a few hundred thousand hours.
pub fn is_prime(q: u32) -> bool {
    q >= 2
        && (2..)
            .take_while(|d| d * d <= q)
            .all(|d| !q.is_multiple_of(d))
}

/// A seeded generator (splitmix64), so that every run prints the same
/// numbers. Not a source of real secrets.
pub struct Spinner(u64);

impl Spinner {
    pub fn new(seed: u64) -> Spinner {
        Spinner(seed)
    }

    pub fn draw(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    /// An hour from 0 to q - 1, every one equally likely: draws that land
    /// in the last, incomplete block of q are thrown back.
    pub fn hour(&mut self, q: u32) -> u32 {
        let q = q as u64;
        let limit = u64::MAX - u64::MAX % q;
        loop {
            let x = self.draw();
            if x < limit {
                return (x % q) as u32;
            }
        }
    }

    /// An error from -w to +w, every one equally likely.
    pub fn error(&mut self, w: u32) -> i64 {
        self.hour(2 * w + 1) as i64 - w as i64
    }

    pub fn coin(&mut self) -> bool {
        self.draw() >> 63 == 1
    }
}

/// Asha's public key: the rows (m rows of n numbers, one after another)
/// and the answers b, one per row.
pub struct PublicKey {
    pub sizes: Sizes,
    pub rows: Vec<u32>,
    pub b: Vec<u32>,
}

impl PublicKey {
    pub fn row(&self, i: usize) -> &[u32] {
        &self.rows[i * self.sizes.n..(i + 1) * self.sizes.n]
    }
}

/// The row's numbers times the secret, added up, on the clock.
pub fn dot(a: &[u32], s: &[u32], q: u32) -> u32 {
    let sum = a
        .iter()
        .zip(s)
        .map(|(&x, &y)| x as u64 * y as u64 % q as u64);
    on_clock(sum.sum(), q as u64)
}

/// An error e (which may be below 0) as an hour on the clock.
fn hour_of(e: i64, q: u32) -> u32 {
    e.rem_euclid(q as i64) as u32
}

/// One noisy answer: b = a·s + e on the clock.
pub fn answer(a: &[u32], s: &[u32], e: i64, q: u32) -> u32 {
    on_clock(dot(a, s, q) as u64 + hour_of(e, q) as u64, q as u64)
}

/// Asha's key pair: a random secret, random rows, and noisy answers.
/// Returns the errors too, which she keeps (and the book prints).
pub fn keygen(
    sizes: Sizes,
    r: &mut Spinner,
) -> (Vec<u32>, PublicKey, Vec<i64>) {
    let Sizes { n, q, m, noise } = sizes;
    let secret: Vec<u32> = (0..n).map(|_| r.hour(q)).collect();
    let rows: Vec<u32> = (0..m * n).map(|_| r.hour(q)).collect();
    let errors: Vec<i64> = (0..m).map(|_| r.error(noise)).collect();
    let b = (0..m)
        .map(|i| answer(&rows[i * n..(i + 1) * n], &secret, errors[i], q))
        .collect();
    (secret, PublicKey { sizes, rows, b }, errors)
}

/// One locked bit: the added-up row numbers, and the added-up answer.
#[derive(Clone, Debug, PartialEq)]
pub struct Locked {
    pub a: Vec<u32>,
    pub b: u32,
}

/// Regev (2005): add up the rows in the handful; for a 1, also add half
/// the clock (q/2 rounded down).
pub fn lock(pk: &PublicKey, handful: &[usize], bit: u8) -> Locked {
    let (n, q) = (pk.sizes.n, pk.sizes.q as u64);
    let mut a = vec![0u64; n];
    let mut b = bit as u64 * (q / 2);
    for &i in handful {
        for (sum, &x) in a.iter_mut().zip(pk.row(i)) {
            *sum += x as u64;
        }
        b += pk.b[i] as u64;
    }
    Locked {
        a: a.into_iter().map(|x| on_clock(x, q)).collect(),
        b: on_clock(b, q),
    }
}

/// A random handful: each row in or out, with a fair coin.
pub fn handful(m: usize, r: &mut Spinner) -> Vec<usize> {
    (0..m).filter(|_| r.coin()).collect()
}

/// Asha's side: take away her part a·s; what is left is the noise, or
/// half the clock plus the noise. Returns what is left and the bit.
pub fn unlock(secret: &[u32], c: &Locked, q: u32) -> (u32, u8) {
    let left =
        on_clock(c.b as u64 + (q - dot(&c.a, secret, q)) as u64, q as u64);
    (left, nearer(left, q))
}

/// Rounding to 0 or q/2: 0 if the hour is closer to 0 than to half the
/// clock, otherwise 1 (Regev's rule; a tie counts as 1).
pub fn nearer(hour: u32, q: u32) -> u8 {
    let half = q / 2;
    let to_zero = hour.min(q - hour);
    let to_half = hour.abs_diff(half);
    if to_zero < to_half { 0 } else { 1 }
}

/// The distance of an hour from 0 on the clock, with its sign: the
/// noise, read back as a small number above or below 0.
pub fn signed(hour: u32, q: u32) -> i64 {
    if hour <= q / 2 {
        hour as i64
    } else {
        hour as i64 - q as i64
    }
}

/// The number that gives 1 when multiplied by a on the q-hour clock, by
/// Euclid's method (chapter 2), keeping track of how a and q combine.
pub fn inverse(a: u32, q: u32) -> Option<u32> {
    let (mut r0, mut r1) = (q as i64, a as i64);
    let (mut t0, mut t1) = (0i64, 1i64);
    while r1 != 0 {
        let k = r0 / r1;
        (r0, r1) = (r1, r0 - k * r1);
        (t0, t1) = (t1, t0 - k * t1);
    }
    (r0 == 1).then(|| t0.rem_euclid(q as i64) as u32)
}

/// School elimination on the clock: solve n rows for n unknowns. Uses the
/// first n rows of the table and ignores any noise. Returns the answer and
/// the number of multiplications it took, or None if the rows do not pin
/// the answer down.
pub fn eliminate(pk: &PublicKey) -> Option<(Vec<u32>, u64)> {
    let (n, q) = (pk.sizes.n, pk.sizes.q as u64);
    // n rows of n numbers, then the answer, as one wide row each
    let mut t: Vec<Vec<u64>> = (0..n)
        .map(|i| {
            let mut row: Vec<u64> =
                pk.row(i).iter().map(|&x| x as u64).collect();
            row.push(pk.b[i] as u64);
            row
        })
        .collect();
    let mut steps = 0u64;
    for col in 0..n {
        let pivot = (col..n).find(|&i| t[i][col] != 0)?;
        t.swap(col, pivot);
        let inv = inverse(t[col][col] as u32, q as u32)? as u64;
        for x in t[col].iter_mut() {
            *x = *x * inv % q;
            steps += 1;
        }
        let top = t[col].clone();
        for (i, row) in t.iter_mut().enumerate() {
            let k = row[col];
            if i == col {
                continue;
            }
            // row = row - k * top, on the clock
            for (x, &y) in row.iter_mut().zip(&top) {
                *x = (*x + q - k * y % q) % q;
                steps += 1;
            }
        }
    }
    Some((t.iter().map(|row| row[n] as u32).collect(), steps))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pad_key() -> PublicKey {
        let rows: Vec<u32> = pad::ROWS.iter().flatten().copied().collect();
        let b = pad::ROWS
            .iter()
            .zip(pad::ERRORS)
            .map(|(a, e)| answer(a, &pad::SECRET, e, pad::Q))
            .collect();
        let sizes = Sizes {
            n: 2,
            q: pad::Q,
            m: 6,
            noise: 1,
        };
        PublicKey { sizes, rows, b }
    }

    #[test]
    fn tiny_clock() {
        // section 3.2: the clean answers; section 3.3: the noisy ones
        let clean: Vec<u32> =
            pad::ROWS.iter().map(|a| dot(a, &pad::SECRET, 17)).collect();
        assert_eq!(clean, [13, 11, 10, 12, 0, 14]);
        let pk = pad_key();
        assert_eq!(pk.b, [14, 10, 10, 13, 16, 15]);
        // section 3.5: rows 1, 3 and 4 lock a 1; rows 2, 5 and 6 lock a 0
        let one = lock(&pk, &[0, 2, 3], 1);
        assert_eq!(
            one,
            Locked {
                a: vec![11, 14],
                b: 11
            }
        );
        assert_eq!(unlock(&pad::SECRET, &one, 17), (10, 1));
        let zero = lock(&pk, &[1, 4, 5], 0);
        assert_eq!(
            zero,
            Locked {
                a: vec![10, 16],
                b: 7
            }
        );
        assert_eq!(unlock(&pad::SECRET, &zero, 17), (16, 0));
        // the dial: 0 near 0, 1 near 8, a tie (hour 4) counts as 1
        let ones: Vec<u32> = (0..17).filter(|&h| nearer(h, 17) == 1).collect();
        assert_eq!(ones, (4..=12).collect::<Vec<u32>>());
        assert_eq!(inverse(3, 17), Some(6));
    }

    #[test]
    fn elimination_on_the_pad() {
        // clean rows 1 and 2 give the secret; noisy ones give (11, 10)
        let mut pk = pad_key();
        pk.sizes.n = 2;
        let (s, _) = eliminate(&pk).unwrap();
        assert_eq!(s, [11, 10]);
        pk.b = vec![13, 11, 10, 12, 0, 14];
        let (s, _) = eliminate(&pk).unwrap();
        assert_eq!(s, pad::SECRET);
    }

    #[test]
    fn every_handful_on_the_pad() {
        // all 64 handfuls of the six rows, both bits: every one comes back
        let pk = pad_key();
        for mask in 0u32..64 {
            let h: Vec<usize> = (0..6).filter(|i| mask >> i & 1 == 1).collect();
            for bit in [0, 1] {
                let c = lock(&pk, &h, bit);
                assert_eq!(unlock(&pad::SECRET, &c, 17).1, bit);
            }
        }
    }

    #[test]
    fn regev_recipe_sizes() {
        let s = Sizes::recipe(512);
        assert_eq!(
            s,
            Sizes {
                n: 512,
                q: 262147,
                m: 10158,
                noise: 143
            }
        );
        assert_eq!(s.bits(), 19);
        assert_eq!(s.public_key_bytes(), 12_376_254);
        assert_eq!(s.ciphertext_bytes(), 1219);
        let s = Sizes::recipe(256);
        assert_eq!((s.q, s.m, s.noise), (65537, 4524, 64));
        assert_eq!(s.public_key_bytes(), 2_470_670);
    }

    #[test]
    fn no_noise_falls_to_elimination() {
        let sizes = Sizes {
            noise: 0,
            ..Sizes::recipe(16)
        };
        let (secret, pk, _) = keygen(sizes, &mut Spinner::new(7));
        assert_eq!(eliminate(&pk).unwrap().0, secret);
        let sizes = Sizes::recipe(16);
        let (secret, pk, _) = keygen(sizes, &mut Spinner::new(7));
        assert_ne!(eliminate(&pk).unwrap().0, secret);
    }

    #[test]
    fn round_trip_at_a_small_size() {
        let mut r = Spinner::new(20261211);
        let (secret, pk, _) = keygen(Sizes::recipe(32), &mut r);
        for i in 0..200 {
            let bit = (i % 2) as u8;
            let h = handful(pk.sizes.m, &mut r);
            let c = lock(&pk, &h, bit);
            assert_eq!(unlock(&secret, &c, pk.sizes.q).1, bit);
        }
    }

    #[test]
    fn your_turn() {
        // code/ch03-noisy/answers/README.md, exercise 1: (2, 7; 15)
        let c = Locked {
            a: vec![2, 7],
            b: 15,
        };
        assert_eq!(unlock(&pad::SECRET, &c, 17), (8, 1));
        assert_eq!(lock(&pad_key(), &[0, 1], 1), c);
    }
}
