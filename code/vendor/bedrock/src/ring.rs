// Copied unchanged from the PQ book's bedrock (MIT, the author's own
// code): pq-book commit 1d0ccf07582431f8ca5e8f79b09ba9f040a2516a,
// code/bedrock/src/ring.rs.

//! Chapter 4: polynomials that wrap around.
//!
//! A polynomial here is a row of n numbers on the q-hour clock, its
//! coefficients: [3, 1, 4, 2] is 3 + x + 4x^2 + 2x^3. Multiplying by x moves
//! every number one place along, and the number that falls off the end
//! comes back at the front with its sign flipped, because x^n = -1 (the
//! wrap of x^n + 1, the one in NIST's key-exchange standard of August 2024,
//! section 2.3). Bhaskar's plain wrap, x^n = +1, is kept beside it so the
//! chapter can show what it gives away.
//!
//! The toy encryption at the end is the ring version of chapter 3's Regev
//! lock (Lyubashevsky, Peikert and Regev, EUROCRYPT 2010, section 1.1): it
//! locks n bits at once. For learning only, never for a real secret.

use crate::regev::Spinner;

/// What happens to a number that falls off the end of the row.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Wrap {
    /// x^n = -1: it comes back at the front with its sign flipped.
    Flip,
    /// x^n = +1: it comes back unchanged (Bhaskar's quick fix).
    Plain,
}

/// Rows of n numbers on the q-hour clock, with a wrap.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Ring {
    pub n: usize,
    pub q: u32,
    pub wrap: Wrap,
}

/// The sizes the standard uses: 256 numbers on the 3329-hour clock.
pub const STANDARD: Ring = Ring {
    n: 256,
    q: 3329,
    wrap: Wrap::Flip,
};

/// Nandini's pad: 4 numbers on the 17-hour clock.
pub const PAD: Ring = Ring {
    n: 4,
    q: 17,
    wrap: Wrap::Flip,
};

/// s mod q for s below 2q, with no division and no `if` (chapter 9):
/// subtract q, and add it back when that went below zero. The top bit of
/// s - q says which, and becomes a mask of all ones or all zeros.
pub fn once(s: u32, q: u32) -> u32 {
    let t = s.wrapping_sub(q);
    let mask = 0u32.wrapping_sub(t >> 31);
    t.wrapping_add(q & mask)
}

impl Ring {
    pub fn plain(self) -> Ring {
        Ring {
            wrap: Wrap::Plain,
            ..self
        }
    }

    /// A small number (-2, -1, 0, ...) as an hour: -1 is q - 1.
    pub fn hour(&self, x: i64) -> u32 {
        x.rem_euclid(self.q as i64) as u32
    }

    /// An hour read as the nearest small number: q - 1 is -1.
    pub fn signed(&self, h: u32) -> i64 {
        crate::regev::signed(h, self.q)
    }

    pub fn from_small(&self, xs: &[i64]) -> Vec<u32> {
        xs.iter().map(|&x| self.hour(x)).collect()
    }

    pub fn add(&self, a: &[u32], b: &[u32]) -> Vec<u32> {
        a.iter()
            .zip(b)
            .map(|(&x, &y)| once(x + y, self.q))
            .collect()
    }

    pub fn sub(&self, a: &[u32], b: &[u32]) -> Vec<u32> {
        a.iter()
            .zip(b)
            .map(|(&x, &y)| once(x + self.q - y, self.q))
            .collect()
    }

    /// Times x: every number one place along; the last comes back first,
    /// flipped (x^n = -1) or not (x^n = +1).
    pub fn times_x(&self, a: &[u32]) -> Vec<u32> {
        let last = a[self.n - 1];
        let back = match self.wrap {
            Wrap::Flip => (self.q - last) % self.q,
            Wrap::Plain => last,
        };
        std::iter::once(back)
            .chain(a[..self.n - 1].iter().copied())
            .collect()
    }

    /// School long multiplication, before any wrapping: 2n - 1 numbers,
    /// kept whole, and a count of the small multiplications it took.
    pub fn long_product(&self, a: &[u32], b: &[u32]) -> (Vec<u64>, u64) {
        let mut long = vec![0u64; 2 * self.n - 1];
        let mut count = 0u64;
        for (i, &x) in a.iter().enumerate() {
            for (j, &y) in b.iter().enumerate() {
                long[i + j] += x as u64 * y as u64;
                count += 1;
            }
        }
        (long, count)
    }

    /// Fold the long product back to n numbers: x^(n + k) is x^k with its
    /// sign flipped (or not, with the plain wrap).
    pub fn fold(&self, long: &[u64]) -> Vec<u32> {
        let q = self.q as u64;
        (0..self.n)
            .map(|k| {
                let low = long[k] % q;
                let high = long.get(k + self.n).map_or(0, |h| h % q);
                let c = match self.wrap {
                    Wrap::Flip => low + q - high,
                    Wrap::Plain => low + high,
                };
                (c % q) as u32
            })
            .collect()
    }

    /// Schoolbook multiplication: every number of a times every number
    /// of b (n * n of them), then the fold.
    pub fn mul_counted(&self, a: &[u32], b: &[u32]) -> (Vec<u32>, u64) {
        let (long, count) = self.long_product(a, b);
        (self.fold(&long), count)
    }

    pub fn mul(&self, a: &[u32], b: &[u32]) -> Vec<u32> {
        self.mul_counted(a, b).0
    }

    /// The shifted-rows table of a: row j is a times x^j.
    pub fn table(&self, a: &[u32]) -> Vec<Vec<u32>> {
        let mut rows = vec![a.to_vec()];
        for _ in 1..self.n {
            let next = self.times_x(rows.last().unwrap());
            rows.push(next);
        }
        rows
    }

    /// The table way: add up row j of a's table s[j] times, column by
    /// column. It gives the same answer as `mul`.
    pub fn mul_by_table(&self, a: &[u32], s: &[u32]) -> Vec<u32> {
        let q = self.q as u64;
        let mut out = vec![0u64; self.n];
        for (row, &w) in self.table(a).iter().zip(s) {
            for (o, &x) in out.iter_mut().zip(row) {
                *o = (*o + x as u64 * w as u64) % q;
            }
        }
        out.into_iter().map(|x| x as u32).collect()
    }

    /// The row's numbers added up: the polynomial's value at x = 1.
    pub fn at_one(&self, a: &[u32]) -> u32 {
        (a.iter().map(|&x| x as u64).sum::<u64>() % self.q as u64) as u32
    }

    /// Bits for one number on the clock: enough for q - 1.
    pub fn bits(&self) -> u32 {
        32 - (self.q - 1).leading_zeros()
    }

    /// One polynomial in bytes, packed tight: 256 * 12 / 8 = 384.
    pub fn poly_bytes(&self) -> usize {
        (self.n * self.bits() as usize).div_ceil(8)
    }

    pub fn random(&self, r: &mut Spinner) -> Vec<u32> {
        (0..self.n).map(|_| r.hour(self.q)).collect()
    }

    /// Small numbers from -w to w, each equally likely, as hours.
    pub fn small(&self, w: u32, r: &mut Spinner) -> Vec<u32> {
        (0..self.n).map(|_| self.hour(r.error(w))).collect()
    }
}

/// Asha's public key: a row a picked at random, and b = a·s + e.
pub struct Key {
    pub a: Vec<u32>,
    pub b: Vec<u32>,
}

/// Bhaskar's locked message: u = a·r + e1 and v = b·r + e2 + half·m.
pub struct Locked {
    pub u: Vec<u32>,
    pub v: Vec<u32>,
}

/// Asha's key, with her secret s and error e drawn from -w to w.
pub fn keygen(ring: &Ring, w: u32, r: &mut Spinner) -> (Vec<u32>, Key) {
    let a = ring.random(r);
    let (s, e) = (ring.small(w, r), ring.small(w, r));
    let b = ring.add(&ring.mul(&a, &s), &e);
    (s, Key { a, b })
}

/// Lock n bits at once (Lyubashevsky, Peikert, Regev 2010): Bhaskar's
/// handful r is a small polynomial, and he adds noise of his own, e1 and
/// e2, because n shifted rows are too few to hide which ones he added.
pub fn lock(ring: &Ring, key: &Key, bits: &[u8], small: [&[u32]; 3]) -> Locked {
    let [r, e1, e2] = small;
    let half = ring.q / 2;
    let m: Vec<u32> = bits.iter().map(|&b| b as u32 * half).collect();
    let u = ring.add(&ring.mul(&key.a, r), e1);
    let v = ring.add(&ring.add(&ring.mul(&key.b, r), e2), &m);
    Locked { u, v }
}

/// Take away Asha's part, u·s, and read each number on the dial
/// (chapter 3's rounding: nearer 0 reads 0, nearer half the clock 1).
pub fn unlock(ring: &Ring, s: &[u32], c: &Locked) -> (Vec<u32>, Vec<u8>) {
    let left = ring.sub(&c.v, &ring.mul(&c.u, s));
    let bits = left.iter().map(|&h| crate::regev::nearer(h, ring.q));
    (left.clone(), bits.collect())
}

/// Eshan's sum trick: with the plain wrap, b(1) = a(1)·s(1) + e(1). He
/// tries every sum t from -limit to limit and keeps the one where t and
/// the leftover b(1) - a(1)·t are together closest to 0.
pub fn guess_sum(ring: &Ring, key: &Key, limit: i64) -> i64 {
    let (a1, b1) = (ring.at_one(&key.a) as i64, ring.at_one(&key.b) as i64);
    (-limit..=limit)
        .min_by_key(|&t| {
            let left = ring.signed(ring.hour(b1 - a1 * t));
            t * t + left * left
        })
        .unwrap_or(0)
}

/// The secret's numbers added up, as a whole number (not on the clock).
pub fn sum_of(ring: &Ring, s: &[u32]) -> i64 {
    s.iter().map(|&h| ring.signed(h)).sum()
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: [u32; 4] = [3, 1, 4, 2];
    const S: [u32; 4] = [1, 2, 0, 1];

    /// Sections 4.2 to 4.7 on the pad: every number the chapter works.
    #[test]
    fn tiny_clock() {
        let p = PAD;
        // 4.2: a·x and the table
        assert_eq!(p.times_x(&A), vec![15, 3, 1, 4]);
        assert_eq!(
            p.table(&A),
            vec![
                vec![3, 1, 4, 2],
                vec![15, 3, 1, 4],
                vec![13, 15, 3, 1],
                vec![16, 13, 15, 3]
            ]
        );
        // 4.3: the long product, folded, and the table way agree
        let (long, count) = p.long_product(&A, &S);
        assert_eq!(long, vec![3, 7, 6, 13, 5, 4, 2]);
        assert_eq!(count, 16);
        assert_eq!(p.fold(&long), vec![15, 3, 4, 13]);
        assert_eq!(p.mul_by_table(&A, &S), vec![15, 3, 4, 13]);
        assert_eq!(p.plain().fold(&long), vec![8, 11, 8, 13]);
        // 4.4: Asha's noisy row
        let e = p.from_small(&[1, 0, -1, 1]);
        let b = p.add(&p.mul(&A, &S), &e);
        assert_eq!(b, vec![16, 3, 3, 14]);
        // 4.5: four bits locked and read back
        let key = Key { a: A.to_vec(), b };
        let r = p.from_small(&[1, 0, 1, 0]);
        let e1 = p.from_small(&[0, 0, 1, 0]);
        let e2 = p.from_small(&[-1, 0, 0, 0]);
        let c = lock(&p, &key, &[1, 0, 1, 0], [&r, &e1, &e2]);
        assert_eq!(c.u, vec![16, 16, 8, 3]);
        assert_eq!(c.v, vec![3, 6, 10, 0]);
        assert_eq!(p.mul(&c.u, &S), vec![11, 6, 3, 1]);
        let (left, bits) = unlock(&p, &S, &c);
        assert_eq!(left, vec![9, 0, 7, 16]);
        assert_eq!(bits, vec![1, 0, 1, 0]);
        // 4.7: the plain wrap keeps the sum; the flip does not
        assert_eq!(p.at_one(&A), 10);
        assert_eq!(p.at_one(&S), 4);
        assert_eq!(p.plain().at_one(&p.plain().mul(&A, &S)), 6);
        assert_eq!((10 * 4) % 17, 6);
        assert_eq!(p.at_one(&p.mul(&A, &S)), 1);
    }

    #[test]
    fn both_ways_agree_at_full_size() {
        let mut r = Spinner::new(7);
        for ring in [STANDARD, STANDARD.plain()] {
            let a = ring.random(&mut r);
            let s = ring.small(2, &mut r);
            assert_eq!(ring.mul(&a, &s), ring.mul_by_table(&a, &s));
        }
    }

    #[test]
    fn the_plain_wrap_keeps_the_sum() {
        let mut r = Spinner::new(11);
        let ring = STANDARD.plain();
        let (a, s) = (ring.random(&mut r), ring.random(&mut r));
        let product = ring.at_one(&ring.mul(&a, &s));
        let sums = ring.at_one(&a) as u64 * ring.at_one(&s) as u64;
        assert_eq!(product as u64, sums % ring.q as u64);
    }

    #[test]
    fn x_to_the_n_is_minus_one() {
        // multiply 1 by x, 256 times: it comes back as -1 (3328)
        let ring = STANDARD;
        let mut p = vec![0u32; 256];
        p[0] = 1;
        for _ in 0..256 {
            p = ring.times_x(&p);
        }
        assert_eq!(p[0], 3328);
        assert!(p[1..].iter().all(|&x| x == 0));
    }

    #[test]
    fn schoolbook_counts_65536() {
        let ring = STANDARD;
        let a = vec![1u32; 256];
        assert_eq!(ring.mul_counted(&a, &a).1, 65536);
        assert_eq!(ring.poly_bytes(), 384);
    }

    #[test]
    fn ring_regev_round_trip() {
        let ring = STANDARD;
        let mut r = Spinner::new(20261211);
        let (s, key) = keygen(&ring, 2, &mut r);
        for _ in 0..20 {
            let bits: Vec<u8> = (0..256).map(|_| r.coin() as u8).collect();
            let small = [0; 3].map(|_| ring.small(2, &mut r));
            let c = lock(&ring, &key, &bits, [&small[0], &small[1], &small[2]]);
            assert_eq!(unlock(&ring, &s, &c).1, bits);
        }
    }

    /// The "Your turn" answers (code/ch04-wraparound/answers/).
    #[test]
    fn your_turn() {
        let p = PAD;
        let a = [1, 2, 3, 4];
        let b = p.from_small(&[1, 1, 0, 0]);
        let (long, _) = p.long_product(&a, &b);
        assert_eq!(long, vec![1, 3, 5, 7, 4, 0, 0]);
        assert_eq!(p.fold(&long), vec![14, 3, 5, 7]);
        assert_eq!(p.mul_by_table(&a, &b), vec![14, 3, 5, 7]);
        let plain = p.plain().mul(&a, &b);
        assert_eq!(plain, vec![5, 3, 5, 7]);
        assert_eq!(p.at_one(&plain), (10 * 2) % 17);
    }
}
