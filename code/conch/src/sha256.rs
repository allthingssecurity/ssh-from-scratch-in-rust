//! Chapter 3: SHA-256 (FIPS 180-4, sections 4.1.2, 4.2.2, 5 and 6.2),
//! built from scratch.
//!
//! Any number of bytes in, 32 bytes out. The message is padded to whole
//! 64-byte blocks (a 1 bit, zeros, and its length in bits), then each
//! block is stirred into eight 32-bit words by 64 rounds. The eight words,
//! one after another, are the hash.
//!
//! For learning: not audited, never for real secrets.

/// Bytes in a hash.
pub const LEN: usize = 32;
/// Bytes in a block.
pub const BLOCK: usize = 64;

/// FIPS 180-4 5.3.3: the first 32 bits of the fractional parts of the
/// square roots of the first eight primes (2, 3, 5, ..., 19).
const START: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c,
    0x1f83d9ab, 0x5be0cd19,
];

/// FIPS 180-4 4.2.2: the first 32 bits of the fractional parts of the
/// cube roots of the first 64 primes (2, 3, 5, ..., 311).
const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1,
    0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
    0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786,
    0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147,
    0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
    0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
    0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a,
    0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
    0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

/// FIPS 180-4 6.2.2: one 64-byte block stirred into the eight words.
fn compress(state: &mut [u32; 8], block: &[u8; BLOCK]) {
    // The schedule: the block's 16 words, then 48 more, each made from
    // four earlier ones.
    let mut w = [0u32; 64];
    for (t, word) in block.as_chunks::<4>().0.iter().enumerate() {
        w[t] = u32::from_be_bytes(*word);
    }
    for t in 16..64 {
        let s0 = w[t - 15].rotate_right(7)
            ^ w[t - 15].rotate_right(18)
            ^ (w[t - 15] >> 3);
        let s1 = w[t - 2].rotate_right(17)
            ^ w[t - 2].rotate_right(19)
            ^ (w[t - 2] >> 10);
        w[t] = w[t - 16]
            .wrapping_add(s0)
            .wrapping_add(w[t - 7])
            .wrapping_add(s1);
    }
    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
    for t in 0..64 {
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let choose = (e & f) ^ (!e & g); // each bit: e ? f : g
        let t1 = h
            .wrapping_add(s1)
            .wrapping_add(choose)
            .wrapping_add(K[t])
            .wrapping_add(w[t]);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let majority = (a & b) ^ (a & c) ^ (b & c); // each bit: 2 of 3
        let t2 = s0.wrapping_add(majority);
        (h, g, f, e) = (g, f, e, d.wrapping_add(t1));
        (d, c, b, a) = (c, b, a, t1.wrapping_add(t2));
    }
    // Add the block's result to what came before (mod 2^32).
    for (s, v) in state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
        *s = s.wrapping_add(v);
    }
}

/// FIPS 180-4 5.1.1: the message, a byte 0x80 (a 1 bit, then zeros),
/// zero bytes up to 8 short of a whole block, then the message's length
/// in bits as 8 bytes, biggest first.
pub fn pad(message: &[u8]) -> Vec<u8> {
    pad_tail(message, message.len() as u64)
}

/// SHA-256 of `message`.
pub fn sha256(message: &[u8]) -> [u8; LEN] {
    let mut h = Sha256::new();
    h.update(message);
    h.finish()
}

/// SHA-256 fed in pieces: the exchange hash is made from eight fields,
/// and a file is read a piece at a time.
#[derive(Clone)]
pub struct Sha256 {
    state: [u32; 8],
    /// Bytes waiting for a whole block.
    buf: Vec<u8>,
    /// Bytes fed so far.
    len: u64,
}

impl Default for Sha256 {
    fn default() -> Self {
        Self::new()
    }
}

impl Sha256 {
    pub fn new() -> Self {
        Sha256 {
            state: START,
            buf: Vec::with_capacity(BLOCK),
            len: 0,
        }
    }

    pub fn update(&mut self, mut data: &[u8]) {
        self.len += data.len() as u64;
        while !data.is_empty() {
            let take = (BLOCK - self.buf.len()).min(data.len());
            self.buf.extend_from_slice(&data[..take]);
            data = &data[take..];
            if self.buf.len() == BLOCK {
                let block: [u8; BLOCK] = self.buf[..].try_into().unwrap();
                compress(&mut self.state, &block);
                self.buf.clear();
            }
        }
    }

    pub fn finish(mut self) -> [u8; LEN] {
        // Only the message's last, unfinished block is still here.
        let tail = pad_tail(&self.buf, self.len);
        for block in tail.as_chunks::<BLOCK>().0 {
            compress(&mut self.state, block);
        }
        self.buf.clear();
        let mut out = [0u8; LEN];
        for (i, word) in self.state.iter().enumerate() {
            out[4 * i..4 * i + 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }
}

/// The last bytes of a message of `total` bytes, with its padding.
fn pad_tail(rest: &[u8], total: u64) -> Vec<u8> {
    let mut m = rest.to_vec();
    m.push(0x80);
    while m.len() % BLOCK != BLOCK - 8 {
        m.push(0);
    }
    m.extend_from_slice(&total.wrapping_mul(8).to_be_bytes());
    m
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::hex;

    // FIPS 180-4's examples (NIST, "SHA256.pdf", Example Algorithms):
    // one block ("abc") and two blocks (the 448-bit message).
    #[test]
    fn fips_180_4_one_block() {
        assert_eq!(
            hex(&sha256(b"abc")),
            "ba 78 16 bf 8f 01 cf ea 41 41 40 de 5d ae 22 23 \
             b0 03 61 a3 96 17 7a 9c b4 10 ff 61 f2 00 15 ad"
        );
    }

    #[test]
    fn fips_180_4_two_blocks() {
        let m = b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
        assert_eq!(m.len() * 8, 448);
        assert_eq!(
            hex(&sha256(m)),
            "24 8d 6a 61 d2 06 38 b8 e5 c0 26 93 0c 3e 60 39 \
             a3 3c e4 59 64 ff 21 67 f6 ec ed d4 19 db 06 c1"
        );
    }

    #[test]
    fn padding_by_hand() {
        // "abc": 3 bytes, 0x80, 52 zeros, then 24 (bits) in 8 bytes
        let p = pad(b"abc");
        assert_eq!(p.len(), 64);
        assert_eq!(&p[..4], &[0x61, 0x62, 0x63, 0x80]);
        assert_eq!(&p[56..], &[0, 0, 0, 0, 0, 0, 0, 24]);
        // 55 bytes still fit one block; 56 need two
        assert_eq!(pad(&[0; 55]).len(), 64);
        assert_eq!(pad(&[0; 56]).len(), 128);
        // the 1,832-byte ledger: 29 blocks
        assert_eq!(pad(&[0; 1832]).len(), 29 * 64);
    }

    #[test]
    fn pieces_give_the_same_hash() {
        let m: Vec<u8> = (0..300u32).map(|i| (i * 7) as u8).collect();
        let whole = sha256(&m);
        for cut in [0, 1, 55, 56, 63, 64, 65, 128, 299, 300] {
            let mut h = Sha256::new();
            h.update(&m[..cut]);
            h.update(&m[cut..]);
            assert_eq!(h.finish(), whole, "cut at {cut}");
        }
    }

    #[test]
    fn padding_matches_one_shot() {
        // the padded message, compressed block by block, is the hash
        for n in [0, 3, 55, 56, 64, 119, 120] {
            let m = vec![0x61; n];
            let mut state = START;
            for b in pad(&m).as_chunks::<BLOCK>().0 {
                compress(&mut state, b);
            }
            let mut out = [0u8; LEN];
            for (i, w) in state.iter().enumerate() {
                out[4 * i..4 * i + 4].copy_from_slice(&w.to_be_bytes());
            }
            assert_eq!(out, sha256(&m), "{n} bytes");
        }
    }
}
