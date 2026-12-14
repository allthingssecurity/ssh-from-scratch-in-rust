// Copied unchanged from the PQ book's bedrock (MIT, the author's own
// code): pq-book commit 1d0ccf07582431f8ca5e8f79b09ba9f040a2516a,
// code/bedrock/src/sha3.rs.

//! Chapter 6: SHA-3 and SHAKE, the hashes that keep talking (FIPS 202,
//! August 2015).
//!
//! Made from the MPC book's sponge in `turboshake.rs`, which stays as it
//! was copied. Two things change, as FIPS 202 says:
//!
//! - the stirring runs all 24 rounds of Keccak-f[1600] (FIPS 202, section
//!   3.4), where TurboSHAKE runs only the last 12;
//! - the input ends with FIPS 202's own suffix bits: 01 for SHA-3, 1111
//!   for SHAKE (sections 6.1 and 6.2). Written as a byte together with
//!   the first bit of the padding, they are 0x06 and 0x1F.
//!
//! For learning: not constant-time, not audited, never for real secrets.

use crate::turboshake::keccak_p;

/// Keccak-f[1600]: all 24 rounds over the 1,600-bit state.
pub const ROUNDS: usize = 24;

/// The byte that ends a SHA-3 input: the suffix 01, then the padding's
/// first 1, read from the lowest bit (FIPS 202, section 6.1 and B.2).
pub const SHA3_DOMAIN: u8 = 0x06;
/// The byte that ends a SHAKE input: the suffix 1111, then the padding's
/// first 1 (FIPS 202, section 6.2).
pub const SHAKE_DOMAIN: u8 = 0x1f;

/// The 1,600-bit state as 200 bytes; the rate is the part each block
/// touches, the capacity (200 - rate) is never read or written directly.
pub const STATE_BYTES: usize = 200;

/// The sponge: absorb bytes, stir with Keccak-f[1600], squeeze out as many
/// bytes as wanted. huddle's `TurboShake`, with the rounds as a field.
#[derive(Clone)]
pub struct Sponge {
    state: [u64; 25],
    /// Bytes taken in (or given out) per permutation.
    rate: usize,
    domain: u8,
    rounds: usize,
    /// Input waiting for a full block, or the output block being read.
    buf: Vec<u8>,
    /// Bytes of `buf` already given out, once squeezing.
    pos: usize,
    squeezing: bool,
    /// How many times the state was stirred: one per block in, one per
    /// block out after the first.
    pub stirs: u64,
}

impl Sponge {
    /// A fresh sponge: `rate` bytes a block, `domain` the byte that ends
    /// the input, `rounds` of Keccak (24 for FIPS 202, 12 for TurboSHAKE).
    pub fn new(rate: usize, domain: u8, rounds: usize) -> Sponge {
        assert!(
            rate.is_multiple_of(8) && rate < STATE_BYTES,
            "rate in whole lanes"
        );
        Sponge {
            state: [0; 25],
            rate,
            domain,
            rounds,
            buf: Vec::new(),
            pos: 0,
            squeezing: false,
            stirs: 0,
        }
    }

    /// The capacity in bytes: the part of the state no block touches.
    pub fn capacity(&self) -> usize {
        STATE_BYTES - self.rate
    }

    /// XORs one block into the first lanes, little-endian, and stirs.
    fn mix(&mut self, block: &[u8]) {
        for (i, lane) in block.chunks(8).enumerate() {
            let mut b = [0u8; 8];
            b.copy_from_slice(lane);
            self.state[i] ^= u64::from_le_bytes(b);
        }
        self.stir();
    }

    fn stir(&mut self) {
        keccak_p(&mut self.state, self.rounds);
        self.stirs += 1;
    }

    /// Soaks up `data`; may be called any number of times before the
    /// first squeeze. Full blocks go straight into the state; a partial
    /// block waits in `buf` for more.
    pub fn absorb(&mut self, mut data: &[u8]) {
        assert!(!self.squeezing, "absorb after squeeze");
        if !self.buf.is_empty() {
            let take = (self.rate - self.buf.len()).min(data.len());
            self.buf.extend_from_slice(&data[..take]);
            data = &data[take..];
            if self.buf.len() == self.rate {
                let block = std::mem::take(&mut self.buf);
                self.mix(&block);
            }
        }
        while data.len() >= self.rate {
            self.mix(&data[..self.rate]);
            data = &data[self.rate..];
        }
        self.buf.extend_from_slice(data);
    }

    /// The end of the input: the domain byte, zeros up to a full block,
    /// and 0x80 into the block's last byte (FIPS 202's pad10*1, B.2).
    fn finish(&mut self) {
        let mut block = std::mem::take(&mut self.buf);
        block.push(self.domain);
        block.resize(self.rate, 0);
        block[self.rate - 1] ^= 0x80;
        self.mix(&block);
        self.squeezing = true;
        self.read_block();
    }

    /// The first `rate` bytes of the state, ready to give out.
    fn read_block(&mut self) {
        self.buf = self.state[..self.rate / 8]
            .iter()
            .flat_map(|l| l.to_le_bytes())
            .collect();
        self.pos = 0;
    }

    /// The next `n` bytes of output; call it as often as you like.
    pub fn squeeze(&mut self, n: usize) -> Vec<u8> {
        if !self.squeezing {
            self.finish();
        }
        let mut out = Vec::with_capacity(n);
        while out.len() < n {
            if self.pos == self.rate {
                self.stir();
                self.read_block();
            }
            let take = (n - out.len()).min(self.rate - self.pos);
            out.extend_from_slice(&self.buf[self.pos..self.pos + take]);
            self.pos += take;
        }
        out
    }
}

/// The six functions of FIPS 202, by their rates (section 6): the rate is
/// 200 bytes minus twice the output (SHA-3) or twice the strength (SHAKE).
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Kind {
    Sha3_224,
    Sha3_256,
    Sha3_384,
    Sha3_512,
    Shake128,
    Shake256,
}

impl Kind {
    pub fn parse(name: &str) -> Option<Kind> {
        Some(match name {
            "SHA3-224" => Kind::Sha3_224,
            "SHA3-256" => Kind::Sha3_256,
            "SHA3-384" => Kind::Sha3_384,
            "SHA3-512" => Kind::Sha3_512,
            "SHAKE128" => Kind::Shake128,
            "SHAKE256" => Kind::Shake256,
            _ => return None,
        })
    }

    pub fn name(self) -> &'static str {
        match self {
            Kind::Sha3_224 => "SHA3-224",
            Kind::Sha3_256 => "SHA3-256",
            Kind::Sha3_384 => "SHA3-384",
            Kind::Sha3_512 => "SHA3-512",
            Kind::Shake128 => "SHAKE128",
            Kind::Shake256 => "SHAKE256",
        }
    }

    /// Bytes per block: 200 - 2 * 28, 32, 48, 64 for SHA-3; 200 - 2 * 16
    /// and 200 - 2 * 32 for SHAKE128 and SHAKE256.
    pub fn rate(self) -> usize {
        match self {
            Kind::Sha3_224 => 144,
            Kind::Sha3_256 => 136,
            Kind::Sha3_384 => 104,
            Kind::Sha3_512 => 72,
            Kind::Shake128 => 168,
            Kind::Shake256 => 136,
        }
    }

    /// The fixed output in bytes, or None for SHAKE (as long as asked).
    pub fn fixed(self) -> Option<usize> {
        match self {
            Kind::Sha3_224 => Some(28),
            Kind::Sha3_256 => Some(32),
            Kind::Sha3_384 => Some(48),
            Kind::Sha3_512 => Some(64),
            Kind::Shake128 | Kind::Shake256 => None,
        }
    }

    pub fn domain(self) -> u8 {
        if self.fixed().is_some() {
            SHA3_DOMAIN
        } else {
            SHAKE_DOMAIN
        }
    }

    /// A fresh FIPS 202 sponge for this function.
    pub fn sponge(self) -> Sponge {
        Sponge::new(self.rate(), self.domain(), ROUNDS)
    }

    /// `len` bytes of output for `data` (SHA-3 ignores `len`).
    pub fn hash(self, data: &[u8], len: usize) -> Vec<u8> {
        let mut s = self.sponge();
        s.absorb(data);
        s.squeeze(self.fixed().unwrap_or(len))
    }
}

pub fn sha3_256(data: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(&Kind::Sha3_256.hash(data, 32));
    out
}

pub fn sha3_512(data: &[u8]) -> [u8; 64] {
    let mut out = [0u8; 64];
    out.copy_from_slice(&Kind::Sha3_512.hash(data, 64));
    out
}

/// SHAKE128: as many bytes as asked. For a stream read in pieces, use
/// `Kind::Shake128.sponge()` and call `squeeze` again and again.
pub fn shake128(data: &[u8], len: usize) -> Vec<u8> {
    Kind::Shake128.hash(data, len)
}

pub fn shake256(data: &[u8], len: usize) -> Vec<u8> {
    Kind::Shake256.hash(data, len)
}

/// One line of code/lab/fips202-answers.txt: function, message ("empty",
/// "abc" or "a3x200"), output length in bytes, expected output in hex.
pub struct Answer {
    pub kind: Kind,
    pub message: String,
    pub len: usize,
    pub output: String,
}

impl Answer {
    pub fn message_bytes(&self) -> Result<Vec<u8>, String> {
        match self.message.as_str() {
            "empty" => Ok(Vec::new()),
            "abc" => Ok(b"abc".to_vec()),
            "a3x200" => Ok(vec![0xa3; 200]),
            m => Err(format!("unknown message {m}")),
        }
    }

    /// What bedrock gives, in hex, and whether it is the answer.
    pub fn run(&self) -> Result<(String, bool), String> {
        let got =
            crate::json::hex(&self.kind.hash(&self.message_bytes()?, self.len));
        let same = got == self.output;
        Ok((got, same))
    }
}

/// Reads the lab's FIPS 202 answers file (20 lines and comments).
pub fn read_answers(text: &str) -> Result<Vec<Answer>, String> {
    let mut v = Vec::new();
    for (i, line) in text.lines().enumerate() {
        if line.starts_with('#') || line.trim().is_empty() {
            continue;
        }
        let bad = |what: &str| format!("line {}: {what}", i + 1);
        let w: Vec<&str> = line.split_whitespace().collect();
        if w.len() != 4 {
            return Err(bad("4 columns wanted"));
        }
        v.push(Answer {
            kind: Kind::parse(w[0]).ok_or_else(|| bad("function"))?,
            message: w[1].into(),
            len: w[2].parse().map_err(|_| bad("length"))?,
            output: w[3].to_lowercase(),
        });
    }
    Ok(v)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::json::hex;

    #[test]
    fn abc_answers() {
        // FIPS 202's "abc" values, as code/lab/fips202-answers.txt has them.
        assert_eq!(
            hex(&sha3_256(b"abc")),
            "3a985da74fe225b2045c172d6bd390bd\
             855f086e3e9d525b46bfe24511431532"
        );
        assert_eq!(
            hex(&shake128(b"", 32)),
            "7f9c2ba4e88f827d616045507605853e\
             d73b8093f6efbc88eb1a6eacfa66ef26"
        );
    }

    #[test]
    fn shake_keeps_talking() {
        // Ask for 32 bytes or 840: the first 32 are the same.
        let short = shake128(b"abc", 32);
        let long = shake128(b"abc", 840);
        assert_eq!(short[..], long[..32]);
        // Read in pieces of 3 (as the sampler does), the same stream.
        let mut s = Kind::Shake128.sponge();
        s.absorb(b"ab");
        s.absorb(b"c");
        let pieces: Vec<u8> = (0..280).flat_map(|_| s.squeeze(3)).collect();
        assert_eq!(pieces, long);
        // 840 bytes is 5 blocks of 168: stirred once in, 4 more times out.
        assert_eq!(s.stirs, 5);
    }

    #[test]
    fn twelve_rounds_is_turboshake() {
        // The same sponge with 12 rounds and TurboSHAKE's byte 0x1F is
        // RFC 9861's TurboSHAKE128: the two differ only in the rounds.
        let mut s = Sponge::new(168, 0x1f, 12);
        s.absorb(b"");
        assert_eq!(
            s.squeeze(32),
            crate::turboshake::turboshake128(b"", 0x1f, 32)
        );
        assert_ne!(
            shake128(b"", 32),
            crate::turboshake::turboshake128(b"", 0x1f, 32)
        );
    }

    #[test]
    fn capacities() {
        assert_eq!(Kind::Shake128.sponge().capacity(), 32);
        assert_eq!(Kind::Sha3_256.sponge().capacity(), 64);
        assert_eq!(Kind::Sha3_512.sponge().capacity(), 128);
    }
}
