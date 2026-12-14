// Copied unchanged from the PQ book's bedrock (MIT, the author's own
// code): pq-book commit 1d0ccf07582431f8ca5e8f79b09ba9f040a2516a,
// code/bedrock/src/turboshake.rs.

// Copied unchanged from the MPC book's huddle (MIT, the author's own
// code): mpc-book commit 194d258d72b192d242680dec78bef28eab225c66,
// code/huddle/src/turboshake.rs.

//! TurboSHAKE (RFC 9861, October 2025): a sponge that soaks up any number
//! of bytes and squeezes out as many as you ask for. Prio3 uses
//! TurboSHAKE128 to stretch a 32-byte seed into a whole share, and to make
//! the random numbers of a report's check (chapter 13).
//!
//! The permutation is copied from mum, the library of the earlier book
//! "Zero-Knowledge Proofs from Scratch in Rust" (code/mum/src/plonk/
//! keccak.rs at commit c6a7b6f): its round constants, its turn table and
//! its five steps, unchanged. Two things differ from mum's Keccak-256, as
//! RFC 9861 section 2 says: TurboSHAKE runs only the last 12 of the 24
//! rounds, and it ends the input with a domain byte D (0x01 to 0x7F)
//! instead of Keccak's 0x01. TurboSHAKE128 takes in 168 bytes per
//! permutation, TurboSHAKE256 136.
//!
//! For learning: not constant-time, not audited, never for real secrets.

// --- From mum (code/mum/src/plonk/keccak.rs, commit c6a7b6f) ---

const ROUNDS: [u64; 24] = [
    0x0000000000000001,
    0x0000000000008082,
    0x800000000000808a,
    0x8000000080008000,
    0x000000000000808b,
    0x0000000080000001,
    0x8000000080008081,
    0x8000000000008009,
    0x000000000000008a,
    0x0000000000000088,
    0x0000000080008009,
    0x000000008000000a,
    0x000000008000808b,
    0x800000000000008b,
    0x8000000000008089,
    0x8000000000008003,
    0x8000000000008002,
    0x8000000000000080,
    0x000000000000800a,
    0x800000008000000a,
    0x8000000080008081,
    0x8000000000008080,
    0x0000000080000001,
    0x8000000080008008,
];

/// How far each lane turns, by its column x and row y.
const TURN: [[u32; 5]; 5] = [
    [0, 36, 3, 41, 18],
    [1, 44, 10, 45, 2],
    [62, 6, 43, 15, 61],
    [28, 55, 25, 21, 56],
    [27, 20, 39, 8, 14],
];

// --- End of the copy; the rest is new for chapter 13 ---

/// Keccak-p[1600, rounds]: the last `rounds` of Keccak's 24 rounds over
/// 25 lanes of 64 bits, lane (x, y) at a[x + 5y]. mum ran all 24
/// (Keccak-256); TurboSHAKE runs 12 (RFC 9861, section 2.2).
pub fn keccak_p(a: &mut [u64; 25], rounds: usize) {
    for &rc in &ROUNDS[24 - rounds..] {
        // theta: mix each column's parity into its neighbours
        let mut c = [0u64; 5];
        for (x, cx) in c.iter_mut().enumerate() {
            *cx = a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20];
        }
        for x in 0..5 {
            let d = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
            for y in 0..5 {
                a[x + 5 * y] ^= d;
            }
        }
        // rho and pi: turn each lane and move it to a new place
        let mut b = [0u64; 25];
        for x in 0..5 {
            for y in 0..5 {
                b[y + 5 * ((2 * x + 3 * y) % 5)] =
                    a[x + 5 * y].rotate_left(TURN[x][y]);
            }
        }
        // chi: the one step that is not a plain XOR
        for x in 0..5 {
            for y in 0..5 {
                a[x + 5 * y] = b[x + 5 * y]
                    ^ (!b[(x + 1) % 5 + 5 * y] & b[(x + 2) % 5 + 5 * y]);
            }
        }
        // iota
        a[0] ^= rc;
    }
}

/// The sponge: absorb bytes, then squeeze out as many as wanted.
#[derive(Clone)]
pub struct TurboShake {
    state: [u64; 25],
    /// Bytes taken in (or given out) per permutation.
    rate: usize,
    domain: u8,
    /// Input waiting for a full block, or the output block being read.
    buf: Vec<u8>,
    /// Bytes of `buf` already given out, once squeezing.
    pos: usize,
    squeezing: bool,
}

/// TurboSHAKE128: 168 bytes per permutation (a capacity of 256 bits).
pub const RATE128: usize = 168;
/// TurboSHAKE256: 136 bytes per permutation (a capacity of 512 bits).
pub const RATE256: usize = 136;

impl TurboShake {
    /// A fresh sponge with domain byte `domain` (RFC 9861: 0x01 to 0x7F;
    /// Prio3 uses 0x01).
    pub fn new(rate: usize, domain: u8) -> TurboShake {
        assert!((0x01..=0x7f).contains(&domain), "D is 0x01 to 0x7F");
        TurboShake {
            state: [0; 25],
            rate,
            domain,
            buf: Vec::new(),
            pos: 0,
            squeezing: false,
        }
    }

    pub fn new128(domain: u8) -> TurboShake {
        TurboShake::new(RATE128, domain)
    }

    /// XORs one block into the first lanes, little-endian, and permutes.
    fn mix(&mut self, block: &[u8]) {
        for (i, lane) in block.chunks(8).enumerate() {
            self.state[i] ^= u64::from_le_bytes(lane.try_into().unwrap());
        }
        keccak_p(&mut self.state, 12);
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

    /// The end of the input: the domain byte D, zeros up to a full
    /// block, and 0x80 into the block's last byte (RFC 9861, 2.2).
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

    /// The next `n` bytes of output.
    pub fn squeeze(&mut self, n: usize) -> Vec<u8> {
        if !self.squeezing {
            self.finish();
        }
        let mut out = Vec::with_capacity(n);
        while out.len() < n {
            if self.pos == self.rate {
                keccak_p(&mut self.state, 12);
                self.read_block();
            }
            let take = (n - out.len()).min(self.rate - self.pos);
            out.extend_from_slice(&self.buf[self.pos..self.pos + take]);
            self.pos += take;
        }
        out
    }
}

/// TurboSHAKE128(M, D, L) of RFC 9861: L bytes from message M.
pub fn turboshake128(m: &[u8], d: u8, len: usize) -> Vec<u8> {
    let mut s = TurboShake::new(RATE128, d);
    s.absorb(m);
    s.squeeze(len)
}

/// TurboSHAKE256(M, D, L): the same with 136 bytes per permutation.
pub fn turboshake256(m: &[u8], d: u8, len: usize) -> Vec<u8> {
    let mut s = TurboShake::new(RATE256, d);
    s.absorb(m);
    s.squeeze(len)
}

/// RFC 9861's test pattern: the bytes 00, 01, ..., FA repeated, cut to n.
pub fn ptn(n: usize) -> Vec<u8> {
    (0..n).map(|i| (i % 0xfb) as u8).collect()
}

/// One line of code/lab/rfc9861-turboshake.txt: function, message, D,
/// length, shown ("all" or "last32") and the expected output.
pub struct Vector {
    pub function: String,
    pub message: String,
    pub d: u8,
    pub len: usize,
    pub last32: bool,
    pub output: String,
}

/// Reads the lab's extract of RFC 9861, section 5 (31 vectors).
pub fn read_vectors(text: &str) -> Result<Vec<Vector>, String> {
    let mut v = Vec::new();
    for (i, line) in text.lines().enumerate() {
        if line.starts_with('#') || line.trim().is_empty() {
            continue;
        }
        let w: Vec<&str> = line.split_whitespace().collect();
        let bad = |what: &str| format!("line {}: {what}", i + 1);
        if w.len() != 6 {
            return Err(bad("6 columns wanted"));
        }
        v.push(Vector {
            function: w[0].into(),
            message: w[1].into(),
            d: u8::from_str_radix(w[2], 16).map_err(|_| bad("D"))?,
            len: w[3].parse().map_err(|_| bad("length"))?,
            last32: w[4] == "last32",
            output: w[5].into(),
        });
    }
    Ok(v)
}

impl Vector {
    /// The message bytes: empty, ptn(17**k) or hex.
    pub fn message_bytes(&self) -> Result<Vec<u8>, String> {
        if self.message == "empty" {
            return Ok(Vec::new());
        }
        if let Some(k) = self.message.strip_prefix("ptn(17**") {
            let k: u32 = k
                .trim_end_matches(')')
                .parse()
                .map_err(|_| format!("message {}", self.message))?;
            return Ok(ptn(17usize.pow(k)));
        }
        crate::json::unhex(&self.message)
    }

    /// Runs the vector; returns what huddle printed (hex, cut as the RFC
    /// cuts it) and whether it matches.
    pub fn run(&self) -> Result<(String, bool), String> {
        let m = self.message_bytes()?;
        let out = match self.function.as_str() {
            "TurboSHAKE128" => turboshake128(&m, self.d, self.len),
            "TurboSHAKE256" => turboshake256(&m, self.d, self.len),
            f => return Err(format!("unknown function {f}")),
        };
        let shown = if self.last32 {
            &out[out.len() - 32..]
        } else {
            &out[..]
        };
        let got = crate::json::hex(shown);
        let same = got == self.output;
        Ok((got, same))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(b: &[u8]) -> String {
        crate::json::hex(b)
    }

    #[test]
    fn rfc9861_first_vectors() {
        // RFC 9861 section 5: TurboSHAKE128(M = `00`^0, D = 1F, 32).
        assert_eq!(
            hex(&turboshake128(b"", 0x1f, 32)),
            "1e415f1c5983aff2169217277d17bb53\
             8cd945a397ddec541f1ce41af2c1b74c"
        );
        // The domain byte Prio3 uses: TurboSHAKE128(FF FF FF, D = 01, 32).
        assert_eq!(
            hex(&turboshake128(&[0xff, 0xff, 0xff], 0x01, 32)),
            "bf323f940494e88ee1c540fe660be8a0\
             c93f43d15ec006998462fa994eed5dab"
        );
    }

    #[test]
    fn squeezing_in_pieces_gives_the_same_bytes() {
        let whole = turboshake128(b"abc", 1, 400);
        let mut s = TurboShake::new128(1);
        s.absorb(b"a");
        s.absorb(b"bc");
        let mut parts = s.squeeze(7);
        parts.extend(s.squeeze(200));
        parts.extend(s.squeeze(193));
        assert_eq!(parts, whole);
    }

    #[test]
    fn twelve_rounds_not_twenty_four() {
        // The same sponge with all 24 rounds would be a different hash:
        // TurboSHAKE is not SHAKE.
        let mut a = [0u64; 25];
        let mut b = [0u64; 25];
        keccak_p(&mut a, 12);
        keccak_p(&mut b, 24);
        assert_ne!(a, b);
    }
}
