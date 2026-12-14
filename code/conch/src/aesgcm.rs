//! Chapter 15: AES-GCM (NIST SP 800-38D) and OpenSSH's
//! aes256-gcm@openssh.com (RFC 5647 7; OpenSSH's PROTOCOL 1.6).
//!
//! ```text
//! GCM          a keystream from AES on a counter, and a total line
//!              (GHASH) over the sealed bytes, keyed by H = AES(K, 0)
//! the nonce    12 bytes: 4 fixed, then an 8-byte packet counter,
//!              both from key A (or B); the counter grows by 1 a packet
//! the length   4 bytes in clear, counted into the tag (RFC 5647 7.3)
//! the rest     padding_length, payload, padding: sealed, a multiple
//!              of 16 bytes
//! the tag      16 bytes
//! ```
//!
//! Learning code: not audited, never for real secrets.

use crate::aes::{self, Aes256};

/// The key from key C (or D): 32 bytes for AES-256.
pub const KEY_LEN: usize = aes::KEY_LEN;
/// The nonce from key A (or B): RFC 5647 7.1, 12 bytes.
pub const IV_LEN: usize = 12;
/// The GCM tag at the end of every sealed packet.
pub const TAG_LEN: usize = 16;
/// AES's block. RFC 5647 7.2: what follows the length is a multiple of
/// it.
pub const BLOCK: usize = 16;

/// SP 800-38D 6.3: multiplying two 128-bit blocks in GCM's field.
/// Bit 0 is the leftmost bit; R is 1110 0001 then 120 zero bits, what
/// x^128 is worth (x^128 = x^7 + x^2 + x + 1), written backwards.
pub fn gf_mul(x: u128, y: u128) -> u128 {
    const R: u128 = 0xe1 << 120;
    let (mut z, mut v) = (0u128, y);
    for i in 0..128 {
        if (x >> (127 - i)) & 1 == 1 {
            z ^= v;
        }
        v = if v & 1 == 0 { v >> 1 } else { (v >> 1) ^ R };
    }
    z
}

/// SP 800-38D 6.4, GHASH: add each 16-byte block into a running total
/// and multiply the total by H. A short last block is padded with zeros.
pub fn ghash(h: u128, total: u128, data: &[u8]) -> u128 {
    let mut y = total;
    for chunk in data.chunks(16) {
        let mut b = [0u8; 16];
        b[..chunk.len()].copy_from_slice(chunk);
        y = gf_mul(y ^ u128::from_be_bytes(b), h);
    }
    y
}

/// One AES-GCM key: AES itself, and H = AES(K, sixteen zero bytes).
#[derive(Clone)]
pub struct Gcm {
    aes: Aes256,
    h: u128,
}

/// A tag that did not match.
#[derive(Debug, PartialEq, Eq)]
pub struct BadTag;

impl std::fmt::Display for BadTag {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(f, "the GCM tag does not match")
    }
}

impl Gcm {
    pub fn new(key: &[u8; KEY_LEN]) -> Gcm {
        let aes = Aes256::new(key);
        let mut zero = [0u8; 16];
        aes.encrypt_block(&mut zero);
        Gcm {
            aes,
            h: u128::from_be_bytes(zero),
        }
    }

    /// SP 800-38D 6.5, GCTR: XOR `data` with AES of the counter block,
    /// then of the counter block plus 1 (in its last 4 bytes), ...
    fn ctr(&self, j: [u8; 16], data: &mut [u8]) {
        let mut counter = j;
        for chunk in data.chunks_mut(16) {
            let mut ks = counter;
            self.aes.encrypt_block(&mut ks);
            for (b, k) in chunk.iter_mut().zip(ks) {
                *b ^= k;
            }
            let n = u32::from_be_bytes(counter[12..].try_into().expect("4"));
            counter[12..].copy_from_slice(&n.wrapping_add(1).to_be_bytes());
        }
    }

    /// SP 800-38D 7.1: the tag over the extra bytes `aad` (counted, not
    /// sealed) and the sealed bytes, closed with both lengths in bits.
    fn tag(&self, j0: [u8; 16], aad: &[u8], sealed: &[u8]) -> [u8; 16] {
        let mut s = ghash(self.h, 0, aad);
        s = ghash(self.h, s, sealed);
        let bits = ((aad.len() as u128 * 8) << 64) | (sealed.len() as u128 * 8);
        s = gf_mul(s ^ bits, self.h);
        let mut t = j0;
        self.aes.encrypt_block(&mut t);
        (u128::from_be_bytes(t) ^ s).to_be_bytes()
    }

    /// Seals `data` in place under a 12-byte nonce; returns the tag.
    pub fn seal(
        &self,
        nonce: &[u8; 12],
        aad: &[u8],
        data: &mut [u8],
    ) -> [u8; 16] {
        let j0 = j0(nonce);
        self.ctr(inc32(j0), data);
        self.tag(j0, aad, data)
    }

    /// Checks the tag first, then opens `data` in place.
    pub fn open(
        &self,
        nonce: &[u8; 12],
        aad: &[u8],
        data: &mut [u8],
        tag: &[u8],
    ) -> Result<(), BadTag> {
        let j0 = j0(nonce);
        let want = self.tag(j0, aad, data);
        // every byte compared, so the time taken says nothing
        let diff = want.iter().zip(tag).fold(0, |acc, (a, b)| acc | (a ^ b));
        if diff != 0 || tag.len() != TAG_LEN {
            return Err(BadTag);
        }
        self.ctr(inc32(j0), data);
        Ok(())
    }
}

/// SP 800-38D 7.1: for a 12-byte nonce, the first counter block is the
/// nonce followed by 00 00 00 01. It makes the tag's mask; the data
/// starts at the next one.
fn j0(nonce: &[u8; 12]) -> [u8; 16] {
    let mut j = [0u8; 16];
    j[..12].copy_from_slice(nonce);
    j[15] = 1;
    j
}

fn inc32(mut j: [u8; 16]) -> [u8; 16] {
    let n = u32::from_be_bytes(j[12..].try_into().expect("4"));
    j[12..].copy_from_slice(&n.wrapping_add(1).to_be_bytes());
    j
}

/// One direction's aes256-gcm@openssh.com: the key, and the nonce,
/// whose last 8 bytes count the packets.
pub struct AesGcm {
    gcm: Gcm,
    nonce: [u8; IV_LEN],
}

impl AesGcm {
    /// RFC 5647 7.1: the first nonce is the first 12 bytes of key A
    /// (client to server) or B; the key is the first 32 of C or D.
    pub fn new(key: &[u8; KEY_LEN], iv: &[u8; IV_LEN]) -> AesGcm {
        AesGcm {
            gcm: Gcm::new(key),
            nonce: *iv,
        }
    }

    /// The nonce the next packet will use.
    pub fn nonce(&self) -> [u8; IV_LEN] {
        self.nonce
    }

    /// RFC 5647 7.1: "The invocation field is treated as a 64-bit
    /// integer and is incremented after each invocation of AES-GCM to
    /// process a binary packet." The fixed 4 bytes never change.
    fn next(&mut self) {
        let c = u64::from_be_bytes(self.nonce[4..].try_into().expect("8"));
        self.nonce[4..].copy_from_slice(&c.wrapping_add(1).to_be_bytes());
    }

    /// Seals one whole packet (its 4-byte length first): the length
    /// stays in clear and goes into the tag; the rest is sealed; the
    /// 16-byte tag goes on the end.
    pub fn seal(&mut self, packet: &[u8]) -> Vec<u8> {
        let mut out = packet.to_vec();
        let (len, rest) = out.split_at_mut(4);
        let tag = self.gcm.seal(&self.nonce, len, rest);
        out.extend_from_slice(&tag);
        self.next();
        out
    }

    /// Opens one sealed packet (length, sealed rest, tag); the nonce
    /// moves on only when the tag matched.
    pub fn open(&mut self, sealed: &[u8]) -> Result<Vec<u8>, BadTag> {
        if sealed.len() < 4 + TAG_LEN {
            return Err(BadTag);
        }
        let (body, tag) = sealed.split_at(sealed.len() - TAG_LEN);
        let mut out = body.to_vec();
        let (len, rest) = out.split_at_mut(4);
        self.gcm.open(&self.nonce, len, rest, tag)?;
        self.next();
        Ok(out)
    }
}

/// How many padding bytes a packet needs here: the fewest, at least 4,
/// that bring 1 + payload + padding (packet_length) to a multiple of 16.
pub fn padding_len(payload_len: usize) -> usize {
    let mut pad = BLOCK - (1 + payload_len) % BLOCK;
    if pad < 4 {
        pad += BLOCK;
    }
    pad
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::aes::tests::unhex;

    fn key(s: &str) -> [u8; 32] {
        unhex(s).try_into().unwrap()
    }

    fn nonce(s: &str) -> [u8; 12] {
        unhex(s).try_into().unwrap()
    }

    // The GCM spec's test cases (McGrew and Viega, appendix B) for
    // AES-256: 13 (nothing to seal), 14 (one zero block).
    #[test]
    fn gcm_spec_cases_13_14() {
        let g = Gcm::new(&[0; 32]);
        assert_eq!(g.h, 0xdc95c078a2408989ad48a21492842087);
        let t = g.seal(&[0; 12], &[], &mut []);
        assert_eq!(t.to_vec(), unhex("530f8afbc74536b9a963b4f1c4cb738b"));
        let mut p = [0u8; 16];
        let t = g.seal(&[0; 12], &[], &mut p);
        assert_eq!(p.to_vec(), unhex("cea7403d4d606b6e074ec5d3baf39d18"));
        assert_eq!(t.to_vec(), unhex("d0d1c8a799996bf0265b98b5d48ab919"));
    }

    const K15: &str = "feffe9928665731c6d6a8f9467308308\
                       feffe9928665731c6d6a8f9467308308";
    const P15: &str = "d9313225f88406e5a55909c5aff5269a\
                       86a7a9531534f7da2e4c303d8a318a72\
                       1c3c0c95956809532fcf0e2449a6b525\
                       b16aedf5aa0de657ba637b391aafd255";
    const C15: &str = "522dc1f099567d07f47f37a32a84427d\
                       643a8cdcbfe5c0c97598a2bd2555d1aa\
                       8cb08e48590dbb3da7b08b1056828838\
                       c5f61e6393ba7a0abcc9f662898015ad";

    // Test case 15: four blocks, no extra bytes.
    #[test]
    fn gcm_spec_case_15() {
        let g = Gcm::new(&key(K15));
        let mut p = unhex(P15);
        let t = g.seal(&nonce("cafebabefacedbaddecaf888"), &[], &mut p);
        assert_eq!(p, unhex(C15));
        assert_eq!(t.to_vec(), unhex("b094dac5d93471bdec1a502270e3cc6c"));
    }

    // Test case 16: 60 bytes, and 20 extra bytes counted into the tag
    // (as SSH counts its 4-byte length).
    #[test]
    fn gcm_spec_case_16() {
        let g = Gcm::new(&key(K15));
        let n = nonce("cafebabefacedbaddecaf888");
        let aad = unhex("feedfacedeadbeeffeedfacedeadbeefabaddad2");
        let mut p = unhex(P15);
        p.truncate(60);
        let t = g.seal(&n, &aad, &mut p);
        assert_eq!(p, unhex(C15)[..60].to_vec());
        assert_eq!(t.to_vec(), unhex("76fc6ece0f4e1768cddf8853bb2d551b"));
        // and back, with the tag checked first
        g.open(&n, &aad, &mut p, &t).unwrap();
        assert_eq!(p, unhex(P15)[..60].to_vec());
        let mut q = unhex(C15)[..60].to_vec();
        let mut bad = t;
        bad[0] ^= 1;
        assert_eq!(g.open(&n, &aad, &mut q, &bad), Err(BadTag));
    }

    // The chapter's sealed packet: SERVICE_REQUEST "ssh-userauth", 17
    // bytes of payload, padding to 32, length in clear, tag: 52 bytes.
    #[test]
    fn ssh_packet_shape() {
        assert_eq!(padding_len(17), 14);
        assert_eq!(padding_len(1), 14);
        assert_eq!(padding_len(11), 4);
        assert_eq!(padding_len(12), 19);
        let iv = nonce("000102030405060708090a0b");
        let mut a = AesGcm::new(&[7; 32], &iv);
        let mut b = AesGcm::new(&[7; 32], &iv);
        let mut payload = vec![5, 0, 0, 0, 12];
        payload.extend_from_slice(b"ssh-userauth");
        let pad = vec![0u8; padding_len(payload.len())];
        let plain = crate::packet::frame(&payload, &pad);
        assert_eq!(plain.len(), 36);
        let sealed = a.seal(&plain);
        assert_eq!(sealed.len(), 52);
        // the length crosses in clear: 00 00 00 20 = 32
        assert_eq!(&sealed[..4], &[0, 0, 0, 32]);
        assert_eq!(a.nonce()[4..], [4, 5, 6, 7, 8, 9, 10, 12]);
        assert_eq!(b.open(&sealed).unwrap(), plain);
        // Nikhil changes the clear length: the tag catches it
        let mut changed = a.seal(&plain);
        changed[3] = 48;
        assert_eq!(b.open(&changed), Err(BadTag));
    }
}
