//! Chapter 5: chacha20-poly1305@openssh.com, the seal OpenSSH puts on
//! every packet after NEWKEYS (draft-ietf-sshm-chacha20-poly1305-04, May
//! 2026; OpenSSH's PROTOCOL.chacha20poly1305 at tag V_9_9). Built on the
//! copied chacha20.rs and poly1305.rs, and NOT RFC 8439's AEAD:
//!
//! ```text
//! the 64-byte key   first half: the rest of the packet, and block 0
//!                   second half: the 4-byte length, alone
//! the nonce         the packet's sequence number, as 8 bytes
//! block 0           (first half) the one-time Poly1305 key
//! blocks 1, 2, ...  (first half) everything after the length
//! the tag           Poly1305 over the sealed length and the sealed rest
//! ```
//!
//! The draft calls the halves K_1 and K_2, and OpenSSH's notes swap the
//! two labels; the bytes are the same, so conch says "first half" and
//! "second half".
//!
//! Learning code: not audited, never for real secrets.

use crate::{chacha20, poly1305};

/// RFC 4253 7.2's key C (or D): 64 bytes, two ChaCha20 keys.
pub const KEY_LEN: usize = 64;
/// The Poly1305 tag at the end of every sealed packet.
pub const TAG_LEN: usize = 16;
/// OpenSSH's cipher table gives this cipher a block of 8 bytes. The
/// length is sealed apart, so the multiple of 8 is packet_length itself.
pub const BLOCK: usize = 8;

/// The draft's sections 3 and 6: the original ChaCha20 has a 64-bit
/// block counter and an 8-byte nonce; RFC 8439's (chacha20.rs) a 32-bit
/// counter and a 12-byte nonce. Both fill the same 16 words. Four zero
/// bytes (the counter's high half), then the sequence number as a
/// uint64, give the original layout for any counter below 2^32.
pub fn nonce(seq: u32) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[4..].copy_from_slice(&u64::from(seq).to_be_bytes());
    n
}

/// A packet whose tag did not match: changed on the way, or sealed with
/// another key or another sequence number.
#[derive(Debug, PartialEq, Eq)]
pub struct BadTag;

impl std::fmt::Display for BadTag {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(f, "the Poly1305 tag does not match")
    }
}

/// One direction's seal: the two halves of its 64-byte key.
pub struct ChaChaPoly {
    /// First half: the rest of the packet, and the Poly1305 key.
    main: [u8; 32],
    /// Second half: the 4-byte length only.
    len: [u8; 32],
}

impl ChaChaPoly {
    pub fn new(key: &[u8; KEY_LEN]) -> ChaChaPoly {
        let (main, len) = key.split_at(32);
        ChaChaPoly {
            main: main.try_into().expect("32 bytes"),
            len: len.try_into().expect("32 bytes"),
        }
    }

    /// Block 0 under the first half: its first 32 bytes are this
    /// packet's one-time Poly1305 key (r, then s).
    pub fn poly_key(&self, seq: u32) -> [u8; 32] {
        let b = chacha20::block(&self.main, 0, &nonce(seq));
        b[..32].try_into().expect("32 bytes")
    }

    /// The length, sealed or opened (XOR both ways): the first 4 bytes
    /// of block 0 under the second half.
    pub fn length(&self, seq: u32, four: [u8; 4]) -> [u8; 4] {
        let ks = chacha20::block(&self.len, 0, &nonce(seq));
        [0, 1, 2, 3].map(|i| four[i] ^ ks[i])
    }

    /// Seals one whole packet (its 4-byte length first) and appends
    /// the 16-byte tag: what goes on the wire.
    pub fn seal(&self, seq: u32, packet: &[u8]) -> Vec<u8> {
        let mut out = packet.to_vec();
        let head = self.length(seq, out[..4].try_into().expect("4"));
        out[..4].copy_from_slice(&head);
        // the rest: blocks 1, 2, ... (block 0 is the Poly1305 key)
        chacha20::xor_keystream(&self.main, 1, &nonce(seq), &mut out[4..]);
        let tag = poly1305::tag(&self.poly_key(seq), &out);
        out.extend_from_slice(&tag);
        out
    }

    /// Checks the tag first (the draft, section 7: "the MAC MUST be
    /// checked before decryption"), then opens the packet.
    pub fn open(&self, seq: u32, sealed: &[u8]) -> Result<Vec<u8>, BadTag> {
        if sealed.len() < 4 + TAG_LEN {
            return Err(BadTag);
        }
        let (body, tag) = sealed.split_at(sealed.len() - TAG_LEN);
        let want = poly1305::tag(&self.poly_key(seq), body);
        // every byte compared, so the time taken says nothing
        let diff = want.iter().zip(tag).fold(0, |acc, (a, b)| acc | (a ^ b));
        if diff != 0 {
            return Err(BadTag);
        }
        let mut out = body.to_vec();
        let head = self.length(seq, out[..4].try_into().expect("4"));
        out[..4].copy_from_slice(&head);
        chacha20::xor_keystream(&self.main, 1, &nonce(seq), &mut out[4..]);
        Ok(out)
    }
}

/// How many padding bytes a sealed packet needs: the fewest, at least 4,
/// that bring 1 + payload + padding (packet_length) to a multiple of 8.
pub fn padding_len(payload_len: usize) -> usize {
    let unpadded = 1 + payload_len;
    let mut pad = BLOCK - unpadded % BLOCK;
    if pad < crate::packet::MIN_PADDING {
        pad += BLOCK;
    }
    pad
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        let s: String = s.split_whitespace().collect();
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    // draft-ietf-sshm-chacha20-poly1305-04, Appendix A: one whole
    // packet, client to server, sequence number 7.
    const PACKET: &str = "00 00 00 48 06 5e 00 00 00 00 00 00 00 38 4c 6f
        72 65 6d 20 69 70 73 75 6d 20 64 6f 6c 6f 72 20
        73 69 74 20 61 6d 65 74 2c 20 63 6f 6e 73 65 63
        74 65 74 75 72 20 61 64 69 70 69 73 69 63 69 6e
        67 20 65 6c 69 74 4e 43 e8 04 dc 6c"; // Figure 4
    const KEY: &str = "8b bf f6 85 5f c1 02 33 8c 37 3e 73 aa c0 c9 14
        f0 76 a9 05 b2 44 4a 32 ee ca ff ea e2 2b ec c5
        e9 b7 a7 a5 82 5a 82 49 34 6e c1 c2 83 01 cf 39
        45 43 fc 75 69 88 7d 76 e1 68 f3 75 62 ac 07 40"; // Figure 5
    const WIRE: &str = "2c 3e cc e4 a5 bc 05 89 5b f0 7a 7b a9 56 b6 c6
        88 29 ac 7c 83 b7 80 b7 00 0e cd e7 45 af c7 05
        bb c3 78 ce 03 a2 80 23 6b 87 b5 3b ed 58 39 66
        23 02 b1 64 b6 28 6a 48 cd 1e 09 71 38 e3 cb 90
        9b 8b 2b 82 9d d1 8d 2a 35 ff 82 d9 95 34 9e 85
        5b f0 2c 29 8e f7 75 f2 d1 a7 e8 b8"; // Figure 18

    fn draft() -> ChaChaPoly {
        ChaChaPoly::new(&hex(KEY).try_into().unwrap())
    }

    #[test]
    fn chachapoly_draft_appendix_a_seal() {
        let packet = hex(PACKET);
        assert_eq!(packet.len(), 76);
        let wire = draft().seal(7, &packet);
        assert_eq!(wire, hex(WIRE));
        assert_eq!(wire.len(), 92);
        // Figure 8: the sealed length
        assert_eq!(wire[..4], hex("2c 3e cc e4")[..]);
        // Figure 17: the tag
        let tag = hex("95 34 9e 85 5b f0 2c 29 8e f7 75 f2 d1 a7 e8 b8");
        assert_eq!(wire[76..], tag[..]);
    }

    #[test]
    fn chachapoly_draft_appendix_a_open() {
        let opened = draft().open(7, &hex(WIRE)).unwrap();
        assert_eq!(opened, hex(PACKET));
        assert_eq!(&opened[14..19], b"Lorem");
    }

    // Figure 15's top two rows: r (clamped) and s, the draft's 'n'.
    #[test]
    fn chachapoly_draft_poly_key() {
        let k = draft().poly_key(7);
        let r = u128::from_le_bytes(k[..16].try_into().unwrap());
        let s = u128::from_le_bytes(k[16..].try_into().unwrap());
        assert_eq!(r, 0xa4487348a6b4d75d046d187afba86ef6);
        let clamped = r & 0x0ffffffc0ffffffc0ffffffc0fffffff;
        assert_eq!(clamped, 0x0448734806b4d75c046d18780ba86ef6);
        assert_eq!(s, 0xdd5b9fd065a5e1c1e0be63faebc13a8f);
    }

    // Figures 6, 9 and 14: the starting words, with the sequence number
    // in the bottom right corner as 0x07000000.
    #[test]
    fn chachapoly_draft_starting_words() {
        let key: [u8; 64] = hex(KEY).try_into().unwrap();
        let second: [u8; 32] = key[32..].try_into().unwrap();
        let s = chacha20::state(&second, 0, &nonce(7));
        assert_eq!(s[4..8], [0xa5a7b7e9, 0x49825a82, 0xc2c16e34, 0x39cf0183]);
        assert_eq!(s[12..], [0, 0, 0, 0x07000000]);
        let first: [u8; 32] = key[..32].try_into().unwrap();
        let s = chacha20::state(&first, 2, &nonce(7));
        assert_eq!(s[12..], [2, 0, 0, 0x07000000]);
    }

    // One changed bit anywhere, a wrong sequence number, or the other
    // direction's key: the tag catches each, and nothing is opened.
    #[test]
    fn chachapoly_refuses_changes() {
        let wire = hex(WIRE);
        for i in 0..wire.len() {
            let mut w = wire.clone();
            w[i] ^= 1;
            assert_eq!(draft().open(7, &w), Err(BadTag), "byte {i}");
        }
        assert_eq!(draft().open(6, &wire), Err(BadTag));
        assert_eq!(draft().open(8, &wire), Err(BadTag));
        let other = ChaChaPoly::new(&[1; 64]);
        assert_eq!(other.open(7, &wire), Err(BadTag));
    }

    // Without the tag, a flipped bit in the sealed bytes flips the same
    // bit of what opens: 'h' (0x68) becomes 'i' (0x69).
    #[test]
    fn chachapoly_xor_alone_lets_bits_through() {
        let c = draft();
        let packet = hex(PACKET);
        let mut wire = c.seal(7, &packet);
        wire[14] ^= 1; // the first letter of "Lorem"
        let mut body = wire[..76].to_vec();
        chacha20::xor_keystream(&c.main, 1, &nonce(7), &mut body[4..]);
        assert_eq!(body[14], b'L' ^ 1);
        assert_eq!(&body[15..19], b"orem");
    }

    // The sealed packets of chapter 5, by hand: SERVICE_REQUEST and
    // SERVICE_ACCEPT carry a 17-byte payload; NEWKEYS-sized payloads 1.
    #[test]
    fn chachapoly_padding_rule() {
        assert_eq!(padding_len(17), 6); // 1 + 17 + 6 = 24
        assert_eq!(padding_len(65), 6); // the draft's packet: 72
        assert_eq!(padding_len(1), 6); // 1 + 1 + 6 = 8
        for n in 1..2000 {
            let p = padding_len(n);
            assert!((4..4 + 8).contains(&p));
            assert_eq!((1 + n + p) % 8, 0);
        }
    }

    // RFC 8439 2.4.2, "Sunscreen": ChaCha20 as a cipher, block 1 on.
    #[test]
    fn rfc8439_2_4_2_sunscreen() {
        let key: [u8; 32] = core::array::from_fn(|i| i as u8);
        let n: [u8; 12] = hex("00 00 00 00 00 00 00 4a 00 00 00 00")
            .try_into()
            .unwrap();
        let mut m = b"Ladies and Gentlemen of the class of '99: If I could \
            offer you only one tip for the future, sunscreen would be it."
            .to_vec();
        assert_eq!(m.len(), 114);
        chacha20::xor_keystream(&key, 1, &n, &mut m);
        assert_eq!(m[..8], hex("6e 2e 35 9a 25 68 f9 80")[..]);
        assert_eq!(m[112..], hex("87 4d")[..]);
    }

    // RFC 8439 2.6.2: the one-time Poly1305 key is block 0, the same
    // rule the SSH construction uses.
    #[test]
    fn rfc8439_2_6_2_poly_key_from_block_0() {
        let key: [u8; 32] = core::array::from_fn(|i| 0x80 + i as u8);
        let n: [u8; 12] = hex("00 00 00 00 00 01 02 03 04 05 06 07")
            .try_into()
            .unwrap();
        let want = hex("8a d5 a0 8b 90 5f 81 cc 81 50 40 27 4a b2 94 71
            a8 33 b6 37 e3 fd 0d a5 08 db b8 e2 fd d1 a6 46");
        assert_eq!(chacha20::block(&key, 0, &n)[..32], want[..]);
    }

    #[test]
    fn chachapoly_nonce_is_the_sequence_number() {
        assert_eq!(nonce(7), [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 7]);
        assert_eq!(nonce(3)[11], 3);
        assert_eq!(nonce(0x01020304)[8..], [1, 2, 3, 4]);
    }
}
