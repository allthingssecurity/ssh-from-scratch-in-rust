// Copied unchanged from the VPN book's pouch (MIT, the author's own
// code): vpn-book commit c4b4fab6768c28b90f49727c568b436406977e24,
// code/pouch/src/chacha20.rs.
// Its comments' chapter numbers are the VPN book's (conch/NOTE.md).

//! ChaCha20 (RFC 8439, sections 2.1 to 2.4): a 32-byte key and a 12-byte
//! nonce make a long row of random-looking bytes, the keystream, which is
//! XORed onto the message. The same call seals and opens.
//!
//! Learning code: not audited, never for real secrets.

/// "expand 32-byte k" in four little-endian words (RFC 8439, 2.3): the
/// first row of every block, the same for everyone.
pub const CONSTANTS: [u32; 4] =
    [0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574];

/// One quarter round on four of the sixteen words (RFC 8439, 2.1 and
/// 2.2): add, XOR, roll, four times. Only the indices are inputs, never
/// a secret, so every key takes the same steps in the same time.
pub fn quarter_round(
    s: &mut [u32; 16],
    a: usize,
    b: usize,
    c: usize,
    d: usize,
) {
    s[a] = s[a].wrapping_add(s[b]);
    s[d] = (s[d] ^ s[a]).rotate_left(16);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_left(12);
    s[a] = s[a].wrapping_add(s[b]);
    s[d] = (s[d] ^ s[a]).rotate_left(8);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_left(7);
}

/// The starting state (RFC 8439, 2.3): 4 constant words, 8 key words,
/// the block counter, 3 nonce words. All read little-endian.
pub fn state(key: &[u8; 32], counter: u32, nonce: &[u8; 12]) -> [u32; 16] {
    let word = |b: &[u8]| u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
    let mut s = [0u32; 16];
    s[..4].copy_from_slice(&CONSTANTS);
    for i in 0..8 {
        s[4 + i] = word(&key[4 * i..]);
    }
    s[12] = counter;
    for i in 0..3 {
        s[13 + i] = word(&nonce[4 * i..]);
    }
    s
}

/// The 20 rounds alone: ten times a column round, then a diagonal one.
pub fn rounds(s: &mut [u32; 16]) {
    for _ in 0..10 {
        quarter_round(s, 0, 4, 8, 12); // the four columns
        quarter_round(s, 1, 5, 9, 13);
        quarter_round(s, 2, 6, 10, 14);
        quarter_round(s, 3, 7, 11, 15);
        quarter_round(s, 0, 5, 10, 15); // the four diagonals
        quarter_round(s, 1, 6, 11, 12);
        quarter_round(s, 2, 7, 8, 13);
        quarter_round(s, 3, 4, 9, 14);
    }
}

/// One 64-byte block of keystream (RFC 8439, 2.3): stir a copy of the
/// state 20 rounds, then add the starting state back in, word by word.
/// Without that last addition the rounds could be run backwards to the
/// key.
pub fn block(key: &[u8; 32], counter: u32, nonce: &[u8; 12]) -> [u8; 64] {
    let start = state(key, counter, nonce);
    let mut s = start;
    rounds(&mut s);
    let mut out = [0u8; 64];
    for i in 0..16 {
        let w = s[i].wrapping_add(start[i]);
        out[4 * i..4 * i + 4].copy_from_slice(&w.to_le_bytes());
    }
    out
}

/// Chapter 10: how many blocks `xor_keystream` makes at once.
pub const LANES: usize = 4;

/// One word of the state for four blocks side by side, one per lane.
type Row = [u32; LANES];

#[inline(always)]
fn add(x: &mut Row, y: &Row) {
    for l in 0..LANES {
        x[l] = x[l].wrapping_add(y[l]);
    }
}

#[inline(always)]
fn xor_roll(x: &mut Row, y: &Row, n: u32) {
    for l in 0..LANES {
        x[l] = (x[l] ^ y[l]).rotate_left(n);
    }
}

/// Chapter 10: the quarter round on four blocks at once. The same four
/// lines as `quarter_round`; each step now works on a row of four words,
/// one per block. The four are independent, so the processor can work on
/// them side by side instead of waiting for each result in turn. (On the
/// Mac, Rust 1.100 keeps them in ordinary registers, not 128-bit vector
/// ones; vector instructions would need `unsafe`, which pouch keeps for
/// its TUN files.)
#[inline(always)]
fn quarter4(s: &mut [Row; 16], a: usize, b: usize, c: usize, d: usize) {
    let (mut va, mut vb, mut vc, mut vd) = (s[a], s[b], s[c], s[d]);
    add(&mut va, &vb);
    xor_roll(&mut vd, &va, 16);
    add(&mut vc, &vd);
    xor_roll(&mut vb, &vc, 12);
    add(&mut va, &vb);
    xor_roll(&mut vd, &va, 8);
    add(&mut vc, &vd);
    xor_roll(&mut vb, &vc, 7);
    (s[a], s[b], s[c], s[d]) = (va, vb, vc, vd);
}

/// Chapter 10: XOR four blocks of keystream (counters `counter` to
/// `counter + 3`) onto up to 256 bytes of `data`.
fn xor4(start: &[u32; 16], counter: u32, data: &mut [u8]) {
    let mut first = [[0u32; LANES]; 16];
    for i in 0..16 {
        first[i] = [start[i]; LANES];
    }
    for (l, word) in first[12].iter_mut().enumerate() {
        *word = counter.wrapping_add(l as u32);
    }
    let mut s = first;
    for _ in 0..10 {
        quarter4(&mut s, 0, 4, 8, 12);
        quarter4(&mut s, 1, 5, 9, 13);
        quarter4(&mut s, 2, 6, 10, 14);
        quarter4(&mut s, 3, 7, 11, 15);
        quarter4(&mut s, 0, 5, 10, 15);
        quarter4(&mut s, 1, 6, 11, 12);
        quarter4(&mut s, 2, 7, 8, 13);
        quarter4(&mut s, 3, 4, 9, 14);
    }
    let mut words = [[0u8; 4]; 16 * LANES];
    for l in 0..LANES {
        for i in 0..16 {
            words[16 * l + i] = s[i][l].wrapping_add(first[i][l]).to_le_bytes();
        }
    }
    for (byte, k) in data.iter_mut().zip(words.as_flattened()) {
        *byte ^= k;
    }
}

/// XOR the keystream onto `data`, block `counter`, `counter + 1`, ...
/// (RFC 8439, 2.4). Sealing and opening are the same call. Chapter 10:
/// the starting state is built once, and the blocks come four at a time.
pub fn xor_keystream(
    key: &[u8; 32],
    counter: u32,
    nonce: &[u8; 12],
    data: &mut [u8],
) {
    let start = state(key, counter, nonce);
    for (j, chunk) in data.chunks_mut(64 * LANES).enumerate() {
        let c = counter.wrapping_add((j * LANES) as u32);
        xor4(&start, c, chunk);
    }
}

/// Chapter 9's way, one block at a time, kept to compare against (the
/// tests, and the chapter's speed example).
pub fn xor_keystream_one_by_one(
    key: &[u8; 32],
    counter: u32,
    nonce: &[u8; 12],
    data: &mut [u8],
) {
    for (j, chunk) in data.chunks_mut(64).enumerate() {
        let ks = block(key, counter.wrapping_add(j as u32), nonce);
        for (byte, k) in chunk.iter_mut().zip(ks) {
            *byte ^= k;
        }
    }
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

    #[test]
    fn constants_spell_expand_32_byte_k() {
        let mut b = Vec::new();
        for w in CONSTANTS {
            b.extend_from_slice(&w.to_le_bytes());
        }
        assert_eq!(b, b"expand 32-byte k");
    }

    // The chapter's first line by hand, on small numbers: a += b; d ^= a;
    // d <<<= 16 with a = 1, b = 2, d = 4 gives a = 3, d = 7 << 16.
    #[test]
    fn first_line_on_small_numbers() {
        let mut a: u32 = 1;
        let b: u32 = 2;
        let mut d: u32 = 4;
        a = a.wrapping_add(b);
        d = (d ^ a).rotate_left(16);
        assert_eq!((a, d), (3, 0x0007_0000));
    }

    // RFC 8439, 2.1.1: the quarter round on four numbers.
    #[test]
    fn rfc8439_2_1_1_quarter_round() {
        let mut s = [0u32; 16];
        s[..4].copy_from_slice(&[
            0x1111_1111,
            0x0102_0304,
            0x9b8d_6f43,
            0x0123_4567,
        ]);
        quarter_round(&mut s, 0, 1, 2, 3);
        assert_eq!(
            s[..4],
            [0xea2a_92f4, 0xcb1c_f8ce, 0x4581_472e, 0x5881_c4bb]
        );
    }

    // RFC 8439, 2.3.2: the state, the state after 20 rounds, and the block.
    #[test]
    fn rfc8439_2_3_2_block() {
        let key: [u8; 32] = core::array::from_fn(|i| i as u8);
        let nonce: [u8; 12] =
            hex("000000090000004a00000000").try_into().unwrap();
        let s = state(&key, 1, &nonce);
        assert_eq!(
            s[12..],
            [0x0000_0001, 0x0900_0000, 0x4a00_0000, 0x0000_0000]
        );
        let mut r = s;
        rounds(&mut r);
        assert_eq!(
            r[..4],
            [0x8377_78ab, 0xe238_d763, 0xa67a_e21e, 0x5950_bb2f]
        );
        let want = hex("10 f1 e7 e4 d1 3b 59 15 50 0f dd 1f a3 20 71 c4
             c7 d1 f4 c7 33 c0 68 03 04 22 aa 9a c3 d4 6c 4e
             d2 82 64 46 07 9f aa 09 14 c2 d7 05 d9 8b 02 a2
             b5 12 9c d1 de 16 4e b9 cb d0 83 e8 a2 50 3c 4e");
        assert_eq!(block(&key, 1, &nonce).to_vec(), want);
    }

    // RFC 8439, A.2, test vector #2: 375 bytes, so the four-at-a-time
    // path, its last partial run of blocks, and a counter that starts at 1.
    #[test]
    fn rfc8439_a_2_vector_2() {
        let mut key = [0u8; 32];
        key[31] = 1;
        let nonce: [u8; 12] =
            hex("000000000000000000000002").try_into().unwrap();
        let mut m = b"Any submission to the IETF intended by the \
            Contributor for publication as all or part of an IETF \
            Internet-Draft or RFC and any statement made within the context \
            of an IETF activity is considered an \"IETF Contribution\". Such \
            statements include oral statements in IETF sessions, as well as \
            written and electronic communications made at any time or \
            place, which are addressed to"
            .to_vec();
        assert_eq!(m.len(), 375);
        let want = hex("a3 fb f0 7d f3 fa 2f de 4f 37 6c a2 3e 82 73 70
            41 60 5d 9f 4f 4f 57 bd 8c ff 2c 1d 4b 79 55 ec
            2a 97 94 8b d3 72 29 15 c8 f3 d3 37 f7 d3 70 05
            0e 9e 96 d6 47 b7 c3 9f 56 e0 31 ca 5e b6 25 0d
            40 42 e0 27 85 ec ec fa 4b 4b b5 e8 ea d0 44 0e
            20 b6 e8 db 09 d8 81 a7 c6 13 2f 42 0e 52 79 50
            42 bd fa 77 73 d8 a9 05 14 47 b3 29 1c e1 41 1c
            68 04 65 55 2a a6 c4 05 b7 76 4d 5e 87 be a8 5a
            d0 0f 84 49 ed 8f 72 d0 d6 62 ab 05 26 91 ca 66
            42 4b c8 6d 2d f8 0e a4 1f 43 ab f9 37 d3 25 9d
            c4 b2 d0 df b4 8a 6c 91 39 dd d7 f7 69 66 e9 28
            e6 35 55 3b a7 6c 5c 87 9d 7b 35 d4 9e b2 e6 2b
            08 71 cd ac 63 89 39 e2 5e 8a 1e 0e f9 d5 28 0f
            a8 ca 32 8b 35 1c 3c 76 59 89 cb cf 3d aa 8b 6c
            cc 3a af 9f 39 79 c9 2b 37 20 fc 88 dc 95 ed 84
            a1 be 05 9c 64 99 b9 fd a2 36 e7 e8 18 b0 4b 0b
            c3 9c 1e 87 6b 19 3b fe 55 69 75 3f 88 12 8c c0
            8a aa 9b 63 d1 a1 6f 80 ef 25 54 d7 18 9c 41 1f
            58 69 ca 52 c5 b8 3f a3 6f f2 16 b9 c1 d3 00 62
            be bc fd 2d c5 bc e0 91 19 34 fd a7 9a 86 f6 e6
            98 ce d7 59 c3 ff 9b 64 77 33 8f 3d a4 f9 cd 85
            14 ea 99 82 cc af b3 41 b2 38 4d d9 02 f3 d1 ab
            7a c6 1d d2 9c 6f 21 ba 5b 86 2f 37 30 e3 7c fd
            c4 fd 80 6c 22 f2 21");
        xor_keystream(&key, 1, &nonce, &mut m);
        assert_eq!(m, want);
    }

    // Chapter 10: four at a time gives the same bytes as one by one, for
    // every length from 0 to 600 and a counter that wraps.
    #[test]
    fn four_at_a_time_matches_one_by_one() {
        let key: [u8; 32] = core::array::from_fn(|i| (i * 7) as u8);
        let nonce = [3u8; 12];
        for len in 0..=600 {
            for counter in [0, 1, u32::MAX - 2] {
                let mut a: Vec<u8> = (0..len).map(|i| i as u8).collect();
                let mut b = a.clone();
                xor_keystream(&key, counter, &nonce, &mut a);
                xor_keystream_one_by_one(&key, counter, &nonce, &mut b);
                assert_eq!(a, b, "len {len}, counter {counter}");
            }
        }
    }

    #[test]
    fn sealing_twice_opens() {
        let key = [7u8; 32];
        let nonce = [1u8; 12];
        let mut m = b"send revati-v3.pdf".to_vec();
        xor_keystream(&key, 1, &nonce, &mut m);
        assert_ne!(m, b"send revati-v3.pdf");
        xor_keystream(&key, 1, &nonce, &mut m);
        assert_eq!(m, b"send revati-v3.pdf");
    }
}
