//! Chapter 15: AES-256 (FIPS 197), encryption only, built from scratch.
//!
//! AES turns 16 bytes into 16 other bytes under a key. GCM (aesgcm.rs)
//! only ever runs it forwards, so the inverse cipher is left out.
//!
//! ```text
//! the state      16 bytes as a 4 x 4 grid, filled column by column
//! one round      SubBytes     each byte through the S-box
//!                ShiftRows    row r slides r places to the left
//!                MixColumns   each column mixed with 2, 3, 1, 1
//!                AddRoundKey  XOR with 16 bytes of the expanded key
//! AES-256        a 32-byte key, 14 rounds, 15 round keys (240 bytes)
//! ```
//!
//! This AES works one byte at a time, so it is slow; and it reads the
//! S-box at an index that depends on the key, so its timing can depend
//! on the key through the CPU's cache. The CPU's own AES instructions,
//! which OpenSSH uses, have neither problem.
//! Learning code: not audited, never for real secrets.

/// FIPS 197 4.2.1: multiplying by 2 in AES's field (xtime). Shift left
/// one place; if a bit fell off the top, XOR in 0x1b, which is what
/// x^8 is worth here (x^8 = x^4 + x^3 + x + 1).
pub const fn xtime(b: u8) -> u8 {
    let carry = if b & 0x80 != 0 { 0x1b } else { 0 };
    (b << 1) ^ carry
}

/// FIPS 197 4.2: any product, by repeated doubling: add (XOR) the
/// doublings of `a` that the bits of `b` pick.
pub const fn mul(a: u8, b: u8) -> u8 {
    let (mut a, mut b, mut p) = (a, b, 0u8);
    while b != 0 {
        if b & 1 != 0 {
            p ^= a;
        }
        a = xtime(a);
        b >>= 1;
    }
    p
}

/// The inverse in AES's field: a^254, since a^255 = 1 for every a that
/// is not 0 (FIPS 197 4.4). 0 has no inverse and maps to 0.
pub const fn inverse(a: u8) -> u8 {
    // 254 = 0b1111_1110: square and multiply
    let (mut result, mut base, mut e) = (1u8, a, 254u32);
    while e != 0 {
        if e & 1 != 0 {
            result = mul(result, base);
        }
        base = mul(base, base);
        e >>= 1;
    }
    if a == 0 { 0 } else { result }
}

/// FIPS 197 5.1.1: the S-box is the inverse, then a fixed mix of its
/// bits (the byte XOR four rotations of itself) and the constant 0x63.
pub const fn sub_byte(x: u8) -> u8 {
    let b = inverse(x);
    b ^ b.rotate_left(1)
        ^ b.rotate_left(2)
        ^ b.rotate_left(3)
        ^ b.rotate_left(4)
        ^ 0x63
}

const fn make_sbox() -> [u8; 256] {
    let mut t = [0u8; 256];
    let mut i = 0;
    while i < 256 {
        t[i] = sub_byte(i as u8);
        i += 1;
    }
    t
}

/// The S-box, worked out once by the compiler from `sub_byte`.
pub const SBOX: [u8; 256] = make_sbox();

/// AES-256: a 32-byte key.
pub const KEY_LEN: usize = 32;
/// FIPS 197 5, table 4: AES-256 has 14 rounds.
pub const ROUNDS: usize = 14;

/// An AES-256 key, expanded into its 15 round keys (FIPS 197 5.2).
#[derive(Clone)]
pub struct Aes256 {
    round_keys: [[u8; 16]; ROUNDS + 1],
}

impl Aes256 {
    pub fn new(key: &[u8; KEY_LEN]) -> Aes256 {
        let w = expand(key);
        let mut round_keys = [[0u8; 16]; ROUNDS + 1];
        for (r, rk) in round_keys.iter_mut().enumerate() {
            for c in 0..4 {
                rk[4 * c..4 * c + 4].copy_from_slice(&w[4 * r + c]);
            }
        }
        Aes256 { round_keys }
    }

    /// FIPS 197 5.1, Cipher(): one 16-byte block, in place.
    pub fn encrypt_block(&self, block: &mut [u8; 16]) {
        add_round_key(block, &self.round_keys[0]);
        for round_key in &self.round_keys[1..ROUNDS] {
            sub_bytes(block);
            shift_rows(block);
            mix_columns(block);
            add_round_key(block, round_key);
        }
        // the last round has no MixColumns
        sub_bytes(block);
        shift_rows(block);
        add_round_key(block, &self.round_keys[ROUNDS]);
    }
}

/// FIPS 197 5.2, KeyExpansion(): 60 words of 4 bytes from 8. Every
/// 8th word is rotated, put through the S-box and given a round
/// constant; the 4th after it goes through the S-box only.
pub fn expand(key: &[u8; KEY_LEN]) -> [[u8; 4]; 4 * (ROUNDS + 1)] {
    const NK: usize = 8;
    let mut w = [[0u8; 4]; 4 * (ROUNDS + 1)];
    for (i, word) in w.iter_mut().take(NK).enumerate() {
        word.copy_from_slice(&key[4 * i..4 * i + 4]);
    }
    let mut rcon = 1u8;
    for i in NK..w.len() {
        let mut t = w[i - 1];
        if i % NK == 0 {
            t.rotate_left(1);
            t = t.map(|b| SBOX[b as usize]);
            t[0] ^= rcon;
            rcon = xtime(rcon);
        } else if i % NK == 4 {
            t = t.map(|b| SBOX[b as usize]);
        }
        for j in 0..4 {
            w[i][j] = w[i - NK][j] ^ t[j];
        }
    }
    w
}

fn add_round_key(s: &mut [u8; 16], k: &[u8; 16]) {
    for (b, k) in s.iter_mut().zip(k) {
        *b ^= k;
    }
}

fn sub_bytes(s: &mut [u8; 16]) {
    for b in s.iter_mut() {
        *b = SBOX[*b as usize];
    }
}

/// Byte i of the block sits in row i % 4, column i / 4.
fn shift_rows(s: &mut [u8; 16]) {
    let old = *s;
    for r in 1..4 {
        for c in 0..4 {
            s[r + 4 * c] = old[r + 4 * ((c + r) % 4)];
        }
    }
}

/// FIPS 197 5.1.3: each column times the fixed column 2, 1, 1, 3.
fn mix_columns(s: &mut [u8; 16]) {
    for c in 0..4 {
        let a = [s[4 * c], s[4 * c + 1], s[4 * c + 2], s[4 * c + 3]];
        for r in 0..4 {
            s[4 * c + r] = mul(a[r], 2)
                ^ mul(a[(r + 1) % 4], 3)
                ^ a[(r + 2) % 4]
                ^ a[(r + 3) % 4];
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub fn unhex(s: &str) -> Vec<u8> {
        (0..s.len() / 2)
            .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
            .collect()
    }

    // FIPS 197 4.2 and 4.2.1: {57} . {83} = {c1}; xtime's chain
    // {57}, {ae}, {47}, {8e}, {07}; {57} . {13} = {fe}.
    #[test]
    fn aes_field_by_hand() {
        assert_eq!(mul(0x57, 0x83), 0xc1);
        assert_eq!(xtime(0x57), 0xae);
        assert_eq!(xtime(0xae), 0x47);
        assert_eq!(xtime(0x47), 0x8e);
        assert_eq!(xtime(0x8e), 0x07);
        assert_eq!(mul(0x57, 0x13), 0xfe);
        // {53} and {ca} are each other's inverse
        assert_eq!(mul(0x53, 0xca), 0x01);
        assert_eq!(inverse(0x53), 0xca);
    }

    // FIPS 197 5.1.1: S-box({53}) = {ed}; and the table's corners.
    #[test]
    fn aes_sbox() {
        assert_eq!(SBOX[0x53], 0xed);
        assert_eq!(SBOX[0x00], 0x63);
        assert_eq!(SBOX[0x01], 0x7c);
        assert_eq!(SBOX[0xff], 0x16);
        // a permutation: every byte appears once
        let mut seen = [false; 256];
        for b in SBOX {
            assert!(!seen[b as usize]);
            seen[b as usize] = true;
        }
    }

    // FIPS 197 appendix A.3: the expanded key for a 256-bit key.
    #[test]
    fn aes_key_expansion_a3() {
        let key: [u8; 32] = unhex(
            "603deb1015ca71be2b73aef0857d7781\
             1f352c073b6108d72d9810a30914dff4",
        )
        .try_into()
        .unwrap();
        let w = expand(&key);
        let word = |i: usize| u32::from_be_bytes(w[i]);
        assert_eq!(word(8), 0x9ba35411);
        assert_eq!(word(9), 0x8e6925af);
        assert_eq!(word(10), 0xa51a8b5f);
        assert_eq!(word(11), 0x2067fcde);
        assert_eq!(word(59), 0x706c631e);
    }

    // FIPS 197 appendix C.3: AES-256 on one block.
    #[test]
    fn aes256_fips197_c3() {
        let key: [u8; 32] = unhex(
            "000102030405060708090a0b0c0d0e0f\
             101112131415161718191a1b1c1d1e1f",
        )
        .try_into()
        .unwrap();
        let mut block: [u8; 16] = unhex("00112233445566778899aabbccddeeff")
            .try_into()
            .unwrap();
        Aes256::new(&key).encrypt_block(&mut block);
        assert_eq!(block.to_vec(), unhex("8ea2b7ca516745bfeafc49904b496089"));
    }
}
