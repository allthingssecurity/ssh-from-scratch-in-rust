// Copied unchanged from the VPN book's pouch (MIT, the author's own
// code): vpn-book commit c4b4fab6768c28b90f49727c568b436406977e24,
// code/pouch/src/poly1305.rs.
// Its comments' chapter numbers are the VPN book's (conch/NOTE.md).

//! Poly1305 (RFC 8439, section 2.5): a one-time key of 32 bytes, r and s,
//! turns any message into a 16-byte tag. The message, 16 bytes at a time,
//! becomes the coefficients of a polynomial, evaluated at the secret point
//! r on a clock of 2^130 - 5 hours; s is added at the end. A key seals one
//! message only.
//!
//! Numbers of 130 bits do not fit in a u128, so they are kept in pieces
//! (limbs). Chapter 3 used five 26-bit limbs in u32s, products in u64s;
//! chapter 10 uses three limbs of 44, 44 and 42 bits in u64s, products in
//! u128s, which the 64-bit processors pouch runs on multiply in a few
//! instructions: nine products a block instead of twenty-five. Both are
//! the layouts of the public-domain poly1305-donna (RFC 8439, section 3).
//! Every message of the same length takes the same steps: no branch
//! depends on the key or the message.
//!
//! Learning code: not audited, never for real secrets.

const MASK: u32 = (1 << 26) - 1;

/// A number below 2^130 in five 26-bit limbs, lowest first.
type Limbs = [u32; 5];

/// Five 26-bit limbs from 16 little-endian bytes, plus `top` (1 << 24 in
/// the last limb is 2^128: the "one bit beyond the block" of RFC 8439).
fn limbs(b: &[u8; 16], top: u32) -> Limbs {
    let w = |i: usize| u32::from_le_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]]);
    [
        w(0) & MASK,
        (w(3) >> 2) & MASK,
        (w(6) >> 4) & MASK,
        (w(9) >> 6) & MASK,
        (w(12) >> 8) | top,
    ]
}

/// Chapters 3 to 9: the tag with five 26-bit limbs, kept to compare
/// against (the tests, and chapter 10's speed example).
pub fn tag_26bit(key: &[u8; 32], msg: &[u8]) -> [u8; 16] {
    // Clamp r (RFC 8439, 2.5): clear the top 4 bits of bytes 3, 7, 11,
    // 15 and the bottom 2 bits of bytes 4, 8, 12.
    let mut rb: [u8; 16] = key[..16].try_into().expect("16 bytes");
    for i in [3, 7, 11, 15] {
        rb[i] &= 15;
    }
    for i in [4, 8, 12] {
        rb[i] &= 252;
    }
    let r = limbs(&rb, 0);
    let mut h: Limbs = [0; 5];
    for chunk in msg.chunks(16) {
        // A short last block gets its 0x01 right after its last byte.
        let mut b = [0u8; 16];
        b[..chunk.len()].copy_from_slice(chunk);
        let top = if chunk.len() == 16 {
            1 << 24
        } else {
            b[chunk.len()] = 1;
            0
        };
        let m = limbs(&b, top);
        for i in 0..5 {
            h[i] += m[i];
        }
        h = times_r(&h, &r);
    }
    finish(h, key[16..].try_into().expect("16 bytes"))
}

/// h × r on the clock of 2^130 - 5. A piece of the product that lands at
/// 2^130 or above wraps round to the bottom times 5, because 2^130 is 5
/// hours past the clock's 12 o'clock: that is what the `* 5` below does.
fn times_r(h: &Limbs, r: &Limbs) -> Limbs {
    let [h0, h1, h2, h3, h4] = h.map(u64::from);
    let [r0, r1, r2, r3, r4] = r.map(u64::from);
    let (s1, s2, s3, s4) = (r1 * 5, r2 * 5, r3 * 5, r4 * 5);
    let d = [
        h0 * r0 + h1 * s4 + h2 * s3 + h3 * s2 + h4 * s1,
        h0 * r1 + h1 * r0 + h2 * s4 + h3 * s3 + h4 * s2,
        h0 * r2 + h1 * r1 + h2 * r0 + h3 * s4 + h4 * s3,
        h0 * r3 + h1 * r2 + h2 * r1 + h3 * r0 + h4 * s4,
        h0 * r4 + h1 * r3 + h2 * r2 + h3 * r1 + h4 * r0,
    ];
    // Carry each limb's spill-over into the next; the top one wraps.
    let mut out: Limbs = [0; 5];
    let mut carry = 0u64;
    for i in 0..5 {
        let v = d[i] + carry;
        out[i] = (v as u32) & MASK;
        carry = v >> 26;
    }
    let v = u64::from(out[0]) + carry * 5;
    out[0] = (v as u32) & MASK;
    out[1] += (v >> 26) as u32;
    out
}

/// Reduce h fully below 2^130 - 5, add s, keep the low 128 bits.
fn finish(mut h: Limbs, s: &[u8; 16]) -> [u8; 16] {
    let mut carry = 0;
    for _ in 0..2 {
        for limb in h.iter_mut() {
            *limb += carry;
            carry = *limb >> 26;
            *limb &= MASK;
        }
        h[0] += carry * 5;
        carry = 0;
    }
    // g = h + 5 - 2^130. If that does not go below zero, h was at least
    // 2^130 - 5 and g is the answer; pick it without a branch.
    let mut g: Limbs = [0; 5];
    let mut c = 5;
    for i in 0..5 {
        let v = h[i] + c;
        g[i] = v & MASK;
        c = v >> 26;
    }
    let use_g = 0u32.wrapping_sub(c); // all ones if g >= 0, else zero
    for i in 0..5 {
        h[i] = (h[i] & !use_g) | (g[i] & use_g);
    }
    // h as 128 bits (the bits past 2^128 are dropped), plus s.
    let lo = u128::from(h[0])
        | u128::from(h[1]) << 26
        | u128::from(h[2]) << 52
        | u128::from(h[3]) << 78
        | u128::from(h[4]) << 104;
    lo.wrapping_add(u128::from_le_bytes(*s)).to_le_bytes()
}

/// Chapter 10: 44 bits.
const M44: u64 = (1 << 44) - 1;
/// Chapter 10: 42 bits, the top limb (44 + 44 + 42 = 130).
const M42: u64 = (1 << 42) - 1;

/// Chapter 10: Poly1305 as a running sum, fed in pieces, so the AEAD
/// need not copy its inputs into one buffer first.
pub struct Poly1305 {
    r: [u64; 3],
    s: [u8; 16],
    h: [u64; 3],
}

impl Poly1305 {
    /// Start with the one-time key: r clamped (RFC 8439, 2.5), then s.
    pub fn new(key: &[u8; 32]) -> Poly1305 {
        let mut rb: [u8; 16] = key[..16].try_into().expect("16 bytes");
        for i in [3, 7, 11, 15] {
            rb[i] &= 15;
        }
        for i in [4, 8, 12] {
            rb[i] &= 252;
        }
        Poly1305 {
            r: limbs64(&rb, 0),
            s: key[16..].try_into().expect("16 bytes"),
            h: [0; 3],
        }
    }

    /// One 16-byte block, plus `top` (2^128 for a whole block).
    fn block(&mut self, b: &[u8; 16], top: u64) {
        let m = limbs64(b, top);
        for i in 0..3 {
            self.h[i] += m[i];
        }
        self.times_r();
    }

    /// Feed `data`, with a short last piece padded with zeros to 16 bytes
    /// and taken as a whole block: the AEAD's own padding (RFC 8439, 2.8).
    pub fn update_padded(&mut self, data: &[u8]) {
        let (blocks, rest) = data.as_chunks::<16>();
        for b in blocks {
            self.block(b, 1 << 40);
        }
        if !rest.is_empty() {
            let mut b = [0u8; 16];
            b[..rest.len()].copy_from_slice(rest);
            self.block(&b, 1 << 40);
        }
    }

    /// h × r on the clock of 2^130 - 5, as in `times_r` with three limbs.
    /// A piece that lands at 2^130 or above wraps round times 5; one at
    /// 2^132 (two limbs up) wraps round times 5 × 4 = 20.
    fn times_r(&mut self) {
        let [h0, h1, h2] = self.h.map(u128::from);
        let [r0, r1, r2] = self.r.map(u128::from);
        let (s1, s2) = (r1 * 20, r2 * 20);
        let d0 = h0 * r0 + h1 * s2 + h2 * s1;
        let mut d1 = h0 * r1 + h1 * r0 + h2 * s2;
        let mut d2 = h0 * r2 + h1 * r1 + h2 * r0;
        d1 += d0 >> 44;
        d2 += d1 >> 44;
        let mut h0 = (d0 as u64 & M44) + (d2 >> 42) as u64 * 5;
        let h1 = (d1 as u64 & M44) + (h0 >> 44);
        h0 &= M44;
        self.h = [h0, h1, d2 as u64 & M42];
    }

    /// Reduce h fully below 2^130 - 5, add s, keep the low 128 bits.
    pub fn finish(self) -> [u8; 16] {
        let [mut h0, mut h1, mut h2] = self.h;
        for _ in 0..2 {
            h2 += h1 >> 44;
            h1 &= M44;
            h0 += (h2 >> 42) * 5;
            h2 &= M42;
            h1 += h0 >> 44;
            h0 &= M44;
        }
        // g = h + 5 - 2^130; if it does not go below zero, it is the
        // answer. Picked without a branch, as in `finish`.
        let g0 = h0 + 5;
        let g1 = h1 + (g0 >> 44);
        let g2 = (h2 + (g1 >> 44)).wrapping_sub(1 << 42);
        let use_g = (g2 >> 63).wrapping_sub(1); // all ones if g >= 0
        let pick = |h: u64, g: u64| (h & !use_g) | (g & use_g);
        let (h0, h1, h2) =
            (pick(h0, g0 & M44), pick(h1, g1 & M44), pick(h2, g2));
        let lo = u128::from(h0) | u128::from(h1) << 44 | u128::from(h2) << 88;
        lo.wrapping_add(u128::from_le_bytes(self.s)).to_le_bytes()
    }
}

/// Chapter 10: three limbs of 44, 44 and 42 bits from 16 little-endian
/// bytes, plus `top` (1 << 40 in the last limb is 2^128).
fn limbs64(b: &[u8; 16], top: u64) -> [u64; 3] {
    let t0 = u64::from_le_bytes(b[..8].try_into().expect("8"));
    let t1 = u64::from_le_bytes(b[8..].try_into().expect("8"));
    [t0 & M44, ((t0 >> 44) | (t1 << 20)) & M44, (t1 >> 24) | top]
}

/// The tag of `msg` under the one-time key `key` (r, then s). A short
/// last block gets its 0x01 right after its last byte (RFC 8439, 2.5).
pub fn tag(key: &[u8; 32], msg: &[u8]) -> [u8; 16] {
    let mut p = Poly1305::new(key);
    let (blocks, rest) = msg.as_chunks::<16>();
    for b in blocks {
        p.block(b, 1 << 40);
    }
    if !rest.is_empty() {
        let mut b = [0u8; 16];
        b[..rest.len()].copy_from_slice(rest);
        b[rest.len()] = 1;
        p.block(&b, 0);
    }
    p.finish()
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

    // The chapter's small clock: 13 hours, the point r = 5, s = 9, the
    // message 3, 1, 4. The same steps as tag(), with tiny numbers.
    #[test]
    fn small_clock() {
        let (r, s) = (5, 9);
        let mut acc = 0;
        for m in [3, 1, 4] {
            acc = (acc + m) * r % 13;
        }
        assert_eq!(acc, 4);
        assert_eq!((acc + s) % 16, 13);
    }

    // RFC 8439, 2.5.2: "Cryptographic Forum Research Group".
    #[test]
    fn rfc8439_2_5_2() {
        let key: [u8; 32] =
            hex("85 d6 be 78 57 55 6d 33 7f 44 52 fe 42 d5 06 a8
             01 03 80 8a fb 0d b2 fd 4a bf f6 af 41 49 f5 1b")
            .try_into()
            .unwrap();
        let want = hex("a8 06 1d c1 30 51 36 c6 c2 2b 8b af 0c 01 27 a9");
        let t = tag(&key, b"Cryptographic Forum Research Group");
        assert_eq!(t.to_vec(), want);
        let t = tag_26bit(&key, b"Cryptographic Forum Research Group");
        assert_eq!(t.to_vec(), want);
    }

    // RFC 8439, A.3, test vectors 5 to 11: the corner cases of carrying
    // and of the final reduction, which a change of limbs could get
    // wrong. (r, s, data, tag), for both layouts.
    #[test]
    fn rfc8439_a_3_corner_cases() {
        let ff = "FF FF FF FF FF FF FF FF FF FF FF FF FF FF FF FF";
        let zero = "00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00";
        let two = "02 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00";
        let one = "01 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00";
        let r10 = "01 00 00 00 00 00 00 00 04 00 00 00 00 00 00 00";
        let three = "03 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00";
        let d10 = "E3 35 94 D7 50 5E 43 B9 00 00 00 00 00 00 00 00
                   33 94 D7 50 5E 43 79 CD 01 00 00 00 00 00 00 00
                   00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00";
        let cases = [
            (two, zero, ff.to_string(), three), // 5
            (two, ff, two.to_string(), three),  // 6
            (
                one,
                zero,
                format!(
                    "{ff} F0 FF FF FF FF FF FF FF FF FF FF FF FF FF FF FF \
                     11 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00"
                ),
                "05 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00",
            ), // 7
            (
                one,
                zero,
                format!(
                    "{ff} FB FE FE FE FE FE FE FE FE FE FE FE FE FE FE FE \
                     01 01 01 01 01 01 01 01 01 01 01 01 01 01 01 01"
                ),
                zero,
            ), // 8
            (
                two,
                zero,
                "FD FF FF FF FF FF FF FF FF FF FF FF FF FF FF FF".into(),
                "FA FF FF FF FF FF FF FF FF FF FF FF FF FF FF FF",
            ), // 9
            (
                r10,
                zero,
                format!("{d10} {one}"),
                "14 00 00 00 00 00 00 00 55 00 00 00 00 00 00 00",
            ), // 10
            (
                r10,
                zero,
                d10.to_string(),
                "13 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00",
            ), // 11
        ];
        for (n, (r, s, data, want)) in cases.iter().enumerate() {
            let key: [u8; 32] = [hex(r), hex(s)].concat().try_into().unwrap();
            let data = hex(data);
            assert_eq!(tag(&key, &data).to_vec(), hex(want), "#{}", n + 5);
            assert_eq!(tag_26bit(&key, &data).to_vec(), hex(want));
        }
    }

    // Chapter 10: the two layouts agree on every length from 0 to 300,
    // with keys and messages of all ones (the most carrying) and mixed.
    #[test]
    fn three_limbs_match_five() {
        for fill in [0xffu8, 0x5a] {
            let key: [u8; 32] =
                core::array::from_fn(|i| fill ^ (i as u8).wrapping_mul(29));
            for len in 0..=300 {
                let m: Vec<u8> = (0..len)
                    .map(|i| fill ^ (i as u8).wrapping_mul(7))
                    .collect();
                assert_eq!(tag(&key, &m), tag_26bit(&key, &m), "len {len}");
            }
        }
    }

    // Fed in pieces, padded, the same as one padded buffer.
    #[test]
    fn pieces_match_one_buffer() {
        let key = [0x42u8; 32];
        let (a, b) = (vec![1u8; 13], vec![2u8; 1421]);
        let mut p = Poly1305::new(&key);
        p.update_padded(&a);
        p.update_padded(&b);
        let mut m = a.clone();
        m.resize(16, 0);
        m.extend(&b);
        m.resize(16 + 1424, 0);
        assert_eq!(p.finish(), tag(&key, &m));
    }

    // One byte changed, a different tag.
    #[test]
    fn one_byte_changes_the_tag() {
        let key = [3u8; 32];
        let a = tag(&key, b"send revati-v3.pdf");
        let b = tag(&key, b"send revati-v1.pdf");
        assert_ne!(a, b);
    }
}
