//! SHA-1 (FIPS 180-4, sections 6.1), from scratch, for one job only:
//! finding a hashed name in a known_hosts file. OpenSSH hashes those
//! names with HMAC-SHA1 (hostfile.c, `host_hash`), so conch must too.
//!
//! conch never uses SHA-1 to check a signature or to make a key. The
//! known_hosts lookup needs only that the same name gives the same 20
//! bytes on both sides.
//! Learning code: not audited, never for real secrets.

pub const BLOCK: usize = 64;
pub const LEN: usize = 20;

/// SHA-1 of `data`. A known_hosts name is a few dozen bytes, so this
/// takes the whole message at once.
pub fn sha1(data: &[u8]) -> [u8; LEN] {
    let mut state: [u32; 5] =
        [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0];
    // FIPS 180-4 5.1.1: a 1 bit, zeros, the length in bits (64 bits).
    let mut m = data.to_vec();
    m.push(0x80);
    while m.len() % BLOCK != BLOCK - 8 {
        m.push(0);
    }
    m.extend_from_slice(&(data.len() as u64 * 8).to_be_bytes());
    for block in m.as_chunks::<BLOCK>().0 {
        let mut w = [0u32; 80];
        for (t, c) in block.as_chunks::<4>().0.iter().enumerate() {
            w[t] = u32::from_be_bytes(*c);
        }
        for t in 16..80 {
            w[t] = (w[t - 3] ^ w[t - 8] ^ w[t - 14] ^ w[t - 16]).rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = state;
        for (t, &wt) in w.iter().enumerate() {
            // FIPS 180-4 4.1.1 and 4.2.1: four kinds of round, 20 each.
            let (f, k) = match t / 20 {
                0 => ((b & c) | (!b & d), 0x5a827999),
                1 => (b ^ c ^ d, 0x6ed9eba1),
                2 => ((b & c) | (b & d) | (c & d), 0x8f1bbcdc),
                _ => (b ^ c ^ d, 0xca62c1d6),
            };
            let tmp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wt);
            (e, d, c, b, a) = (d, c, b.rotate_left(30), a, tmp);
        }
        for (s, v) in state.iter_mut().zip([a, b, c, d, e]) {
            *s = s.wrapping_add(v);
        }
    }
    let mut out = [0u8; LEN];
    for (i, word) in state.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::hex;

    fn hx(b: &[u8]) -> String {
        hex(b).replace(' ', "")
    }

    /// FIPS 180-4's examples (NIST's "SHA1.pdf").
    #[test]
    fn fips_examples() {
        assert_eq!(
            hx(&sha1(b"abc")),
            "a9993e364706816aba3e25717850c26c9cd0d89d"
        );
        assert_eq!(
            hx(&sha1(
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
            )),
            "84983e441c3bd26ebaae4aa1f95129e5e54670f1"
        );
        assert_eq!(hx(&sha1(b"")), "da39a3ee5e6b4b0d3255bfef95601890afd80709");
    }
}
