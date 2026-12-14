//! Base64 (RFC 4648, section 4): bytes written with 64 safe letters,
//! 6 bits each. known_hosts holds keys and hashed names this way, and
//! OpenSSH prints fingerprints this way (without the `=` at the end).

const ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Every 3 bytes (24 bits) become 4 letters of 6 bits. A last group of
/// 1 or 2 bytes gives 2 or 3 letters, and `pad` adds `=` up to 4.
pub fn encode(data: &[u8], pad: bool) -> String {
    let mut out = String::new();
    for group in data.chunks(3) {
        let mut n = 0u32;
        for (i, &b) in group.iter().enumerate() {
            n |= (b as u32) << (16 - 8 * i);
        }
        let letters = group.len() + 1;
        for i in 0..4 {
            if i < letters {
                out.push(ALPHABET[(n >> (18 - 6 * i)) as usize & 63] as char);
            } else if pad {
                out.push('=');
            }
        }
    }
    out
}

/// The reverse: letters back to bytes. `=` at the end is optional; any
/// other letter outside the 64 is refused with its position.
pub fn decode(text: &str) -> Result<Vec<u8>, String> {
    let body = text.trim_end_matches('=');
    let mut out = Vec::new();
    let (mut n, mut bits) = (0u32, 0);
    for (i, c) in body.bytes().enumerate() {
        let v = ALPHABET.iter().position(|&a| a == c).ok_or(format!(
            "base64: {:?} at letter {i} is not base64",
            c as char
        ))?;
        n = (n << 6) | v as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((n >> bits) as u8);
        }
    }
    if bits >= 6 {
        return Err("base64: one letter too many at the end".into());
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 4648 10's examples.
    #[test]
    fn rfc4648() {
        let cases = [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
            ("fooba", "Zm9vYmE="),
            ("foobar", "Zm9vYmFy"),
        ];
        for (plain, b64) in cases {
            assert_eq!(encode(plain.as_bytes(), true), b64);
            assert_eq!(decode(b64).unwrap(), plain.as_bytes());
            assert_eq!(
                decode(b64.trim_end_matches('=')).unwrap(),
                plain.as_bytes()
            );
        }
        assert_eq!(encode(b"fo", false), "Zm8");
    }

    #[test]
    fn refused() {
        assert!(decode("Zm9v!").is_err());
        assert!(decode("Z").is_err());
    }

    /// 32 bytes give 43 letters without padding: a fingerprint's size.
    #[test]
    fn thirty_two_bytes() {
        assert_eq!(encode(&[0u8; 32], false).len(), 43);
        assert_eq!(encode(&[0u8; 32], true), format!("{}=", "A".repeat(43)));
    }
}
