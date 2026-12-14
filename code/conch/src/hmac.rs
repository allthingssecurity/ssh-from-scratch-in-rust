//! HMAC (RFC 2104): a hash with a key, made from any hash by hashing
//! twice. In chapter 4 it finds hashed names in known_hosts
//! (HMAC-SHA1, the salt as the key).
//! Learning code: not audited, never for real secrets.

/// RFC 2104 2: H((K ^ opad) || H((K ^ ipad) || text)), where K is the
/// key padded with zeros to the hash's block size (or hashed first, if
/// it is longer than a block), ipad is 0x36 repeated and opad 0x5c.
pub fn hmac(
    hash: impl Fn(&[u8]) -> Vec<u8>,
    block: usize,
    key: &[u8],
    text: &[u8],
) -> Vec<u8> {
    let mut k = if key.len() > block {
        hash(key)
    } else {
        key.to_vec()
    };
    k.resize(block, 0);
    let mut inner: Vec<u8> = k.iter().map(|b| b ^ 0x36).collect();
    inner.extend_from_slice(text);
    let mut outer: Vec<u8> = k.iter().map(|b| b ^ 0x5c).collect();
    outer.extend_from_slice(&hash(&inner));
    hash(&outer)
}

/// HMAC-SHA1: what OpenSSH's hashed known_hosts names use.
pub fn hmac_sha1(key: &[u8], text: &[u8]) -> [u8; 20] {
    let h = |m: &[u8]| crate::sha1::sha1(m).to_vec();
    hmac(h, crate::sha1::BLOCK, key, text).try_into().unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::hex;

    fn hx(b: &[u8]) -> String {
        hex(b).replace(' ', "")
    }

    /// RFC 2202 3, test cases 1 and 2 (HMAC-SHA1).
    #[test]
    fn rfc2202() {
        assert_eq!(
            hx(&hmac_sha1(&[0x0b; 20], b"Hi There")),
            "b617318655057264e28bc0b6fb378c8ef146be00"
        );
        assert_eq!(
            hx(&hmac_sha1(b"Jefe", b"what do ya want for nothing?")),
            "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79"
        );
    }

    /// RFC 2202 3, test case 6: a key longer than SHA-1's 64-byte block
    /// is hashed first.
    #[test]
    fn long_key() {
        assert_eq!(
            hx(&hmac_sha1(
                &[0xaa; 80],
                b"Test Using Larger Than Block-Size Key - Hash Key First"
            )),
            "aa4ae5e15272d00e95705637ce8a3b55ed402112"
        );
    }
}
