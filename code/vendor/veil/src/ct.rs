// Copied unchanged from the TLS book's veil (MIT, the author's own
// code): tls-book commit 82b8016f702d8271c13612243f05c83e9b491709,
// code/veil/veil/src/ct.rs.

//! Comparing secrets without telling where they differ (chapter 12).

/// True if `a` and `b` hold the same bytes. It looks at every byte, every
/// time: the XOR of two equal bytes is 0, the OR of all the XORs stays 0
/// only if every pair was equal, and nothing in the loop depends on what
/// the bytes are. The lengths may decide early: they are public (a tag is
/// always 16 bytes). Rust promises nothing about time, so chapter 12
/// checks the machine code the compiler made and measures it.
pub fn eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b) {
        diff |= x ^ y; // no `if` on the bytes: no early exit
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn equal_and_not() {
        assert!(eq(b"", b""));
        assert!(eq(&[0x68, 0x2a], &[0x68, 0x2a]));
        // 0x68 ^ 0x2a = 0x42: not zero, so not equal, wherever it sits
        assert!(!eq(&[0x68, 0x2a], &[0x2a, 0x2a]));
        assert!(!eq(&[0x68, 0x2a], &[0x68, 0x68]));
        assert!(!eq(&[0x68], &[0x68, 0x2a]));
    }
}
