// Copied unchanged from the TLS book's veil (MIT, the author's own
// code): tls-book commit 82b8016f702d8271c13612243f05c83e9b491709,
// code/veil/veil/src/random.rs.

//! Random bytes from the operating system.

use std::fs::File;
use std::io::{self, Read};

/// `n` bytes nobody can predict. The kernel mixes unpredictable events
/// from the hardware into a pool and serves bytes from it through the
/// file /dev/urandom, on macOS and on Linux alike.
pub fn random_bytes(n: usize) -> io::Result<Vec<u8>> {
    let mut bytes = vec![0; n];
    File::open("/dev/urandom")?.read_exact(&mut bytes)?;
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn two_draws_differ() {
        // Equal by chance once in 2^256 tries.
        assert_ne!(random_bytes(32).unwrap(), random_bytes(32).unwrap());
    }

    #[test]
    fn about_half_the_bits_are_one() {
        let bytes = random_bytes(65536).unwrap();
        let ones: u32 = bytes.iter().map(|b| b.count_ones()).sum();
        let share = ones as f64 / (65536.0 * 8.0);
        assert!((0.49..0.51).contains(&share), "share of ones {share}");
    }
}
