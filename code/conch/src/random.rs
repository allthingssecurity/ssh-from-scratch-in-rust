//! Where conch's random bytes come from (chapter 2: the KEXINIT cookie
//! and the packet padding).
//!
//! Real runs read the operating system's generator (`/dev/urandom` on
//! macOS and Linux). The book's scripted runs set `CONCH_SEED` instead,
//! so every byte conch sends repeats on any machine; that generator is
//! predictable on purpose and must never make anything secret.

use std::fs::File;
use std::io::Read;

pub enum Random {
    /// The operating system's generator.
    Os(File),
    /// A predictable stream from a seed (SplitMix64), for repeatable runs.
    Seeded(u64),
}

impl Random {
    pub fn os() -> std::io::Result<Self> {
        Ok(Random::Os(File::open("/dev/urandom")?))
    }

    pub fn seeded(seed: u64) -> Self {
        Random::Seeded(seed)
    }

    /// `CONCH_SEED=<number>` gives the seeded stream; otherwise the OS.
    pub fn from_env() -> std::io::Result<Self> {
        match std::env::var("CONCH_SEED") {
            Ok(s) => match s.trim().parse::<u64>() {
                Ok(seed) => Ok(Random::seeded(seed)),
                Err(_) => Err(std::io::Error::other(format!(
                    "CONCH_SEED is not a number: {s:?}"
                ))),
            },
            Err(_) => Random::os(),
        }
    }

    pub fn is_seeded(&self) -> bool {
        matches!(self, Random::Seeded(_))
    }

    pub fn fill(&mut self, out: &mut [u8]) -> std::io::Result<()> {
        match self {
            Random::Os(f) => f.read_exact(out),
            Random::Seeded(state) => {
                for chunk in out.chunks_mut(8) {
                    *state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
                    let mut z = *state;
                    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
                    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
                    z ^= z >> 31;
                    chunk.copy_from_slice(&z.to_be_bytes()[..chunk.len()]);
                }
                Ok(())
            }
        }
    }

    pub fn bytes(&mut self, n: usize) -> std::io::Result<Vec<u8>> {
        let mut v = vec![0; n];
        self.fill(&mut v)?;
        Ok(v)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seeded_repeats() {
        let a = Random::seeded(20261214).bytes(16).unwrap();
        let b = Random::seeded(20261214).bytes(16).unwrap();
        let c = Random::seeded(20261215).bytes(16).unwrap();
        assert_eq!(a, b);
        assert_ne!(a, c);
    }

    #[test]
    fn os_differs() {
        let mut r = Random::os().unwrap();
        assert_ne!(r.bytes(16).unwrap(), r.bytes(16).unwrap());
    }
}
