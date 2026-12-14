//! Chapter 9: making the box's host key, and Dhruv's way of making it.
//!
//! A host key is 32 random bytes, the seed; Ed25519 turns the seed into
//! the secret number and the public key (chapter 4). Everything rests on
//! nobody else being able to guess the seed, so conch takes it from the
//! operating system's generator (`/dev/urandom`, the kernel's), never
//! from `CONCH_SEED`, and writes it in OpenSSH's own file formats, so
//! `ssh-keygen` and OpenSSH's sshd can read what conch made.
//!
//! The weak way, for the Debian story (CVE-2008-0166): from 2006 to
//! 2008, Debian's OpenSSL mixed nothing into its generator but the
//! process id, a number below 32,768. `weak_seed` plays that generator:
//! its only input is such a number, so anyone can make all 32,767 keys
//! it can ever produce, and `search` does.
//!
//! Learning code: not audited, never for real secrets.

use crate::ed25519::{self, SigningKey};
use crate::hostkey::HostKey;
use crate::keyfile;
use crate::random::Random;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::time::{Duration, Instant};

/// Linux's process ids in 2008 ran from 1 to 32,767 (pid_max 32,768),
/// so Debian's generator had 32,767 starting points per architecture
/// (wiki.debian.org/SSLkeys).
pub const PIDS: u32 = 32_767;

/// 32 bytes from the operating system's generator.
pub fn os_seed() -> std::io::Result<[u8; ed25519::LEN]> {
    let mut seed = [0u8; ed25519::LEN];
    Random::os()?.fill(&mut seed)?;
    Ok(seed)
}

/// Dhruv's generator: conch's repeatable test generator (chapter 2),
/// started from a process id. The same pid gives the same key, always.
pub fn weak_seed(pid: u32) -> [u8; ed25519::LEN] {
    let mut seed = [0u8; ed25519::LEN];
    Random::seeded(pid as u64)
        .fill(&mut seed)
        .expect("the seeded generator never fails");
    seed
}

/// Writes FILE (the private key, readable by you alone: mode 600) and
/// FILE.pub, in ssh-keygen's formats. Refuses to overwrite either.
pub fn write(
    path: &str,
    seed: &[u8; ed25519::LEN],
    comment: &str,
) -> Result<HostKey, String> {
    let key = HostKey(SigningKey::from_seed(seed).public());
    let mut check = [0u8; 4];
    Random::os()
        .and_then(|mut r| r.fill(&mut check))
        .map_err(|e| format!("random bytes: {e}"))?;
    let private = keyfile::encode(seed, comment, u32::from_be_bytes(check));
    let public = keyfile::public_line(&key, comment);
    let pub_path = format!("{path}.pub");
    save(path, private.as_bytes(), 0o600)?;
    save(&pub_path, public.as_bytes(), 0o644)?;
    Ok(key)
}

fn save(path: &str, bytes: &[u8], mode: u32) -> Result<(), String> {
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(path)
        .map_err(|e| format!("{path}: {e}"))?;
    f.write_all(bytes).map_err(|e| format!("{path}: {e}"))
}

/// What a search found, and how long it took.
pub struct Found {
    pub pid: Option<u32>,
    pub tried: u32,
    pub took: Duration,
}

/// Nikhil's search: make the key for every pid from 1 to `last`, and
/// stop at the one whose public key is `target`.
pub fn search(target: &HostKey, last: u32) -> Found {
    let start = Instant::now();
    for pid in 1..=last {
        if SigningKey::from_seed(&weak_seed(pid)).public() == target.0 {
            return Found {
                pid: Some(pid),
                tried: pid,
                took: start.elapsed(),
            };
        }
    }
    Found {
        pid: None,
        tried: last,
        took: start.elapsed(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keygen_weak_repeats() {
        assert_eq!(weak_seed(4242), weak_seed(4242));
        assert_ne!(weak_seed(4242), weak_seed(4243));
        // two calls to the OS generator: never the same 32 bytes
        assert_ne!(os_seed().unwrap(), os_seed().unwrap());
    }

    #[test]
    fn keygen_search_finds_small_pid() {
        let key = HostKey(SigningKey::from_seed(&weak_seed(37)).public());
        let f = search(&key, 100);
        assert_eq!((f.pid, f.tried), (Some(37), 37));
    }

    #[test]
    fn keygen_file_opens() {
        let dir = std::env::temp_dir()
            .join(format!("conch-keygen-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("host_ed25519");
        let path = path.to_str().unwrap();
        let _ = std::fs::remove_file(path);
        let _ = std::fs::remove_file(format!("{path}.pub"));
        let seed = weak_seed(1);
        let key = write(path, &seed, "test").unwrap();
        let (_, opened) = keyfile::load(path).unwrap();
        assert_eq!(opened.public, key);
        // a second write refuses to overwrite
        assert!(write(path, &seed, "test").is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
