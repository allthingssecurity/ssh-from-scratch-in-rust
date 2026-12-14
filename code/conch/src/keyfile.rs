//! Chapter 6: OpenSSH's private key file, `openssh-key-v1` (OpenSSH's
//! PROTOCOL.key, and sshkey.c, which writes it).
//!
//! The file is base64 between two marker lines. Inside:
//!
//!   byte[15]  "openssh-key-v1" and a NUL byte (sshkey.c: AUTH_MAGIC)
//!   string    ciphername    "none" when there is no passphrase
//!   string    kdfname       "none", or "bcrypt" with a passphrase
//!   string    kdfoptions    empty, or the bcrypt salt and rounds
//!   uint32    N             the number of keys (1)
//!   string    public key    the 51-byte blob, as in an SSH message
//!   string    private part  encrypted with the passphrase, if any:
//!       uint32 checkint, uint32 checkint   the same random number twice
//!       string "ssh-ed25519", string pk (32), string sk (64 = seed, pk)
//!       string comment
//!       padding 1, 2, 3, ... to a multiple of 8
//!
//! conch opens only files with no passphrase. A passphrase means the
//! bcrypt-based key derivation and AES, two more ciphers to build just
//! to open one file (see `KeyFileError::Passphrase`).
//!
//! Learning code: not audited, never for real secrets.

use crate::base64;
use crate::ed25519::{self, SigningKey};
use crate::hostkey::{ED25519, HostKey};
use crate::wire::{Reader, WireError, Writer};
use std::fmt;

/// sshkey.c writes `sizeof(AUTH_MAGIC)` bytes: 14 letters and the NUL.
pub const MAGIC: &[u8; 15] = b"openssh-key-v1\0";
const BEGIN: &str = "-----BEGIN OPENSSH PRIVATE KEY-----";
const END: &str = "-----END OPENSSH PRIVATE KEY-----";

/// The outer layer of the file, before the private part is opened.
#[derive(Debug)]
pub struct KeyFile {
    pub cipher: String,
    pub kdf: String,
    pub kdf_options: Vec<u8>,
    pub public: Vec<u8>,
    pub private: Vec<u8>,
    /// Bytes inside the base64 (what the field sizes add up to).
    pub len: usize,
}

/// A key opened from a file with no passphrase.
pub struct UserKey {
    pub key: SigningKey,
    pub public: HostKey,
    pub comment: String,
    pub checkint: u32,
    /// How many padding bytes the private part ended with.
    pub padding: usize,
}

#[derive(Debug)]
pub enum KeyFileError {
    /// Not an OpenSSH private key file, or a field that does not parse.
    Format(String),
    /// The private part is encrypted with a passphrase.
    Passphrase {
        cipher: String,
        kdf: String,
        rounds: Option<u32>,
    },
}

impl fmt::Display for KeyFileError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            KeyFileError::Format(s) => write!(f, "{s}"),
            KeyFileError::Passphrase {
                cipher,
                kdf,
                rounds,
            } => {
                let r =
                    rounds.map(|n| format!(", {n} rounds")).unwrap_or_default();
                write!(
                    f,
                    "the key is locked with a passphrase ({kdf}{r}, then \
                     {cipher}); conch opens only keys made with -N ''"
                )
            }
        }
    }
}

impl From<WireError> for KeyFileError {
    fn from(e: WireError) -> Self {
        KeyFileError::Format(format!("key file: {e}"))
    }
}

fn bad<T>(what: impl Into<String>) -> Result<T, KeyFileError> {
    Err(KeyFileError::Format(what.into()))
}

/// The text between the two marker lines, base64-decoded.
pub fn unarmor(text: &str) -> Result<Vec<u8>, KeyFileError> {
    let lines: Vec<&str> = text.lines().map(str::trim).collect();
    let (Some(b), Some(e)) = (
        lines.iter().position(|l| *l == BEGIN),
        lines.iter().position(|l| *l == END),
    ) else {
        return bad(format!("no line {BEGIN:?}: not an OpenSSH key file"));
    };
    if e <= b {
        return bad("the END line comes before the BEGIN line");
    }
    base64::decode(&lines[b + 1..e].concat()).map_err(KeyFileError::Format)
}

impl KeyFile {
    /// The outer fields, in the order PROTOCOL.key gives them.
    pub fn decode(bytes: &[u8]) -> Result<KeyFile, KeyFileError> {
        let mut r = Reader::new(bytes);
        if r.take(15, "magic")? != MAGIC {
            return bad("the first 15 bytes are not \"openssh-key-v1\\0\"");
        }
        let text = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
        let cipher = text(r.string("ciphername")?);
        let kdf = text(r.string("kdfname")?);
        let kdf_options = r.string("kdfoptions")?.to_vec();
        let n = r.uint32("number of keys")?;
        if n != 1 {
            return bad(format!("{n} keys in one file; conch reads one"));
        }
        let public = r.string("public key")?.to_vec();
        let private = r.string("private part")?.to_vec();
        r.end("key file")?;
        Ok(KeyFile {
            cipher,
            kdf,
            kdf_options,
            public,
            private,
            len: bytes.len(),
        })
    }

    /// Opens the private part, if no passphrase locks it.
    pub fn open(&self) -> Result<UserKey, KeyFileError> {
        if self.cipher != "none" || self.kdf != "none" {
            // kdfoptions for bcrypt: string salt, uint32 rounds.
            let mut o = Reader::new(&self.kdf_options);
            let rounds = o.string("salt").and_then(|_| o.uint32("rounds"));
            return Err(KeyFileError::Passphrase {
                cipher: self.cipher.clone(),
                kdf: self.kdf.clone(),
                rounds: rounds.ok(),
            });
        }
        let public = HostKey::from_blob(&self.public)?;
        let mut r = Reader::new(&self.private);
        let check1 = r.uint32("checkint")?;
        let check2 = r.uint32("checkint")?;
        if check1 != check2 {
            // With a passphrase, this is how a wrong one shows.
            return bad(
                "the two checkints differ: the private part is damaged",
            );
        }
        if r.string("key type")? != ED25519.as_bytes() {
            return bad(format!("conch reads only {ED25519} keys"));
        }
        let pk = r.string("public key")?;
        let sk = r.string("private key")?;
        if pk != public.0 || sk.len() != 64 || sk[32..] != public.0 {
            return bad("the private part's public key is not the file's");
        }
        let seed: [u8; ed25519::LEN] = sk[..32].try_into().unwrap();
        let key = SigningKey::from_seed(&seed);
        if key.public() != public.0 {
            return bad("the seed does not make the file's public key");
        }
        let comment = String::from_utf8_lossy(r.string("comment")?).into();
        // PROTOCOL.key: padded with 1, 2, 3, ... to the block size (8).
        let padding = r.remaining();
        let rest = r.take(padding, "padding")?;
        if rest.iter().enumerate().any(|(i, &b)| b as usize != i + 1) {
            return bad("the padding is not 1, 2, 3, ...");
        }
        if !self.private.len().is_multiple_of(8) {
            return bad("the private part is not a multiple of 8 bytes");
        }
        Ok(UserKey {
            key,
            public,
            comment,
            checkint: check1,
            padding,
        })
    }
}

/// Reads a key file from disk and opens it.
pub fn load(path: &str) -> Result<(KeyFile, UserKey), String> {
    let text =
        std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
    let bytes = unarmor(&text).map_err(|e| format!("{path}: {e}"))?;
    let file = KeyFile::decode(&bytes).map_err(|e| format!("{path}: {e}"))?;
    let key = file.open().map_err(|e| format!("{path}: {e}"))?;
    Ok((file, key))
}

/// Chapter 9: the other way round, a key file as `ssh-keygen -N ''`
/// writes it, from the 32-byte seed. `checkint` is any number; OpenSSH
/// uses a random one, so that a passphrase check has something to find.
pub fn encode(
    seed: &[u8; ed25519::LEN],
    comment: &str,
    checkint: u32,
) -> String {
    let key = SigningKey::from_seed(seed);
    let blob = HostKey(key.public()).blob();
    let mut sk = seed.to_vec();
    sk.extend_from_slice(&key.public());
    let mut p = Writer::new();
    p.uint32(checkint).uint32(checkint);
    p.string(ED25519.as_bytes())
        .string(&key.public())
        .string(&sk);
    p.string(comment.as_bytes());
    let mut private = p.finish();
    // PROTOCOL.key: padded with 1, 2, 3, ... to a multiple of 8
    let mut i = 1;
    while !private.len().is_multiple_of(8) {
        private.push(i);
        i += 1;
    }
    let mut w = Writer::new();
    w.bytes(MAGIC).string(b"none").string(b"none").string(b"");
    w.uint32(1).string(&blob).string(&private);
    let text = base64::encode(&w.finish(), true);
    // ssh-keygen writes 70 letters a line
    let mut out = format!("{BEGIN}\n");
    for line in text.as_bytes().chunks(70) {
        out.push_str(std::str::from_utf8(line).expect("base64 is ASCII"));
        out.push('\n');
    }
    out.push_str(END);
    out.push('\n');
    out
}

/// The `.pub` file's one line: key type, the blob in base64, comment.
pub fn public_line(key: &HostKey, comment: &str) -> String {
    format!("{} {comment}\n", key.known_hosts_words())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// TEST KEY, made with OpenSSH 10.5p1's `ssh-keygen -t ed25519 -N ''
    /// -C conch-test-key` for these tests. It protects nothing.
    const PLAIN: &str = "-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW
QyNTUxOQAAACDTAGysX8ILRkC9/3A4PNd2S5TONJg9Xr6YUPpSgrMLcwAAAJgSvN3wErzd
8AAAAAtzc2gtZWQyNTUxOQAAACDTAGysX8ILRkC9/3A4PNd2S5TONJg9Xr6YUPpSgrMLcw
AAAECkXxjmxITfQ/Irzzu3qvHkHHzn9hWSjRL3X4L19ZSrjtMAbKxfwgtGQL3/cDg813ZL
lM40mD1evphQ+lKCswtzAAAADmNvbmNoLXRlc3Qta2V5AQIDBAUGBw==
-----END OPENSSH PRIVATE KEY-----
";
    /// The same command with `-N lab-passphrase`: a TEST KEY too.
    const LOCKED: &str = "-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAACmFlczI1Ni1jdHIAAAAGYmNyeXB0AAAAGAAAABBL6ZpnXw
eOak6AsftUZfSRAAAAGAAAAAEAAAAzAAAAC3NzaC1lZDI1NTE5AAAAIPcC3H1uex+WHErz
KI3mJ82yXksY/InRdvPsFSJEiCNHAAAAoMl6Lcc5xyUAFbAGHyBVuFprNsJsV04rF5GiDX
6z3rjY8pc6O3bgRakscExL0vj3t21f80n9MZP9F7zYQ1CvMCIhlYAAgNseVmIBMg0tTRvi
VMjrJPRefy8Koxoi7qpQdCc3UPuJ7Tc+LCPDmdAoLVrbkkijdkYQnz+ZqnjBF/AmB9VZtE
ifeYFVYmpGQdS44NTWOLt23/TaYrLq2WljpXo=
-----END OPENSSH PRIVATE KEY-----
";

    #[test]
    fn opens_ssh_keygen_file() {
        let bytes = unarmor(PLAIN).unwrap();
        assert_eq!(&bytes[..15], MAGIC);
        let f = KeyFile::decode(&bytes).unwrap();
        // 15 + (4 + 4) + (4 + 4) + 4 + 4 + (4 + 51) + (4 + 152)
        assert_eq!(f.len, 250);
        assert_eq!(f.public.len(), 51);
        assert_eq!(f.private.len(), 152);
        let k = f.open().unwrap();
        assert_eq!(k.comment, "conch-test-key");
        assert_eq!(k.padding, 7);
        // ssh-keygen -lf printed this for the .pub file.
        assert_eq!(
            k.public.fingerprint(),
            "SHA256:t2gi88Gb+PQBjjN4HzT/sxUb7NYkMheHy7ZIabOhv00"
        );
    }

    #[test]
    fn passphrase_refused() {
        let f = KeyFile::decode(&unarmor(LOCKED).unwrap()).unwrap();
        assert_eq!(f.cipher, "aes256-ctr");
        assert_eq!(f.kdf, "bcrypt");
        match f.open() {
            Err(KeyFileError::Passphrase { rounds, .. }) => {
                assert_eq!(rounds, Some(24))
            }
            _ => panic!("a locked key must be refused"),
        }
    }

    #[test]
    fn one_changed_byte_refused() {
        let mut bytes = unarmor(PLAIN).unwrap();
        bytes[14] = b'!'; // the NUL at the end of the magic
        assert!(KeyFile::decode(&bytes).is_err());
        let mut bytes = unarmor(PLAIN).unwrap();
        let last = bytes.len() - 1;
        bytes[last] = 0; // padding 1..7 becomes 1..6, 0
        assert!(KeyFile::decode(&bytes).unwrap().open().is_err());
        let mut bytes = unarmor(PLAIN).unwrap();
        bytes[100] ^= 1; // inside the first checkint
        assert!(KeyFile::decode(&bytes).unwrap().open().is_err());
    }

    #[test]
    fn signs_like_the_key() {
        let k = KeyFile::decode(&unarmor(PLAIN).unwrap())
            .unwrap()
            .open()
            .unwrap();
        let sig = k.key.sign(b"Sanwer");
        assert!(ed25519::verify(&k.public.0, b"Sanwer", &sig).is_ok());
    }
    // conch writes the file ssh-keygen wrote, given the same seed,
    // comment and checkint.
    #[test]
    fn writes_ssh_keygen_file() {
        let f = KeyFile::decode(&unarmor(PLAIN).unwrap()).unwrap();
        let k = f.open().unwrap();
        let seed: [u8; 32] = f.private[8 + 4 + 11 + 4 + 32 + 4..][..32]
            .try_into()
            .unwrap();
        assert_eq!(encode(&seed, &k.comment, k.checkint), PLAIN);
    }
}
