//! The server's host key and its signature, as SSH sends them (RFC 8709,
//! "ssh-ed25519"), and the fingerprint people compare by eye.
//!
//!   key blob, 51 bytes:        string "ssh-ed25519", string key (32)
//!   signature blob, 83 bytes:  string "ssh-ed25519", string sig (64)
//!
//! Learning code: not audited, never for real secrets.

use crate::ed25519::{self, BadSignature, SigningKey};
use crate::wire::{Reader, WireError, Writer};
use crate::{base64, sha256};
use std::fmt;

/// RFC 8709 4 and 6: the one name conch knows for a host key.
pub const ED25519: &str = "ssh-ed25519";

/// An Ed25519 public key, as a server sends it in its key blob.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct HostKey(pub [u8; ed25519::LEN]);

impl HostKey {
    /// RFC 8709 4: `string "ssh-ed25519", string key`.
    pub fn from_blob(blob: &[u8]) -> Result<HostKey, WireError> {
        let mut r = Reader::new(blob);
        name(&mut r, "key type")?;
        let key = r.string("public key")?;
        let key = key.try_into().map_err(|_| WireError {
            at: 19,
            what: format!("an Ed25519 key is 32 bytes, not {}", key.len()),
        })?;
        r.end("host key")?;
        Ok(HostKey(key))
    }

    pub fn blob(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.string(ED25519.as_bytes()).string(&self.0);
        w.finish()
    }

    /// OpenSSH's fingerprint: SHA-256 of the 51-byte blob, in base64
    /// without the `=`, after `SHA256:` (sshkey.c, `fingerprint_b64`).
    pub fn fingerprint(&self) -> String {
        let digest = sha256::sha256(&self.blob());
        format!("SHA256:{}", base64::encode(&digest, false))
    }

    /// The two words a known_hosts line has after the host names.
    pub fn known_hosts_words(&self) -> String {
        format!("{ED25519} {}", base64::encode(&self.blob(), true))
    }
}

fn name(r: &mut Reader, field: &str) -> Result<(), WireError> {
    let at = r.pos();
    let n = r.string(field)?;
    if n != ED25519.as_bytes() {
        return Err(WireError {
            at,
            what: format!(
                "{field} is {:?}, and conch knows only {ED25519}",
                String::from_utf8_lossy(n)
            ),
        });
    }
    Ok(())
}

/// RFC 8709 6: `string "ssh-ed25519", string signature` (64 bytes).
pub fn signature_from_blob(
    blob: &[u8],
) -> Result<[u8; ed25519::SIG_LEN], WireError> {
    let mut r = Reader::new(blob);
    name(&mut r, "signature type")?;
    let sig = r.string("signature")?;
    let sig = sig.try_into().map_err(|_| WireError {
        at: 19,
        what: format!("an Ed25519 signature is 64 bytes, not {}", sig.len()),
    })?;
    r.end("signature")?;
    Ok(sig)
}

pub fn signature_blob(sig: &[u8; ed25519::SIG_LEN]) -> Vec<u8> {
    let mut w = Writer::new();
    w.string(ED25519.as_bytes()).string(sig);
    w.finish()
}

/// Why the server's signature was not accepted.
#[derive(Debug)]
pub enum SignatureError {
    Format(WireError),
    Bad(BadSignature),
}

impl fmt::Display for SignatureError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            SignatureError::Format(e) => write!(f, "{e}"),
            SignatureError::Bad(e) => write!(f, "{e}"),
        }
    }
}

/// RFC 4253 8 and RFC 8709 7: the server signs H itself (the 32 bytes),
/// and the client checks that signature with the key in the blob.
pub fn verify_h(
    key_blob: &[u8],
    h: &[u8],
    sig_blob: &[u8],
) -> Result<HostKey, SignatureError> {
    let key = HostKey::from_blob(key_blob).map_err(SignatureError::Format)?;
    let sig = signature_from_blob(sig_blob).map_err(SignatureError::Format)?;
    ed25519::verify(&key.0, h, &sig).map_err(SignatureError::Bad)?;
    Ok(key)
}

/// The server side: sign H with the host key; returns the 83-byte blob.
pub fn sign_h(key: &SigningKey, h: &[u8]) -> Vec<u8> {
    signature_blob(&key.sign(h))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 8032 7.1 TEST 1's key, in SSH's wrapping: 4 + 11 + 4 + 32.
    fn test1() -> SigningKey {
        let mut seed = [0u8; 32];
        let hex =
            "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";
        for i in 0..32 {
            seed[i] = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap();
        }
        SigningKey::from_seed(&seed)
    }

    #[test]
    fn sizes() {
        let k = test1();
        let blob = HostKey(k.public()).blob();
        assert_eq!(blob.len(), 51);
        assert_eq!(&blob[..4], &[0, 0, 0, 11]);
        assert_eq!(HostKey::from_blob(&blob).unwrap().0, k.public());
        assert_eq!(sign_h(&k, b"H").len(), 83);
    }

    #[test]
    fn sign_then_verify() {
        let k = test1();
        let blob = HostKey(k.public()).blob();
        let h = [7u8; 32];
        let sig = sign_h(&k, &h);
        assert!(verify_h(&blob, &h, &sig).is_ok());
        let mut other = h;
        other[31] ^= 1;
        assert!(matches!(
            verify_h(&blob, &other, &sig),
            Err(SignatureError::Bad(_))
        ));
    }

    #[test]
    fn wrong_name() {
        let mut w = Writer::new();
        w.string(b"ssh-rsa").string(&[0; 32]);
        let e = HostKey::from_blob(&w.finish()).unwrap_err();
        assert!(e.to_string().contains("ssh-rsa"));
    }

    /// Chapter 3's golden login: the reply OpenSSH 10.5p1 sent, and the H
    /// it printed. Its signature over that H checks with its own key.
    #[test]
    fn golden_reply() {
        let text = include_str!("../../ch03-shared-secret/golden.txt");
        let field = |name: &str| -> Vec<u8> {
            let line = text
                .lines()
                .find(|l| l.split_whitespace().next() == Some(name))
                .unwrap();
            let hex = line.split_whitespace().nth(1).unwrap();
            (0..hex.len() / 2)
                .map(|i| {
                    u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap()
                })
                .collect()
        };
        let reply = crate::kex::Reply::decode(&field("REPLY")).unwrap();
        let h = field("H");
        assert!(verify_h(&reply.host_key, &h, &reply.signature).is_ok());
        let mut h2 = h.clone();
        h2[0] ^= 1;
        assert!(verify_h(&reply.host_key, &h2, &reply.signature).is_err());
    }

    /// The fingerprint is 7 + 43 characters, and the same as python3's
    /// hashlib and base64 give for this blob (byhand.py, section 4.7).
    #[test]
    fn fingerprint() {
        let f = HostKey(test1().public()).fingerprint();
        assert_eq!(f.len(), 50);
        assert!(f.starts_with("SHA256:"));
    }
}
