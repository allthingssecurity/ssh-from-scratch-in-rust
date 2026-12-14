//! Chapter 9: the box's side of chapter 6's authorized_keys file: which
//! public keys may log in to this account (sshd(8), "AUTHORIZED_KEYS
//! FILE FORMAT"). One key a line:
//!
//!   ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI... kavya@head-office
//!
//! the key type, the 51-byte key blob in base64, and a comment nobody
//! checks. Blank lines and lines starting with `#` are skipped. OpenSSH
//! also allows options in front of a key (`command="..."`, `from=...`,
//! `restrict`); conch has none of them, and a line that carries one is
//! skipped with a note rather than read as if the option were not there.
//!
//! Learning code: not audited, never for real secrets.

use crate::base64;
use crate::hostkey::{ED25519, HostKey};

/// One key conch will accept.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// Its line number in the file, from 1.
    pub line: usize,
    pub key: HostKey,
    pub comment: String,
}

/// The keys, and a note for every line that was skipped.
pub fn parse(text: &str) -> (Vec<Entry>, Vec<String>) {
    let (mut keys, mut notes) = (Vec::new(), Vec::new());
    for (i, raw) in text.lines().enumerate() {
        let line = raw.trim();
        let number = i + 1;
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let words: Vec<&str> = line.split_whitespace().collect();
        if words[0] != ED25519 {
            let why = if words.iter().skip(1).any(|w| *w == ED25519) {
                "options in front of the key, which conch does not have"
            } else {
                "not an ssh-ed25519 key"
            };
            notes.push(format!("line {number}: skipped: {why}"));
            continue;
        }
        let Some(b64) = words.get(1) else {
            notes
                .push(format!("line {number}: skipped: no key after the type"));
            continue;
        };
        let key =
            base64::decode(b64)
                .map_err(|e| e.to_string())
                .and_then(|blob| {
                    HostKey::from_blob(&blob).map_err(|e| e.to_string())
                });
        match key {
            Ok(key) => keys.push(Entry {
                line: number,
                key,
                comment: words[2..].join(" "),
            }),
            Err(e) => notes.push(format!("line {number}: skipped: {e}")),
        }
    }
    (keys, notes)
}

/// The line that lists this key, if one does.
pub fn find<'a>(keys: &'a [Entry], key: &HostKey) -> Option<&'a Entry> {
    keys.iter().find(|e| e.key == *key)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ed25519::SigningKey;

    #[test]
    fn authorized_lines() {
        let k = HostKey(SigningKey::from_seed(&[7; 32]).public());
        let other = HostKey(SigningKey::from_seed(&[8; 32]).public());
        let text = format!(
            "# the Sanwer box\n\n{} kavya@head-office\n\
             command=\"date\" {}\nssh-rsa AAAAB3Nza x\n",
            k.known_hosts_words(),
            other.known_hosts_words()
        );
        let (keys, notes) = parse(&text);
        assert_eq!(keys.len(), 1);
        assert_eq!(
            (keys[0].line, keys[0].comment.as_str()),
            (3, "kavya@head-office")
        );
        assert_eq!(notes.len(), 2);
        assert!(notes[0].starts_with("line 4: skipped: options"));
        assert!(notes[1].starts_with("line 5: skipped: not an ssh-ed25519"));
        assert!(find(&keys, &k).is_some());
        assert!(find(&keys, &other).is_none());
    }
}
