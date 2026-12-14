//! known_hosts: the list of servers a client has met, one line each,
//! in OpenSSH's format (sshd(8), "SSH_KNOWN_HOSTS FILE FORMAT"):
//!
//!   [127.0.0.1]:2222 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI...
//!   |1|salt|hash ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI...
//!
//! The first word names the host, in clear or hashed; then the key type
//! and the key blob in base64. A port other than 22 is written
//! `[host]:port`. conch reads exact names and hashed names; a line with
//! a marker (`@...`) or a wildcard is skipped.
//!
//! Chapter 13 adds the one marker conch reads, in `authorities`:
//!
//!   @cert-authority *.coop.example ssh-ed25519 AAAAC3NzaC1lZDI1NTE5...
//!
//! "any box whose name matches this pattern may show a host certificate
//! signed by this key" (sshd(8), "SSH_KNOWN_HOSTS FILE FORMAT").
//! Learning code: not audited, never for real secrets.

use crate::base64;
use crate::hmac::hmac_sha1;
use crate::hostkey::{ED25519, HostKey};

/// hostfile.h: `#define HASH_MAGIC "|1|"`.
pub const HASH_MAGIC: &str = "|1|";

/// Who a line is for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Hosts {
    /// Names in clear, separated by commas.
    Plain(Vec<String>),
    /// HMAC-SHA1 of one name, keyed with a 20-byte random salt.
    Hashed { salt: Vec<u8>, hash: Vec<u8> },
}

/// One line that conch can use.
#[derive(Debug, Clone)]
pub struct Line {
    /// Its line number in the file, from 1.
    pub number: usize,
    pub hosts: Hosts,
    pub key_type: String,
    pub blob: Vec<u8>,
}

/// The name a host goes by in known_hosts: the host alone on port 22,
/// `[host]:port` on any other (OpenSSH's misc.c, `put_host_port`).
pub fn host_name(host: &str, port: u16) -> String {
    let host = host.to_ascii_lowercase();
    if port == 22 {
        host
    } else {
        format!("[{host}]:{port}")
    }
}

/// hostfile.c, `host_hash`: HMAC-SHA1(key = salt, text = name), written
/// `|1|` base64(salt) `|` base64(hash).
pub fn hash_name(name: &str, salt: &[u8]) -> String {
    let hash = hmac_sha1(salt, name.as_bytes());
    format!(
        "{HASH_MAGIC}{}|{}",
        base64::encode(salt, true),
        base64::encode(&hash, true)
    )
}

impl Hosts {
    pub fn matches(&self, name: &str) -> bool {
        match self {
            Hosts::Plain(names) => names.iter().any(|n| n == name),
            Hosts::Hashed { salt, hash } => {
                hmac_sha1(salt, name.as_bytes()).as_slice() == hash.as_slice()
            }
        }
    }
}

/// Reads a known_hosts file. Blank lines, `#` comments, lines with a
/// marker and lines with wildcards are skipped; a line conch cannot
/// read is reported with its number and does not stop the rest.
pub fn parse(text: &str) -> (Vec<Line>, Vec<String>) {
    let (mut lines, mut problems) = (Vec::new(), Vec::new());
    for (i, raw) in text.lines().enumerate() {
        let number = i + 1;
        let l = raw.trim();
        if l.is_empty() || l.starts_with('#') || l.starts_with('@') {
            continue;
        }
        match parse_line(l) {
            Ok(Some((hosts, key_type, blob))) => lines.push(Line {
                number,
                hosts,
                key_type,
                blob,
            }),
            Ok(None) => {}
            Err(e) => problems.push(format!("line {number}: {e}")),
        }
    }
    (lines, problems)
}

type Parsed = (Hosts, String, Vec<u8>);

fn parse_line(l: &str) -> Result<Option<Parsed>, String> {
    let mut words = l.split_whitespace();
    let (Some(who), Some(key_type), Some(b64)) =
        (words.next(), words.next(), words.next())
    else {
        return Err("needs host names, a key type and a key".into());
    };
    let hosts = if let Some(rest) = who.strip_prefix(HASH_MAGIC) {
        let (salt, hash) = rest
            .split_once('|')
            .ok_or("a hashed name needs |1|salt|hash")?;
        let salt = base64::decode(salt)?;
        let hash = base64::decode(hash)?;
        if hash.len() != 20 {
            return Err(format!(
                "a hashed name is 20 bytes, not {}",
                hash.len()
            ));
        }
        Hosts::Hashed { salt, hash }
    } else if who.contains(['*', '?', '!']) {
        return Ok(None); // a pattern: conch matches exact names only
    } else {
        Hosts::Plain(who.split(',').map(|n| n.to_ascii_lowercase()).collect())
    };
    Ok(Some((hosts, key_type.to_string(), base64::decode(b64)?)))
}

/// Chapter 13: the marker of a CA line.
pub const CERT_AUTHORITY: &str = "@cert-authority";

/// `*` (any run of characters) and `?` (one character), as OpenSSH's
/// match.c reads a host pattern.
pub fn glob(pattern: &str, name: &str) -> bool {
    let (p, n): (Vec<char>, Vec<char>) =
        (pattern.chars().collect(), name.chars().collect());
    let (mut i, mut j, mut star, mut back) = (0, 0, None, 0);
    while j < n.len() {
        if i < p.len() && (p[i] == '?' || p[i] == n[j]) {
            i += 1;
            j += 1;
        } else if i < p.len() && p[i] == '*' {
            star = Some(i);
            back = j;
            i += 1;
        } else if let Some(s) = star {
            i = s + 1;
            back += 1;
            j = back;
        } else {
            return false;
        }
    }
    p[i..].iter().all(|c| *c == '*')
}

/// Chapter 13: the CA keys of every `@cert-authority` line whose
/// patterns match `name`, with their line numbers. A pattern starting
/// with `!` is not read (conch does not do negation).
pub fn authorities(text: &str, name: &str) -> Vec<(usize, HostKey)> {
    let mut out = Vec::new();
    for (i, raw) in text.lines().enumerate() {
        let mut words = raw.split_whitespace();
        if words.next() != Some(CERT_AUTHORITY) {
            continue;
        }
        let (Some(who), Some(ED25519), Some(b64)) =
            (words.next(), words.next(), words.next())
        else {
            continue;
        };
        let name = name.to_ascii_lowercase();
        let hit = who.split(',').any(|p| {
            !p.starts_with('!') && glob(&p.to_ascii_lowercase(), &name)
        });
        let key = base64::decode(b64)
            .ok()
            .and_then(|b| HostKey::from_blob(&b).ok());
        if let (true, Some(key)) = (hit, key) {
            out.push((i + 1, key));
        }
    }
    out
}

/// What known_hosts says about the key a server just showed.
#[derive(Debug, PartialEq, Eq)]
pub enum Verdict {
    /// A line for this name has exactly this key; `hashed` if the line
    /// names the host by its hash.
    Known { line: usize, hashed: bool },
    /// Lines for this name have an Ed25519 key, and it is a different
    /// one: the first such line, and the key it holds.
    Changed { line: usize, expected: HostKey },
    /// No Ed25519 key for this name.
    Unknown,
}

pub fn check(lines: &[Line], name: &str, shown: &HostKey) -> Verdict {
    let shown_blob = shown.blob();
    let mut changed = None;
    for l in lines.iter().filter(|l| l.hosts.matches(name)) {
        if l.key_type != ED25519 {
            continue;
        }
        if l.blob == shown_blob {
            return Verdict::Known {
                line: l.number,
                hashed: matches!(l.hosts, Hosts::Hashed { .. }),
            };
        }
        if changed.is_none()
            && let Ok(expected) = HostKey::from_blob(&l.blob)
        {
            changed = Some(Verdict::Changed {
                line: l.number,
                expected,
            });
        }
    }
    changed.unwrap_or(Verdict::Unknown)
}

/// The line to add for a key that a person has checked.
pub fn line_for(name: &str, key: &HostKey) -> String {
    format!("{name} {}", key.known_hosts_words())
}

/// What conch's client does with the key that signed H: reads the file,
/// prints what it found, and returns the matching line, or the reason it
/// refuses to go on.
pub fn judge(path: &str, name: &str, shown: &HostKey) -> Result<usize, String> {
    let text =
        std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
    let (lines, problems) = parse(&text);
    println!("known_hosts {path}, for {name}:");
    for p in &problems {
        println!("  {p} (skipped)");
    }
    match check(&lines, name, shown) {
        Verdict::Known { line, hashed } => {
            let how = if hashed {
                "hashed name"
            } else {
                "name in clear"
            };
            println!(
                "  line {line} ({how}) has this key: the voice Kavya checked"
            );
            Ok(line)
        }
        Verdict::Changed { line, expected } => {
            println!("  line {line} has   {}", expected.fingerprint());
            println!("  this server  {}", shown.fingerprint());
            Err(format!(
                "the host key for {name} is not the one on line {line}: \
                 someone may be in the middle, and conch hangs up"
            ))
        }
        Verdict::Unknown => {
            println!("  no line for {name}");
            println!("  this server  {}", shown.fingerprint());
            println!(
                "  if the box's owner reads you the same fingerprint, add:"
            );
            println!("  {}", line_for(name, shown));
            Err(format!("{name} is not in {path}: conch hangs up"))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(b: u8) -> HostKey {
        HostKey([b; 32])
    }

    #[test]
    fn names() {
        assert_eq!(host_name("127.0.0.1", 2222), "[127.0.0.1]:2222");
        assert_eq!(host_name("Sanwer.Example", 22), "sanwer.example");
    }

    #[test]
    fn plain_and_hashed() {
        let name = "[127.0.0.1]:2222";
        let salt = [5u8; 20];
        let hashed = hash_name(name, &salt);
        let text = format!(
            "# a comment\n\n{}\n{hashed} {}\n[localhost]:2222 {}\n",
            line_for("[127.0.0.1]:2222,[localhost]:2222", &key(1)),
            key(2).known_hosts_words(),
            key(3).known_hosts_words(),
        );
        let (lines, problems) = parse(&text);
        assert!(problems.is_empty(), "{problems:?}");
        assert_eq!(lines.len(), 3);
        let known = |line, hashed| Verdict::Known { line, hashed };
        assert_eq!(check(&lines, name, &key(1)), known(3, false));
        assert_eq!(check(&lines, name, &key(2)), known(4, true));
        assert_eq!(
            check(&lines, name, &key(9)),
            Verdict::Changed {
                line: 3,
                expected: key(1)
            }
        );
        assert_eq!(
            check(&lines, "[127.0.0.1]:2231", &key(1)),
            Verdict::Unknown
        );
    }

    /// The same name and salt as byhand.py's section 4.6 line: python3's
    /// hmac and hashlib, and conch's own SHA-1 and HMAC, agree.
    #[test]
    fn hashed_like_byhand() {
        let salt: Vec<u8> = (0..20).collect();
        assert_eq!(
            hash_name("[127.0.0.1]:2222", &salt),
            "|1|AAECAwQFBgcICQoLDA0ODxAREhM=|zKYaAqmSav3Qxr2sffNqWFIcbe4="
        );
    }

    #[test]
    fn cert_authority_lines() {
        assert!(glob("*.coop.example", "sanwer.coop.example"));
        assert!(glob("[127.0.0.1]:22?2", "[127.0.0.1]:2222"));
        assert!(!glob("*.coop.example", "coop.example.net"));
        let text = format!(
            "{} *.coop.example {}\n{}\n",
            CERT_AUTHORITY,
            key(4).known_hosts_words(),
            line_for("sanwer.coop.example", &key(5)),
        );
        assert_eq!(authorities(&text, "Mhow.coop.example"), [(1, key(4))]);
        assert!(authorities(&text, "mhow.example").is_empty());
        // The CA line is not a key for the box itself.
        assert_eq!(parse(&text).0.len(), 1);
    }

    #[test]
    fn broken_lines_reported() {
        let (lines, problems) =
            parse("host ssh-ed25519\n|1|AA|BB ssh-ed25519 AAAA\n");
        assert!(lines.is_empty());
        assert_eq!(problems.len(), 2);
        assert!(problems[0].starts_with("line 1:"));
    }
}
