//! Chapter 13: certificates. A certificate is a public key with a few
//! lines about it (whose it is, for which names, until when), signed by
//! a certificate authority (CA): one more Ed25519 key, whose public half
//! every box and every laptop is told once.
//!
//! The layout for an Ed25519 key (draft-ietf-sshm-cert-03 2.1.4;
//! OpenSSH's PROTOCOL.certkeys, rev 1.20), every field in a row:
//!
//!   string  "ssh-ed25519-cert-v01@openssh.com"
//!   string  nonce             random, at least 16 bytes (32 here)
//!   string  public key        the 32-byte key being vouched for
//!   uint64  serial
//!   uint32  role              1 user, 2 host
//!   string  key id            a label for logs
//!   string  principals        strings inside a string: the names
//!   uint64  valid after       seconds since 1970, UTC
//!   uint64  valid before      all ones: no end
//!   string  critical options  (name, value) pairs, a side must obey
//!   string  extensions        (name, value) pairs, a side may ignore
//!   string  reserved          empty
//!   string  signature key     the CA's 51-byte key blob
//!   string  signature         the CA's signature over all of the above
//!
//! Learning code: not audited, never for real secrets.

use crate::base64;
use crate::ed25519::{self, SigningKey};
use crate::hostkey::{self, ED25519, HostKey};
use crate::wire::{Reader, WireError, Writer};

/// OpenSSH's name for it on the wire and in files.
pub const CERT_ED25519: &str = "ssh-ed25519-cert-v01@openssh.com";
/// draft-ietf-sshm-cert-03 2.1.4's name; the draft calls OpenSSH's
/// name equivalent. conch reads both and writes OpenSSH's.
pub const CERT_ED25519_DRAFT: &str = "ssh-ed25519-cert";
/// draft 2.1.1 and 4.1: the role field.
pub const USER: u32 = 1;
pub const HOST: u32 = 2;
/// draft 2.1.1: "valid before" of all ones means no end.
pub const FOREVER: u64 = u64::MAX;
/// draft 2.1.1: "This value MUST be at least 16 bytes in length."
pub const MIN_NONCE: usize = 16;
/// ssh-keygen's extensions for a user certificate, in lexical order
/// (byte by byte, so the capital X sorts before the small a).
pub const USER_EXTENSIONS: [&str; 5] = [
    "permit-X11-forwarding",
    "permit-agent-forwarding",
    "permit-port-forwarding",
    "permit-pty",
    "permit-user-rc",
];

/// One (name, value) pair of the critical options or the extensions.
pub type Pair = (String, Vec<u8>);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cert {
    /// The name it came under: OpenSSH's or the draft's.
    pub name: String,
    pub nonce: Vec<u8>,
    pub key: HostKey,
    pub serial: u64,
    pub role: u32,
    pub key_id: String,
    pub principals: Vec<String>,
    pub valid_after: u64,
    pub valid_before: u64,
    pub critical: Vec<Pair>,
    pub extensions: Vec<Pair>,
    pub ca: HostKey,
    pub signature: [u8; ed25519::SIG_LEN],
}

fn pairs(w: &mut Writer, list: &[Pair]) {
    let mut inner = Writer::new();
    for (name, value) in list {
        inner.string(name.as_bytes()).string(value);
    }
    w.string(&inner.finish());
}

impl Cert {
    /// Every field but the last: what the CA signs (draft 2.1.1).
    pub fn to_be_signed(&self) -> Vec<u8> {
        let mut names = Writer::new();
        for p in &self.principals {
            names.string(p.as_bytes());
        }
        let mut w = Writer::new();
        w.string(self.name.as_bytes())
            .string(&self.nonce)
            .string(&self.key.0)
            .uint64(self.serial)
            .uint32(self.role)
            .string(self.key_id.as_bytes())
            .string(&names.finish())
            .uint64(self.valid_after)
            .uint64(self.valid_before);
        pairs(&mut w, &self.critical);
        pairs(&mut w, &self.extensions);
        w.string(b"").string(&self.ca.blob());
        w.finish()
    }

    /// The whole certificate: the signed part, then the signature.
    pub fn blob(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.bytes(&self.to_be_signed())
            .string(&hostkey::signature_blob(&self.signature));
        w.finish()
    }

    /// Fills in the CA's key and signs. The options are sorted first:
    /// draft 2.2 wants them "ordered lexically by key name".
    pub fn sign(mut self, ca: &SigningKey) -> Cert {
        self.critical.sort();
        self.extensions.sort();
        self.ca = HostKey(ca.public());
        self.signature = ca.sign(&self.to_be_signed());
        self
    }
}

impl Cert {
    /// A certificate to be signed: no options, no extensions yet.
    pub fn new(key: HostKey, role: u32, key_id: &str, nonce: Vec<u8>) -> Cert {
        Cert {
            name: CERT_ED25519.into(),
            nonce,
            key,
            serial: 0,
            role,
            key_id: key_id.into(),
            principals: Vec::new(),
            valid_after: 0,
            valid_before: FOREVER,
            critical: Vec::new(),
            extensions: Vec::new(),
            ca: HostKey([0; ed25519::LEN]),
            signature: [0; ed25519::SIG_LEN],
        }
    }

    /// Reads a certificate blob, field by field, and refuses what the
    /// draft forbids. The CA's signature is checked by `verify`.
    pub fn decode(blob: &[u8]) -> Result<Cert, WireError> {
        let mut r = Reader::new(blob);
        let name = text(&mut r, "certificate type")?;
        if name != CERT_ED25519 && name != CERT_ED25519_DRAFT {
            return Err(WireError {
                at: 0,
                what: format!("{name:?} is not an Ed25519 certificate"),
            });
        }
        let at = r.pos();
        let nonce = r.string("nonce")?.to_vec();
        if nonce.len() < MIN_NONCE {
            return Err(WireError {
                at,
                what: format!("a nonce of {} bytes, under 16", nonce.len()),
            });
        }
        let at = r.pos();
        let key = r.string("public key")?;
        let key = HostKey(key.try_into().map_err(|_| WireError {
            at,
            what: format!("an Ed25519 key is 32 bytes, not {}", key.len()),
        })?);
        let serial = r.uint64("serial")?;
        let role = r.uint32("role")?;
        let key_id = text(&mut r, "key id")?;
        let mut inner = Reader::new(r.string("principals")?);
        let mut principals = Vec::new();
        while inner.remaining() > 0 {
            principals.push(text(&mut inner, "principal")?);
        }
        let valid_after = r.uint64("valid after")?;
        let valid_before = r.uint64("valid before")?;
        let critical = read_pairs(&mut r, "critical options")?;
        let extensions = read_pairs(&mut r, "extensions")?;
        let at = r.pos();
        if !r.string("reserved")?.is_empty() {
            return Err(WireError {
                at,
                what: "the reserved field is not empty".into(),
            });
        }
        let at = r.pos();
        let ca =
            HostKey::from_blob(r.string("signature key")?).map_err(|e| {
                WireError {
                    at,
                    what: format!("signature key: {}", e.what),
                }
            })?;
        let signature = hostkey::signature_from_blob(r.string("signature")?)?;
        r.end("certificate")?;
        Ok(Cert {
            name,
            nonce,
            key,
            serial,
            role,
            key_id,
            principals,
            valid_after,
            valid_before,
            critical,
            extensions,
            ca,
            signature,
        })
    }

    /// The CA's signature over every field before it.
    pub fn verify(&self) -> Result<(), String> {
        ed25519::verify(&self.ca.0, &self.to_be_signed(), &self.signature)
            .map_err(|e| format!("the CA's signature does not check: {e}"))
    }
}

fn text(r: &mut Reader, field: &str) -> Result<String, WireError> {
    let at = r.pos();
    let s = r.string(field)?;
    String::from_utf8(s.to_vec()).map_err(|_| WireError {
        at,
        what: format!("{field} is not UTF-8"),
    })
}

/// draft 2.2: (name, value) pairs, "ordered lexically by key name and
/// keys MUST be unique". Out of order, or twice: refused.
fn read_pairs(r: &mut Reader, field: &str) -> Result<Vec<Pair>, WireError> {
    let start = r.pos();
    let mut inner = Reader::new(r.string(field)?);
    let mut out: Vec<Pair> = Vec::new();
    while inner.remaining() > 0 {
        let name = text(&mut inner, field)?;
        let value = inner.string(field)?.to_vec();
        if out.last().is_some_and(|(last, _)| *last >= name) {
            return Err(WireError {
                at: start,
                what: format!("{field}: {name:?} out of order or twice"),
            });
        }
        out.push((name, value));
    }
    Ok(out)
}

/// A string inside a string: how force-command and source-address
/// carry their values (draft 2.2).
pub fn inner_string(value: &[u8]) -> Option<String> {
    let mut r = Reader::new(value);
    let s = r.string("value").ok()?;
    r.end("value").ok()?;
    String::from_utf8(s.to_vec()).ok()
}

pub fn wrap_string(s: &str) -> Vec<u8> {
    let mut w = Writer::new();
    w.string(s.as_bytes());
    w.finish()
}

/// What one side asks of a certificate before it believes it.
pub struct Policy<'a> {
    /// USER or HOST.
    pub role: u32,
    /// The CA keys this side was told to trust.
    pub cas: &'a [HostKey],
    /// The names that would do: the box's name for a host certificate,
    /// the principals file's names for a user certificate.
    pub names: &'a [String],
    /// Seconds since 1970 (UTC).
    pub now: u64,
    /// The caller's address, for source-address (None: not checked).
    pub from: Option<std::net::Ipv4Addr>,
    /// Critical options this side carries out (draft 2.1.1: any other
    /// one means "refuse to accept the certificate").
    pub obeys: &'a [&'a str],
}

impl Cert {
    /// The checks of draft section 3.1, in the order sshd makes them.
    /// Ok: the principal that matched.
    pub fn check(&self, p: &Policy) -> Result<String, String> {
        if !p.cas.contains(&self.ca) {
            return Err(format!(
                "signed by {}, which is not a CA this side trusts",
                self.ca.fingerprint()
            ));
        }
        self.verify()?;
        if self.role != p.role {
            return Err(format!(
                "a {} certificate, and a {} certificate is needed",
                role_name(self.role),
                role_name(p.role)
            ));
        }
        if p.now < self.valid_after {
            return Err(format!(
                "not valid yet: valid from {}",
                when(self.valid_after)
            ));
        }
        if p.now >= self.valid_before {
            return Err(format!(
                "expired at {}; now is {}",
                when(self.valid_before),
                when(p.now)
            ));
        }
        if self.principals.is_empty() {
            return Err("no principals: an empty list matches no one".into());
        }
        let Some(name) = self
            .principals
            .iter()
            .find(|n| p.names.contains(n))
            .cloned()
        else {
            return Err(format!(
                "names {}, and none of them is {}",
                self.principals.join(","),
                p.names.join(" or ")
            ));
        };
        for (option, value) in &self.critical {
            if !p.obeys.contains(&option.as_str()) {
                return Err(format!(
                    "critical option {option}, which this side does not \
                     carry out: refused (draft 2.1.1)"
                ));
            }
            if option == "source-address"
                && let Some(from) = p.from
            {
                let list = inner_string(value).unwrap_or_default();
                if !list.split(',').any(|c| in_cidr(from, c)) {
                    return Err(format!(
                        "source-address {list} does not list {from}"
                    ));
                }
            }
        }
        Ok(name)
    }
}

/// `a.b.c.d/n` (or one address) holds `ip`? IPv4 only; anything else
/// matches nothing.
pub fn in_cidr(ip: std::net::Ipv4Addr, cidr: &str) -> bool {
    let (addr, bits) = cidr.split_once('/').unwrap_or((cidr, "32"));
    let (Ok(addr), Ok(bits)) =
        (addr.parse::<std::net::Ipv4Addr>(), bits.parse::<u32>())
    else {
        return false;
    };
    if bits > 32 {
        return false;
    }
    let mask = if bits == 0 {
        0
    } else {
        u32::MAX << (32 - bits)
    };
    u32::from(ip) & mask == u32::from(addr) & mask
}

pub fn role_name(role: u32) -> &'static str {
    match role {
        USER => "user",
        HOST => "host",
        _ => "unknown",
    }
}

/// Seconds since 1970 as `2026-12-14T00:00:00`, in UTC: the form
/// `ssh-keygen -L` prints when TZ=UTC.
pub fn when(t: u64) -> String {
    let days = (t / 86_400) as i64;
    let secs = t % 86_400;
    let (y, m, d) = civil(days);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}",
        secs / 3600,
        secs / 60 % 60,
        secs % 60
    )
}

/// Days since 1970-01-01 to (year, month, day), Gregorian calendar
/// (Howard Hinnant's civil_from_days).
fn civil(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let y = yoe + era * 400 + i64::from(m <= 2);
    (y, m, d)
}

/// The inverse: (year, month, day) to days since 1970-01-01.
fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let mp = if m > 2 { m - 3 } else { m + 9 } as i64;
    let doy = (153 * mp + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// "Now" for certificates: CONCH_NOW (seconds since 1970) in the book's
/// scripted runs, otherwise the system clock.
pub fn now() -> Result<u64, String> {
    if let Ok(s) = std::env::var("CONCH_NOW") {
        return s.parse().map_err(|_| format!("CONCH_NOW is {s:?}"));
    }
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|e| e.to_string())
}

/// ssh-keygen's -V: `FROM:TO`, or `TO` alone (from now). Each is
/// `always` / `forever`, a UTC date `YYYYMMDD[HHMM[SS]]Z`, or a time
/// from now such as `+13w`, `-5m`, `+1d12h` (s, m, h, d, w).
pub fn validity(spec: &str, now: u64) -> Result<(u64, u64), String> {
    let (from, to) = match spec.split_once(':') {
        Some((f, t)) => (point(f, now, 0)?, point(t, now, FOREVER)?),
        None => (now, point(spec, now, FOREVER)?),
    };
    if from >= to {
        return Err(format!("{spec}: it ends before it starts"));
    }
    Ok((from, to))
}

fn point(s: &str, now: u64, open: u64) -> Result<u64, String> {
    match s {
        "always" if open == 0 => return Ok(0),
        "forever" if open == FOREVER => return Ok(FOREVER),
        _ => {}
    }
    if let Some(rest) = s.strip_prefix(['+', '-']) {
        let mut total: u64 = 0;
        let mut n = String::new();
        for c in rest.chars() {
            if c.is_ascii_digit() {
                n.push(c);
                continue;
            }
            let unit = match c {
                's' => 1,
                'm' => 60,
                'h' => 3600,
                'd' => 86_400,
                'w' => 604_800,
                _ => return Err(format!("{s}: {c} is not s, m, h, d or w")),
            };
            total +=
                n.parse::<u64>().map_err(|_| format!("{s}: no number"))? * unit;
            n.clear();
        }
        if !n.is_empty() {
            total += n.parse::<u64>().map_err(|e| e.to_string())?;
        }
        return Ok(if s.starts_with('+') {
            now + total
        } else {
            now.saturating_sub(total)
        });
    }
    let Some(digits) = s.strip_suffix('Z') else {
        return Err(format!(
            "{s}: conch reads dates in UTC only; end them with Z"
        ));
    };
    let num = |a: usize, b: usize| digits[a..b].parse::<u32>();
    let ok = digits.bytes().all(|b| b.is_ascii_digit())
        && matches!(digits.len(), 8 | 12 | 14);
    if !ok {
        return Err(format!("{s}: not YYYYMMDD[HHMM[SS]]Z"));
    }
    let e = |_| format!("{s}: not a date");
    let (y, m, d) = (
        num(0, 4).map_err(e)?,
        num(4, 6).map_err(e)?,
        num(6, 8).map_err(e)?,
    );
    let hh = if digits.len() >= 12 {
        num(8, 10).map_err(e)?
    } else {
        0
    };
    let mm = if digits.len() >= 12 {
        num(10, 12).map_err(e)?
    } else {
        0
    };
    let ss = if digits.len() == 14 {
        num(12, 14).map_err(e)?
    } else {
        0
    };
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) || hh > 23 || mm > 59 {
        return Err(format!("{s}: not a date"));
    }
    let days = days_from_civil(y as i64, m, d);
    Ok(days as u64 * 86_400 + (hh * 3600 + mm * 60 + ss) as u64)
}

/// The validity line of `ssh-keygen -L` (sshkey.c,
/// `sshkey_format_cert_validity`).
pub fn validity_text(after: u64, before: u64) -> String {
    match (after, before) {
        (0, FOREVER) => "forever".into(),
        (0, b) => format!("before {}", when(b)),
        (a, FOREVER) => format!("after {}", when(a)),
        (a, b) => format!("from {} to {}", when(a), when(b)),
    }
}

/// A `-cert.pub` file's line: the type, the blob in base64, a comment.
pub fn file_line(cert: &Cert, comment: &str) -> String {
    format!(
        "{CERT_ED25519} {} {comment}\n",
        base64::encode(&cert.blob(), true)
    )
}

/// Reads a `-cert.pub` file (or any line in that form).
pub fn read_file(path: &str) -> Result<(Cert, Vec<u8>), String> {
    let text =
        std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
    let mut words = text.split_whitespace();
    let (Some(kind), Some(b64)) = (words.next(), words.next()) else {
        return Err(format!("{path}: empty"));
    };
    if kind != CERT_ED25519 && kind != CERT_ED25519_DRAFT {
        return Err(format!("{path}: {kind} is not a certificate conch reads"));
    }
    let blob = base64::decode(b64).map_err(|e| format!("{path}: {e}"))?;
    let cert = Cert::decode(&blob).map_err(|e| format!("{path}: {e}"))?;
    Ok((cert, blob))
}

/// Prints what `ssh-keygen -L -f FILE` prints (with TZ=UTC), so the two
/// can be compared line by line.
pub fn show(path: &str, c: &Cert) -> String {
    let mut s = format!("{path}:\n");
    let mut line = |t: String| {
        s.push_str("        ");
        s.push_str(&t);
        s.push('\n');
    };
    line(format!(
        "Type: {} {} certificate",
        c.name,
        role_name(c.role)
    ));
    let fp = |k: &HostKey| k.fingerprint();
    line(format!("Public key: ED25519-CERT {}", fp(&c.key)));
    line(format!(
        "Signing CA: ED25519 {} (using {ED25519})",
        fp(&c.ca)
    ));
    line(format!("Key ID: \"{}\"", c.key_id));
    line(format!("Serial: {}", c.serial));
    line(format!(
        "Valid: {}",
        validity_text(c.valid_after, c.valid_before)
    ));
    let list = |s: &mut String, title: &str, items: Vec<String>| {
        if items.is_empty() {
            s.push_str(&format!("        {title}: (none)\n"));
        } else {
            s.push_str(&format!("        {title}: \n"));
            for i in items {
                s.push_str(&format!("                {i}\n"));
            }
        }
    };
    list(&mut s, "Principals", c.principals.clone());
    list(
        &mut s,
        "Critical Options",
        c.critical.iter().map(option).collect(),
    );
    list(
        &mut s,
        "Extensions",
        c.extensions.iter().map(option).collect(),
    );
    s
}

/// One option as ssh-keygen prints it: a flag by its name, a known
/// string option with its value, anything else in hex.
fn option((name, value): &Pair) -> String {
    let known_string = ["force-command", "source-address"];
    if value.is_empty() {
        return name.clone();
    }
    if known_string.contains(&name.as_str())
        && let Some(v) = inner_string(value)
    {
        return format!("{name} {v}");
    }
    let hex: String = value.iter().map(|b| format!("{b:02x}")).collect();
    format!("{name} UNKNOWN OPTION: {hex} (len {})", value.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// TEST CERTIFICATE, made with OpenSSH 10.5p1 for these tests:
    /// `ssh-keygen -s tca -I dhruv@intern -n dhruv -V
    /// 20261214Z:20270314Z -z 7 -O source-address=127.0.0.1/32 tk.pub`,
    /// with a test CA (`conch-test-ca`) that protects nothing.
    const DHRUV: &str = "AAAAIHNzaC1lZDI1NTE5LWNlcnQtdjAxQG9wZW5zc2guY29tAAAAIH+dyVhiriMl\
pq1xLzC8MUMnPSt959tX0/yI1eloJ6pcAAAAIIq1kldayl7yY1Kf8F/6n54XFx6m\
TuzNHtwWtFnGBXO6AAAAAAAAAAcAAAABAAAADGRocnV2QGludGVybgAAAAkAAAAF\
ZGhydXYAAAAAax8xgAAAAABrldiAAAAAJgAAAA5zb3VyY2UtYWRkcmVzcwAAABAA\
AAAMMTI3LjAuMC4xLzMyAAAAggAAABVwZXJtaXQtWDExLWZvcndhcmRpbmcAAAAA\
AAAAF3Blcm1pdC1hZ2VudC1mb3J3YXJkaW5nAAAAAAAAABZwZXJtaXQtcG9ydC1m\
b3J3YXJkaW5nAAAAAAAAAApwZXJtaXQtcHR5AAAAAAAAAA5wZXJtaXQtdXNlci1y\
YwAAAAAAAAAAAAAAMwAAAAtzc2gtZWQyNTUxOQAAACCXdz5ECylpYeYcBSyg0COL\
P9OXz2B2UmyrjfG8EbsiMwAAAFMAAAALc3NoLWVkMjU1MTkAAABAYYBL7ySZSQtR\
7xqURPEKzaPP/xI5/TD25YkuxYwN6rg4d1rKRl0/ncaqP4NRWYKuQqZ7DoUhAFZh\
Py3XqYayCQ==";
    const TEST_CA: &str =
        "AAAAC3NzaC1lZDI1NTE5AAAAIJd3PkQLKWlh5hwFLKDQI4s/05fPYHZSbKuN8bwRuyIz";

    fn b64(s: &str) -> Vec<u8> {
        base64::decode(&s.replace(['\\', '\n', ' '], "")).unwrap()
    }

    fn ca() -> HostKey {
        HostKey::from_blob(&b64(TEST_CA)).unwrap()
    }

    fn policy<'a>(
        cas: &'a [HostKey],
        names: &'a [String],
        now: u64,
    ) -> Policy<'a> {
        Policy {
            role: USER,
            cas,
            names,
            now,
            from: Some([127, 0, 0, 1].into()),
            obeys: &["source-address"],
        }
    }

    /// 2026-12-14T00:00:00 UTC, env.sh's FIXED_NOW.
    const DEC14: u64 = 1_797_206_400;

    #[test]
    fn reads_what_ssh_keygen_signed() {
        let blob = b64(DHRUV);
        let c = Cert::decode(&blob).unwrap();
        assert_eq!(c.name, CERT_ED25519);
        assert_eq!(c.nonce.len(), 32);
        assert_eq!((c.serial, c.role), (7, USER));
        assert_eq!(c.key_id, "dhruv@intern");
        assert_eq!(c.principals, ["dhruv"]);
        assert_eq!(c.valid_after, DEC14);
        assert_eq!(when(c.valid_before), "2027-03-14T00:00:00");
        assert_eq!(c.critical[0].0, "source-address");
        assert_eq!(c.extensions.len(), 5);
        assert_eq!(c.ca, ca());
        c.verify().unwrap();
        // Read and written again, the same bytes.
        assert_eq!(c.blob(), blob);
    }

    #[test]
    fn checks_in_draft_order() {
        let c = Cert::decode(&b64(DHRUV)).unwrap();
        let (cas, dhruv) = ([ca()], ["dhruv".to_string()]);
        assert_eq!(
            c.check(&policy(&cas, &dhruv, DEC14 + 60)).unwrap(),
            "dhruv"
        );
        let later = c.check(&policy(&cas, &dhruv, c.valid_before));
        assert!(later.unwrap_err().starts_with("expired at 2027-03-14"));
        let early = c.check(&policy(&cas, &dhruv, DEC14 - 1));
        assert!(early.unwrap_err().starts_with("not valid yet"));
        let kavya = ["kavya".to_string()];
        assert!(c.check(&policy(&cas, &kavya, DEC14)).is_err());
        let other = [HostKey([9; 32])];
        assert!(c.check(&policy(&other, &dhruv, DEC14)).is_err());
        let mut p = policy(&cas, &dhruv, DEC14);
        p.from = Some([10, 0, 0, 7].into());
        assert!(c.check(&p).unwrap_err().contains("source-address"));
        let mut p = policy(&cas, &dhruv, DEC14);
        p.obeys = &[];
        assert!(c.check(&p).unwrap_err().contains("critical option"));
        p.role = HOST;
        assert!(c.check(&p).unwrap_err().contains("a user certificate"));
    }

    #[test]
    fn a_changed_byte_breaks_the_signature() {
        let mut blob = b64(DHRUV);
        // The last byte of "valid before": one second more.
        let c = Cert::decode(&blob).unwrap();
        let at = blob
            .windows(8)
            .position(|w| w == c.valid_before.to_be_bytes())
            .unwrap();
        blob[at + 7] ^= 1;
        let changed = Cert::decode(&blob).unwrap();
        assert!(changed.verify().is_err());
    }

    /// A certificate conch signs: sizes, field by field (byhand.py,
    /// section 13.2), and its own check.
    #[test]
    fn conch_signs() {
        let ca = SigningKey::from_seed(&[1; 32]);
        let kavya = HostKey(SigningKey::from_seed(&[2; 32]).public());
        let mut c = Cert::new(kavya, USER, "kavya@head-office", vec![3; 32]);
        c.serial = 1;
        c.principals = vec!["kavya".into()];
        (c.valid_after, c.valid_before) = validity("-5m:+13w", DEC14).unwrap();
        c.extensions = USER_EXTENSIONS
            .iter()
            .rev()
            .map(|e| (e.to_string(), Vec::new()))
            .collect();
        let c = c.sign(&ca);
        assert_eq!(c.extensions[0].0, "permit-X11-forwarding");
        let blob = c.blob();
        // 36 + 36 + 36 + 8 + 4 + 21 + 13 + 8 + 8 + 4 + 134 + 4 + 55 + 87
        assert_eq!(blob.len(), 454);
        let back = Cert::decode(&blob).unwrap();
        assert_eq!(back, c);
        let names = ["kavya".to_string()];
        let cas = [c.ca];
        assert!(back.check(&policy(&cas, &names, DEC14)).is_ok());
    }

    #[test]
    fn out_of_order_is_refused() {
        let ca = SigningKey::from_seed(&[1; 32]);
        let mut c = Cert::new(HostKey([2; 32]), USER, "x", vec![0; 16]);
        c.extensions = vec![("b".into(), vec![]), ("a".into(), vec![])];
        // sign() sorts; write them back out of order by hand.
        let mut c = c.sign(&ca);
        c.extensions.reverse();
        let e = Cert::decode(&c.blob()).unwrap_err();
        assert!(e.what.contains("out of order"));
        let short =
            Cert::new(HostKey([2; 32]), USER, "x", vec![0; 15]).sign(&ca);
        assert!(Cert::decode(&short.blob()).is_err());
    }

    #[test]
    fn times() {
        assert_eq!(when(DEC14), "2026-12-14T00:00:00");
        assert_eq!(validity("20261214Z:20270314Z", 0).unwrap().0, DEC14);
        assert_eq!(
            validity("+13w", DEC14).unwrap(),
            (DEC14, DEC14 + 13 * 604_800)
        );
        assert_eq!(validity("always:forever", 5).unwrap(), (0, FOREVER));
        assert_eq!(
            validity("-5m:+1d", DEC14).unwrap(),
            (DEC14 - 300, DEC14 + 86_400)
        );
        assert!(validity("20261214:20270314", 0).is_err());
        assert_eq!(validity_text(0, FOREVER), "forever");
        assert!(in_cidr([127, 0, 0, 1].into(), "127.0.0.0/8"));
        assert!(!in_cidr([10, 0, 0, 1].into(), "127.0.0.1/32"));
    }
}
