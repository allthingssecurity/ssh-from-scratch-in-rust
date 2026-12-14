//! Chapter 11: SFTP version 3 (draft-ietf-secsh-filexfer-02), the file
//! protocol that runs inside one session channel, asked for with the
//! "sftp" subsystem request (RFC 4254 6.5).
//!
//! Every SFTP packet is a uint32 length, a type byte and the type's
//! fields (draft section 3). Every request after INIT carries a uint32
//! request id, and the answer carries the same id, so a client may send
//! many requests before the first answer comes back.
//!
//! This module is the protocol only: the numbers, the packets, the file
//! attributes, and a buffer that cuts a byte stream into packets. The
//! client is `sftp_client.rs`, the server `sftp_server.rs`.
//!
//! Learning code: not audited, never for real secrets.

use crate::wire::{Reader, WireError, Writer};

/// The version both sides speak: 3, OpenSSH's (its PROTOCOL file:
/// "Newer versions of the draft will not be supported").
pub const VERSION: u32 = 3;

// Draft section 3: the packet types.
pub const INIT: u8 = 1;
pub const VERSION_REPLY: u8 = 2;
pub const OPEN: u8 = 3;
pub const CLOSE: u8 = 4;
pub const READ: u8 = 5;
pub const WRITE: u8 = 6;
pub const LSTAT: u8 = 7;
pub const FSTAT: u8 = 8;
pub const SETSTAT: u8 = 9;
pub const FSETSTAT: u8 = 10;
pub const OPENDIR: u8 = 11;
pub const READDIR: u8 = 12;
pub const REMOVE: u8 = 13;
pub const MKDIR: u8 = 14;
pub const RMDIR: u8 = 15;
pub const REALPATH: u8 = 16;
pub const STAT: u8 = 17;
pub const RENAME: u8 = 18;
pub const READLINK: u8 = 19;
pub const SYMLINK: u8 = 20;
pub const STATUS: u8 = 101;
pub const HANDLE: u8 = 102;
pub const DATA: u8 = 103;
pub const NAME: u8 = 104;
pub const ATTRS: u8 = 105;
pub const EXTENDED: u8 = 200;
pub const EXTENDED_REPLY: u8 = 201;

// Draft 6.3: how OPEN opens a file (pflags).
pub const FXF_READ: u32 = 0x01;
pub const FXF_WRITE: u32 = 0x02;
pub const FXF_APPEND: u32 = 0x04;
pub const FXF_CREAT: u32 = 0x08;
pub const FXF_TRUNC: u32 = 0x10;
pub const FXF_EXCL: u32 = 0x20;

// Draft 5: which fields an ATTRS block carries.
pub const ATTR_SIZE: u32 = 0x01;
pub const ATTR_UIDGID: u32 = 0x02;
pub const ATTR_PERMISSIONS: u32 = 0x04;
pub const ATTR_ACMODTIME: u32 = 0x08;
pub const ATTR_EXTENDED: u32 = 0x8000_0000;

// Draft 7: the status codes.
pub const FX_OK: u32 = 0;
pub const FX_EOF: u32 = 1;
pub const FX_NO_SUCH_FILE: u32 = 2;
pub const FX_PERMISSION_DENIED: u32 = 3;
pub const FX_FAILURE: u32 = 4;
pub const FX_BAD_MESSAGE: u32 = 5;
pub const FX_OP_UNSUPPORTED: u32 = 8;

/// The longest packet either side takes: OpenSSH's limit (sftp-common.h,
/// SFTP_MAX_MSG_LENGTH, 256 KiB). A length above it is refused, so a
/// wrong length cannot make us wait for (or allocate) 4 GiB.
pub const MAX_PACKET: usize = 256 * 1024;

/// Draft 6: "The file handle strings MUST NOT be longer than 256 bytes."
pub const MAX_HANDLE: usize = 256;

pub fn type_name(t: u8) -> &'static str {
    match t {
        INIT => "INIT",
        VERSION_REPLY => "VERSION",
        OPEN => "OPEN",
        CLOSE => "CLOSE",
        READ => "READ",
        WRITE => "WRITE",
        LSTAT => "LSTAT",
        FSTAT => "FSTAT",
        SETSTAT => "SETSTAT",
        FSETSTAT => "FSETSTAT",
        OPENDIR => "OPENDIR",
        READDIR => "READDIR",
        REMOVE => "REMOVE",
        MKDIR => "MKDIR",
        RMDIR => "RMDIR",
        REALPATH => "REALPATH",
        STAT => "STAT",
        RENAME => "RENAME",
        READLINK => "READLINK",
        SYMLINK => "SYMLINK",
        STATUS => "STATUS",
        HANDLE => "HANDLE",
        DATA => "DATA",
        NAME => "NAME",
        ATTRS => "ATTRS",
        EXTENDED => "EXTENDED",
        EXTENDED_REPLY => "EXTENDED_REPLY",
        _ => "unknown",
    }
}

pub fn status_name(code: u32) -> &'static str {
    match code {
        FX_OK => "OK",
        FX_EOF => "EOF",
        FX_NO_SUCH_FILE => "NO_SUCH_FILE",
        FX_PERMISSION_DENIED => "PERMISSION_DENIED",
        FX_FAILURE => "FAILURE",
        FX_BAD_MESSAGE => "BAD_MESSAGE",
        6 => "NO_CONNECTION",
        7 => "CONNECTION_LOST",
        FX_OP_UNSUPPORTED => "OP_UNSUPPORTED",
        _ => "unknown",
    }
}

/// Draft 5: a file's attributes. Each field travels only if its flag
/// bit is set, so an empty ATTRS is 4 bytes of zero flags.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Attrs {
    pub size: Option<u64>,
    pub uid_gid: Option<(u32, u32)>,
    /// The Unix mode: file type bits and rwx bits (0o100600).
    pub permissions: Option<u32>,
    /// Seconds since 1970: last access, last change of the contents.
    pub atime_mtime: Option<(u32, u32)>,
}

impl Attrs {
    pub fn flags(&self) -> u32 {
        let mut f = 0;
        if self.size.is_some() {
            f |= ATTR_SIZE;
        }
        if self.uid_gid.is_some() {
            f |= ATTR_UIDGID;
        }
        if self.permissions.is_some() {
            f |= ATTR_PERMISSIONS;
        }
        if self.atime_mtime.is_some() {
            f |= ATTR_ACMODTIME;
        }
        f
    }

    pub fn encode(&self, w: &mut Writer) {
        w.uint32(self.flags());
        if let Some(s) = self.size {
            w.uint64(s);
        }
        if let Some((u, g)) = self.uid_gid {
            w.uint32(u).uint32(g);
        }
        if let Some(p) = self.permissions {
            w.uint32(p);
        }
        if let Some((a, m)) = self.atime_mtime {
            w.uint32(a).uint32(m);
        }
    }

    pub fn decode(r: &mut Reader) -> Result<Attrs, WireError> {
        let flags = r.uint32("attrs flags")?;
        let mut a = Attrs::default();
        if flags & ATTR_SIZE != 0 {
            a.size = Some(r.uint64("size")?);
        }
        if flags & ATTR_UIDGID != 0 {
            a.uid_gid = Some((r.uint32("uid")?, r.uint32("gid")?));
        }
        if flags & ATTR_PERMISSIONS != 0 {
            a.permissions = Some(r.uint32("permissions")?);
        }
        if flags & ATTR_ACMODTIME != 0 {
            a.atime_mtime = Some((r.uint32("atime")?, r.uint32("mtime")?));
        }
        if flags & ATTR_EXTENDED != 0 {
            // name and value pairs; conch reads past them
            let n = r.uint32("extended count")?;
            for _ in 0..n {
                r.string("extended type")?;
                r.string("extended data")?;
            }
        }
        Ok(a)
    }

    /// The attributes of a file on this machine.
    pub fn of(m: &std::fs::Metadata) -> Attrs {
        use std::os::unix::fs::MetadataExt;
        Attrs {
            size: Some(m.size()),
            uid_gid: Some((m.uid(), m.gid())),
            permissions: Some(m.mode()),
            atime_mtime: Some((m.atime() as u32, m.mtime() as u32)),
        }
    }
}

/// One whole packet: its type, and its fields after the type byte.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Packet {
    pub t: u8,
    pub body: Vec<u8>,
}

impl Packet {
    /// The request id: the first field of every type but INIT and
    /// VERSION (draft 4: those two carry the version there instead).
    pub fn id(&self) -> Option<u32> {
        if self.t == INIT || self.t == VERSION_REPLY || self.body.len() < 4 {
            return None;
        }
        Some(u32::from_be_bytes(self.body[..4].try_into().expect("4")))
    }

    /// The bytes on the channel: length, type, body.
    pub fn wire_len(&self) -> usize {
        4 + 1 + self.body.len()
    }
}

/// Draft 3: `uint32 length`, `byte type`, then the fields. The length
/// counts the type byte and the fields, not itself.
pub fn frame(t: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(5 + body.len());
    out.extend_from_slice(&(1 + body.len() as u32).to_be_bytes());
    out.push(t);
    out.extend_from_slice(body);
    out
}

/// A request: the type, the id, then the fields `f` writes.
pub fn request(t: u8, id: u32, f: impl FnOnce(&mut Writer)) -> Vec<u8> {
    let mut w = Writer::new();
    w.uint32(id);
    f(&mut w);
    frame(t, &w.finish())
}

/// Bytes off a channel, cut into whole SFTP packets. A packet may
/// arrive in several CHANNEL_DATA messages, and one message may carry
/// several packets: the channel is a stream, like a TCP connection.
#[derive(Debug, Default)]
pub struct Stream {
    buf: Vec<u8>,
    start: usize,
}

impl Stream {
    pub fn new() -> Stream {
        Stream::default()
    }

    pub fn push(&mut self, bytes: &[u8]) {
        if self.start > 0 && self.start == self.buf.len() {
            self.buf.clear();
            self.start = 0;
        }
        self.buf.extend_from_slice(bytes);
    }

    /// The next whole packet, if one has arrived.
    pub fn packet(&mut self) -> Result<Option<Packet>, WireError> {
        let have = &self.buf[self.start..];
        if have.len() < 4 {
            return Ok(None);
        }
        let n = u32::from_be_bytes(have[..4].try_into().expect("4")) as usize;
        if n == 0 || n > MAX_PACKET {
            return Err(WireError {
                at: self.start,
                what: format!(
                    "an SFTP length of {n}: not 1 to {MAX_PACKET} bytes"
                ),
            });
        }
        if have.len() < 4 + n {
            return Ok(None);
        }
        let p = Packet {
            t: have[4],
            body: have[5..4 + n].to_vec(),
        };
        self.start += 4 + n;
        if self.start > 1 << 20 {
            self.buf.drain(..self.start);
            self.start = 0;
        }
        Ok(Some(p))
    }

    /// Bytes waiting that are not yet a whole packet.
    pub fn waiting(&self) -> usize {
        self.buf.len() - self.start
    }
}

/// A STATUS answer, taken apart (draft 7).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Status {
    pub id: u32,
    pub code: u32,
    pub message: String,
}

impl Status {
    pub fn decode(p: &Packet) -> Result<Status, WireError> {
        let mut r = Reader::new(&p.body);
        let id = r.uint32("request id")?;
        let code = r.uint32("status code")?;
        // Draft 7 has the message and a language tag; a few old
        // servers send neither, so both are optional here.
        let message = if r.remaining() > 0 {
            String::from_utf8_lossy(r.string("message")?).into_owned()
        } else {
            String::new()
        };
        Ok(Status { id, code, message })
    }

    pub fn encode(id: u32, code: u32, message: &str) -> Vec<u8> {
        request(STATUS, id, |w| {
            w.uint32(code).string(message.as_bytes()).string(b"en");
        })
    }
}

impl std::fmt::Display for Status {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(f, "{} ({})", self.code, status_name(self.code))?;
        if !self.message.is_empty() {
            write!(f, " \"{}\"", self.message)?;
        }
        Ok(())
    }
}

/// One entry of a NAME answer (draft 7): the name, a line for `ls -l`,
/// and the attributes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub name: String,
    pub long: String,
    pub attrs: Attrs,
}

pub fn decode_names(p: &Packet) -> Result<Vec<Entry>, WireError> {
    let mut r = Reader::new(&p.body);
    r.uint32("request id")?;
    let n = r.uint32("count")?;
    let mut out = Vec::new();
    for _ in 0..n {
        let name = String::from_utf8_lossy(r.string("filename")?).into_owned();
        let long = String::from_utf8_lossy(r.string("longname")?).into_owned();
        let attrs = Attrs::decode(&mut r)?;
        out.push(Entry { name, long, attrs });
    }
    Ok(out)
}

pub fn encode_names(id: u32, entries: &[Entry]) -> Vec<u8> {
    request(NAME, id, |w| {
        w.uint32(entries.len() as u32);
        for e in entries {
            w.string(e.name.as_bytes()).string(e.long.as_bytes());
            e.attrs.encode(w);
        }
    })
}

/// "READ|CREAT" for a pflags value.
pub fn pflags_names(f: u32) -> String {
    let names = [
        (FXF_READ, "READ"),
        (FXF_WRITE, "WRITE"),
        (FXF_APPEND, "APPEND"),
        (FXF_CREAT, "CREAT"),
        (FXF_TRUNC, "TRUNC"),
        (FXF_EXCL, "EXCL"),
    ];
    let v: Vec<&str> = names
        .iter()
        .filter(|(b, _)| f & b != 0)
        .map(|(_, n)| *n)
        .collect();
    v.join("|")
}

/// `-rw-------` for a Unix mode.
pub fn mode_string(mode: u32) -> String {
    let kind = match mode & 0o170000 {
        0o040000 => 'd',
        0o120000 => 'l',
        0o100000 => '-',
        _ => '?',
    };
    let mut s = String::from(kind);
    for shift in [6, 3, 0] {
        let bits = (mode >> shift) & 7;
        s.push(if bits & 4 != 0 { 'r' } else { '-' });
        s.push(if bits & 2 != 0 { 'w' } else { '-' });
        s.push(if bits & 1 != 0 { 'x' } else { '-' });
    }
    s
}

/// Seconds since 1970 as "2026-12-14 06:10" (UTC). The days-to-date
/// step is Howard Hinnant's civil_from_days.
pub fn utc(secs: u32) -> String {
    let days = (secs / 86_400) as i64;
    let rest = secs % 86_400;
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02}",
        rest / 3600,
        rest / 60 % 60
    )
}

/// What one packet says, in a line, for the logs.
pub fn describe(p: &Packet) -> String {
    let mut r = Reader::new(&p.body);
    let name = type_name(p.t);
    let text = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
    let line = (|| -> Result<String, WireError> {
        Ok(match p.t {
            INIT | VERSION_REPLY => {
                let v = r.uint32("version")?;
                let mut s = format!("{name}, version {v}");
                while r.remaining() > 0 {
                    let n = text(r.string("extension name")?);
                    r.string("extension data")?;
                    s += &format!(", {n}");
                }
                s
            }
            OPEN => {
                let id = r.uint32("id")?;
                let path = text(r.string("filename")?);
                let flags = r.uint32("pflags")?;
                let a = Attrs::decode(&mut r)?;
                let mode = match a.permissions {
                    Some(m) => format!(", mode {:o}", m & 0o7777),
                    None => String::new(),
                };
                format!(
                    "id {id} {name} \"{path}\" {}{mode}",
                    pflags_names(flags)
                )
            }
            READ => {
                let id = r.uint32("id")?;
                let h = r.string("handle")?.len();
                let off = r.uint64("offset")?;
                let len = r.uint32("length")?;
                format!(
                    "id {id} {name} handle of {h} bytes, at {off}, {len} bytes"
                )
            }
            WRITE => {
                let id = r.uint32("id")?;
                let h = r.string("handle")?.len();
                let off = r.uint64("offset")?;
                let n = r.string("data")?.len();
                format!(
                    "id {id} {name} handle of {h} bytes, at {off}, {n} bytes"
                )
            }
            CLOSE | FSTAT | READDIR => {
                let id = r.uint32("id")?;
                let h = r.string("handle")?.len();
                format!("id {id} {name} handle of {h} bytes")
            }
            FSETSTAT => {
                let id = r.uint32("id")?;
                let h = r.string("handle")?.len();
                let a = Attrs::decode(&mut r)?;
                format!(
                    "id {id} {name} handle of {h} bytes, {}",
                    attrs_line(&a)
                )
            }
            STATUS => {
                let s = Status::decode(p)?;
                format!("id {} {name} {s}", s.id)
            }
            HANDLE => {
                let id = r.uint32("id")?;
                let h = r.string("handle")?;
                format!("id {id} {name} of {} bytes", h.len())
            }
            DATA => {
                let id = r.uint32("id")?;
                let n = r.string("data")?.len();
                format!("id {id} {name} {n} bytes")
            }
            NAME => {
                let names = decode_names(p)?;
                let id = p.id().unwrap_or(0);
                let first: Vec<String> = names
                    .iter()
                    .take(3)
                    .map(|e| format!("\"{}\"", e.name))
                    .collect();
                let more = if names.len() > 3 { ", ..." } else { "" };
                format!(
                    "id {id} {name} {} name(s): {}{more}",
                    names.len(),
                    first.join(", ")
                )
            }
            ATTRS => {
                let id = r.uint32("id")?;
                let a = Attrs::decode(&mut r)?;
                format!("id {id} {name} {}", attrs_line(&a))
            }
            _ => {
                let id = r.uint32("id")?;
                match r.string("path") {
                    Ok(path) => format!("id {id} {name} \"{}\"", text(path)),
                    Err(_) => format!("id {id} {name}"),
                }
            }
        })
    })();
    let size = p.wire_len();
    match line {
        Ok(l) => format!("{l} ({size} bytes)"),
        Err(e) => format!("{name}: {e} ({size} bytes)"),
    }
}

/// "flags 0000000f: size 1832, uid 501, gid 20, mode 100600, mtime ..."
pub fn attrs_line(a: &Attrs) -> String {
    let mut s = format!("flags {:08x}", a.flags());
    let mut parts = Vec::new();
    if let Some(n) = a.size {
        parts.push(format!("size {n}"));
    }
    if let Some((u, g)) = a.uid_gid {
        parts.push(format!("uid {u}, gid {g}"));
    }
    if let Some(p) = a.permissions {
        parts.push(format!("mode {p:o} ({})", mode_string(p)));
    }
    if let Some((_, m)) = a.atime_mtime {
        parts.push(format!("mtime {} UTC", utc(m)));
    }
    if !parts.is_empty() {
        s += ": ";
        s += &parts.join(", ");
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    // The OPEN of section 11.3, worked by hand in byhand.py: 4 + 1 + 4 +
    // (4 + 22) + 4 + 4 = 43 bytes for "/ledger-2026-12-14.csv".
    #[test]
    fn sftp_open_by_hand() {
        let p = request(OPEN, 3, |w| {
            w.string(b"/ledger-2026-12-14.csv").uint32(FXF_READ);
            Attrs::default().encode(w);
        });
        assert_eq!(p.len(), 43);
        assert_eq!(&p[..9], &[0, 0, 0, 39, 3, 0, 0, 0, 3]);
        assert_eq!(&p[9..13], &[0, 0, 0, 22]);
        assert_eq!(&p[35..], &[0, 0, 0, 1, 0, 0, 0, 0]);
        let mut s = Stream::new();
        s.push(&p[..20]);
        assert_eq!(s.packet(), Ok(None));
        s.push(&p[20..]);
        let got = s.packet().unwrap().unwrap();
        assert_eq!((got.t, got.id(), got.wire_len()), (OPEN, Some(3), 43));
    }

    #[test]
    fn sftp_init_and_sizes() {
        let init = frame(INIT, &VERSION.to_be_bytes());
        assert_eq!(init, [0, 0, 0, 5, 1, 0, 0, 0, 3]);
        // READ: 4 + 1 + 4 + (4 + 4) + 8 + 4 = 29 with a 4-byte handle
        let read = request(READ, 4, |w| {
            w.string(&[0, 0, 0, 0]).uint64(0).uint32(32768);
        });
        assert_eq!(read.len(), 29);
        // DATA for the ledger: 4 + 1 + 4 + (4 + 1832) = 1845
        let data = request(DATA, 4, |w| {
            w.string(&[b'x'; 1832]);
        });
        assert_eq!(data.len(), 1845);
        // STATUS EOF: 4 + 1 + 4 + 4 + (4 + 3) + (4 + 2) = 26
        assert_eq!(Status::encode(5, FX_EOF, "EOF").len(), 26);
    }

    #[test]
    fn sftp_attrs_round_trip() {
        let a = Attrs {
            size: Some(1832),
            uid_gid: Some((501, 20)),
            permissions: Some(0o100600),
            atime_mtime: Some((1_797_206_400, 1_797_228_600)),
        };
        let mut w = Writer::new();
        a.encode(&mut w);
        let b = w.finish();
        // 4 + 8 + 8 + 4 + 8 = 32 bytes, flags 0000000f
        assert_eq!((b.len(), &b[..4]), (32, &[0u8, 0, 0, 0x0f][..]));
        let mut r = Reader::new(&b);
        assert_eq!(Attrs::decode(&mut r), Ok(a.clone()));
        assert_eq!(mode_string(0o100600), "-rw-------");
        assert_eq!(utc(1_797_206_400), "2026-12-14 00:00");
        assert_eq!(utc(1_797_228_600), "2026-12-14 06:10");
    }

    // A wrong length, a cut packet and a short STATUS: errors, never a
    // panic.
    #[test]
    fn sftp_refuses_bad_input() {
        let mut s = Stream::new();
        s.push(&[0x7f, 0, 0, 0, 1]);
        assert!(s.packet().is_err());
        let mut s = Stream::new();
        s.push(&[0, 0, 0, 0]);
        assert!(s.packet().is_err());
        let p = Packet {
            t: STATUS,
            body: vec![0, 0, 0, 1, 0, 0],
        };
        assert!(Status::decode(&p).is_err());
        let p = Packet {
            t: NAME,
            body: vec![0, 0, 0, 1, 0, 0, 0, 9],
        };
        assert!(decode_names(&p).is_err());
        assert!(
            describe(&Packet {
                t: READ,
                body: vec![1]
            })
            .contains("READ")
        );
    }
}
