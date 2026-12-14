//! Chapter 11: `conch sftp-server`, SFTP version 3 from the box's side,
//! confined to one folder.
//!
//! Like OpenSSH's `sftp-server`, it is a program of its own: it reads
//! SFTP packets on standard input and writes the answers on standard
//! output. conch-server starts it when a client asks for the "sftp"
//! subsystem and joins its input and output to the channel.
//!
//! The folder it serves is "/" to the client. Every path is resolved
//! inside it: a `..` that would climb above it is refused, and so is a
//! path that leads out through a symbolic link.
//!
//! Learning code: not audited, never for real secrets.

use crate::sftp::{self, Attrs, Entry, Packet, Status};
use crate::wire::{Reader, WireError};
use std::fs::{self, File, OpenOptions};
use std::io::{BufReader, BufWriter, ErrorKind, Read, Write};
use std::os::unix::fs::{FileExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, SystemTime};

pub struct Options {
    /// The folder the client sees as "/".
    pub root: String,
    /// Where to write one line a packet (standard error belongs to
    /// the channel, so the log goes to a file).
    pub log: Option<String>,
}

/// The most bytes one READ answers (OpenSSH's sftp-server: the
/// largest packet less 1 KiB for the fields around the data).
pub const MAX_READ: u32 = (sftp::MAX_PACKET - 1024) as u32;

/// Handles open at once, at most: conch's own limit, so a client cannot
/// make the box hold files open without end.
const MAX_HANDLES: usize = 512;

enum Open {
    File(File),
    Dir(Vec<Entry>),
}

/// Why a path was refused, as a status code and a sentence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refused {
    pub code: u32,
    pub why: String,
}

fn refused(code: u32, why: impl Into<String>) -> Refused {
    Refused {
        code,
        why: why.into(),
    }
}

fn from_io(e: &std::io::Error) -> Refused {
    let code = match e.kind() {
        ErrorKind::NotFound => sftp::FX_NO_SUCH_FILE,
        ErrorKind::PermissionDenied => sftp::FX_PERMISSION_DENIED,
        _ => sftp::FX_FAILURE,
    };
    let why = match e.kind() {
        ErrorKind::NotFound => "No such file".to_string(),
        ErrorKind::PermissionDenied => "Permission denied".to_string(),
        _ => e.to_string(),
    };
    refused(code, why)
}

/// The folder, and every path the client names resolved inside it.
pub struct Jail {
    /// The folder with every symbolic link in its own path resolved.
    root: PathBuf,
}

impl Jail {
    pub fn new(root: &str) -> Result<Jail, String> {
        let root =
            fs::canonicalize(root).map_err(|e| format!("{root}: {e}"))?;
        if !root.is_dir() {
            return Err(format!("{}: not a folder", root.display()));
        }
        Ok(Jail { root })
    }

    /// Step 1, by the names alone: "/a/./b/../c" is "a/c". A `..` with
    /// nothing left to go back over would leave the folder: refused.
    pub fn clean(path: &str) -> Result<Vec<String>, Refused> {
        let mut parts: Vec<String> = Vec::new();
        for c in Path::new(path).components() {
            match c {
                Component::RootDir | Component::CurDir => {}
                Component::ParentDir => {
                    if parts.pop().is_none() {
                        return Err(refused(
                            sftp::FX_PERMISSION_DENIED,
                            format!("{path}: outside the served folder"),
                        ));
                    }
                }
                Component::Normal(s) => {
                    parts.push(s.to_string_lossy().into_owned())
                }
                Component::Prefix(_) => {}
            }
        }
        Ok(parts)
    }

    /// Step 2, on the disk: the path, with every symbolic link on the
    /// way followed, must still be inside the folder. For a name that
    /// does not exist yet (a file about to be made), its folder is
    /// checked. With `follow_last` false (LSTAT, REMOVE, RENAME), the
    /// last name is not followed: a link is itself, wherever it points.
    pub fn resolve(
        &self,
        path: &str,
        follow_last: bool,
    ) -> Result<PathBuf, Refused> {
        let parts = Jail::clean(path)?;
        let mut full = self.root.clone();
        for p in &parts {
            full.push(p);
        }
        let (check, last) = match (follow_last, parts.last()) {
            (false, Some(last)) => (full.parent().map(Path::to_path_buf), last),
            _ => (Some(full.clone()), &String::new()),
        };
        let check = check.unwrap_or_else(|| self.root.clone());
        let real = match fs::canonicalize(&check) {
            Ok(r) => r,
            Err(e) if e.kind() == ErrorKind::NotFound => {
                // not there yet: its folder must be inside
                let parent = check.parent().unwrap_or(&self.root);
                let r = fs::canonicalize(parent).map_err(|e| from_io(&e))?;
                r.join(check.file_name().unwrap_or_default())
            }
            Err(e) => return Err(from_io(&e)),
        };
        if !real.starts_with(&self.root) {
            return Err(refused(
                sftp::FX_PERMISSION_DENIED,
                format!("{path}: leads outside the served folder"),
            ));
        }
        if follow_last {
            Ok(real)
        } else {
            Ok(real.join(last))
        }
    }

    /// The name the client sees for a path inside the folder: "/" and
    /// the rest.
    pub fn shown(&self, real: &Path) -> String {
        let rel = real.strip_prefix(&self.root).unwrap_or(Path::new(""));
        format!("/{}", rel.display())
    }
}

/// The `ls -l` line for a NAME entry (draft 7 leaves its form open).
/// Owner and group are printed as numbers: this server looks up no
/// accounts.
pub fn longname(name: &str, a: &Attrs) -> String {
    let mode = a.permissions.unwrap_or(0);
    let (uid, gid) = a.uid_gid.unwrap_or((0, 0));
    let when = a.atime_mtime.map(|(_, m)| sftp::utc(m)).unwrap_or_default();
    format!(
        "{} 1 {uid:<8} {gid:<8} {:>12} {when} {name}",
        sftp::mode_string(mode),
        a.size.unwrap_or(0)
    )
}

pub struct Server {
    jail: Jail,
    handles: Vec<Option<Open>>,
    log: Option<File>,
}

impl Server {
    /// Chapter 15: a server for one folder with no log, for the fuzzer.
    pub fn new(root: &str) -> Result<Server, String> {
        Ok(Server {
            jail: Jail::new(root)?,
            handles: Vec::new(),
            log: None,
        })
    }
}

/// Runs on standard input and output until the client goes.
pub fn run(opts: Options) -> Result<(), String> {
    let jail = Jail::new(&opts.root)?;
    let log = match &opts.log {
        Some(p) => Some(
            OpenOptions::new()
                .create(true)
                .append(true)
                .open(p)
                .map_err(|e| format!("{p}: {e}"))?,
        ),
        None => None,
    };
    let mut s = Server {
        jail,
        handles: Vec::new(),
        log,
    };
    s.note(&format!(
        "conch sftp-server {}: one folder, shown to the client as /",
        env!("CARGO_PKG_VERSION")
    ));
    let stdin = std::io::stdin();
    let mut inp = BufReader::with_capacity(256 * 1024, stdin.lock());
    let stdout = std::io::stdout();
    let mut out = BufWriter::with_capacity(256 * 1024, stdout.lock());
    let mut stream = sftp::Stream::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        while let Some(p) = stream.packet().map_err(|e| e.to_string())? {
            let logging = s.log.is_some();
            if logging {
                s.note(&format!("<- {}", sftp::describe(&p)));
            }
            let Some(a) = s.answer(&p) else { continue };
            if logging {
                let mut t = sftp::Stream::new();
                t.push(&a);
                if let Ok(Some(q)) = t.packet() {
                    s.note(&format!("-> {}", sftp::describe(&q)));
                }
            }
            out.write_all(&a).map_err(|e| e.to_string())?;
        }
        // Answers wait in the buffer while more requests are already
        // here; one write then carries them all.
        if inp.buffer().is_empty() {
            out.flush().map_err(|e| e.to_string())?;
        }
        let n = inp.read(&mut buf).map_err(|e| e.to_string())?;
        if n == 0 {
            s.note("the client closed the channel");
            return Ok(());
        }
        stream.push(&buf[..n]);
    }
}

impl Server {
    fn note(&mut self, line: &str) {
        if let Some(f) = &mut self.log {
            let _ = writeln!(f, "{line}");
        }
    }

    fn new_handle(&mut self, o: Open) -> Result<Vec<u8>, Refused> {
        let free = self.handles.iter().position(Option::is_none);
        let i = match free {
            Some(i) => i,
            None if self.handles.len() < MAX_HANDLES => {
                self.handles.push(None);
                self.handles.len() - 1
            }
            None => return Err(refused(sftp::FX_FAILURE, "too many handles")),
        };
        self.handles[i] = Some(o);
        // A handle is any string the server likes (draft 6, at most
        // 256 bytes); here, 4 bytes: the slot's number.
        Ok((i as u32).to_be_bytes().to_vec())
    }

    fn slot(&self, h: &[u8]) -> Result<usize, Refused> {
        let bad = || refused(sftp::FX_FAILURE, "no such handle");
        let b: [u8; 4] = h.try_into().map_err(|_| bad())?;
        let i = u32::from_be_bytes(b) as usize;
        match self.handles.get(i) {
            Some(Some(_)) => Ok(i),
            _ => Err(bad()),
        }
    }

    fn file(&self, h: &[u8]) -> Result<&File, Refused> {
        match &self.handles[self.slot(h)?] {
            Some(Open::File(f)) => Ok(f),
            _ => Err(refused(sftp::FX_FAILURE, "not a file handle")),
        }
    }

    /// One request, one answer (None for a packet with no id to answer).
    pub fn answer(&mut self, p: &Packet) -> Option<Vec<u8>> {
        if p.t == sftp::INIT {
            // Draft 4: the lower of the two versions; no extensions.
            return Some(sftp::frame(
                sftp::VERSION_REPLY,
                &sftp::VERSION.to_be_bytes(),
            ));
        }
        let id = p.id()?;
        let mut r = Reader::new(&p.body[4..]);
        match self.handle(p.t, id, &mut r) {
            Ok(a) => Some(a),
            Err(Fail::Refused(x)) => Some(Status::encode(id, x.code, &x.why)),
            Err(Fail::Wire(e)) => Some(Status::encode(
                id,
                sftp::FX_BAD_MESSAGE,
                &format!("{}: {e}", sftp::type_name(p.t)),
            )),
        }
    }

    fn handle(
        &mut self,
        t: u8,
        id: u32,
        r: &mut Reader,
    ) -> Result<Vec<u8>, Fail> {
        let text = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
        let ok = || Status::encode(id, sftp::FX_OK, "Success");
        match t {
            sftp::OPEN => {
                let path = text(r.string("filename")?);
                let flags = r.uint32("pflags")?;
                let a = Attrs::decode(r)?;
                let real = self.jail.resolve(&path, true)?;
                let mut o = OpenOptions::new();
                o.read(flags & sftp::FXF_READ != 0)
                    .write(flags & sftp::FXF_WRITE != 0)
                    .append(flags & sftp::FXF_APPEND != 0)
                    .truncate(flags & sftp::FXF_TRUNC != 0);
                if flags & sftp::FXF_CREAT != 0 {
                    if flags & sftp::FXF_EXCL != 0 {
                        o.create_new(true);
                    } else {
                        o.create(true);
                    }
                }
                // A new file gets the client's mode, as open(2) would.
                o.mode(a.permissions.unwrap_or(0o644) & 0o777);
                let f = o.open(&real).map_err(|e| from_io(&e))?;
                if f.metadata().map(|m| m.is_dir()).unwrap_or(false) {
                    return Err(refused(sftp::FX_FAILURE, "a folder").into());
                }
                let h = self.new_handle(Open::File(f))?;
                Ok(sftp::request(sftp::HANDLE, id, |w| {
                    w.string(&h);
                }))
            }
            sftp::CLOSE => {
                let h = r.string("handle")?;
                let i = self.slot(h)?;
                self.handles[i] = None;
                Ok(ok())
            }
            sftp::READ => {
                let h = r.string("handle")?.to_vec();
                let offset = r.uint64("offset")?;
                let len = r.uint32("length")?.min(MAX_READ) as usize;
                let f = self.file(&h)?;
                let mut data = vec![0u8; len];
                let mut got = 0;
                while got < len {
                    match f.read_at(&mut data[got..], offset + got as u64) {
                        Ok(0) => break,
                        Ok(n) => got += n,
                        Err(e) => return Err(from_io(&e).into()),
                    }
                }
                if got == 0 && len > 0 {
                    // Draft 6.4: at the end, a STATUS with code EOF.
                    return Ok(Status::encode(id, sftp::FX_EOF, "End of file"));
                }
                Ok(sftp::request(sftp::DATA, id, |w| {
                    w.string(&data[..got]);
                }))
            }
            sftp::WRITE => {
                let h = r.string("handle")?.to_vec();
                let offset = r.uint64("offset")?;
                let data = r.string("data")?;
                let f = self.file(&h)?;
                f.write_all_at(data, offset).map_err(|e| from_io(&e))?;
                Ok(ok())
            }
            sftp::STAT | sftp::LSTAT => {
                let path = text(r.string("path")?);
                let real = self.jail.resolve(&path, t == sftp::STAT)?;
                let m = if t == sftp::STAT {
                    fs::metadata(&real)
                } else {
                    fs::symlink_metadata(&real)
                }
                .map_err(|e| from_io(&e))?;
                Ok(attrs_answer(id, &Attrs::of(&m)))
            }
            sftp::FSTAT => {
                let h = r.string("handle")?.to_vec();
                let m = self.file(&h)?.metadata().map_err(|e| from_io(&e))?;
                Ok(attrs_answer(id, &Attrs::of(&m)))
            }
            sftp::SETSTAT | sftp::FSETSTAT => {
                let a;
                let f;
                if t == sftp::SETSTAT {
                    let path = text(r.string("path")?);
                    a = Attrs::decode(r)?;
                    let real = self.jail.resolve(&path, true)?;
                    f = File::open(&real).map_err(|e| from_io(&e))?;
                } else {
                    let h = r.string("handle")?.to_vec();
                    a = Attrs::decode(r)?;
                    f = self.file(&h)?.try_clone().map_err(|e| from_io(&e))?;
                }
                set_attrs(&f, &a).map_err(|e| from_io(&e))?;
                Ok(ok())
            }
            sftp::OPENDIR => {
                let path = text(r.string("path")?);
                let real = self.jail.resolve(&path, true)?;
                let mut entries = Vec::new();
                for e in fs::read_dir(&real).map_err(|e| from_io(&e))? {
                    let e = e.map_err(|e| from_io(&e))?;
                    let name = e.file_name().to_string_lossy().into_owned();
                    let Ok(m) = fs::symlink_metadata(e.path()) else {
                        continue;
                    };
                    let attrs = Attrs::of(&m);
                    let long = longname(&name, &attrs);
                    entries.push(Entry { name, long, attrs });
                }
                entries.sort_by(|a, b| a.name.cmp(&b.name));
                entries.reverse(); // READDIR takes from the end
                let h = self.new_handle(Open::Dir(entries))?;
                Ok(sftp::request(sftp::HANDLE, id, |w| {
                    w.string(&h);
                }))
            }
            sftp::READDIR => {
                let h = r.string("handle")?.to_vec();
                let i = self.slot(&h)?;
                let Some(Open::Dir(left)) = &mut self.handles[i] else {
                    return Err(
                        refused(sftp::FX_FAILURE, "not a folder").into()
                    );
                };
                if left.is_empty() {
                    return Ok(Status::encode(
                        id,
                        sftp::FX_EOF,
                        "End of folder",
                    ));
                }
                let n = left.len().min(100);
                let batch: Vec<Entry> = left.split_off(left.len() - n);
                let batch: Vec<Entry> = batch.into_iter().rev().collect();
                Ok(sftp::encode_names(id, &batch))
            }
            sftp::REALPATH => {
                let path = text(r.string("path")?);
                let real = self.jail.resolve(&path, true)?;
                let shown = self.jail.shown(&real);
                let attrs = Attrs::default();
                let long = shown.clone();
                Ok(sftp::encode_names(
                    id,
                    &[Entry {
                        name: shown,
                        long,
                        attrs,
                    }],
                ))
            }
            sftp::REMOVE => {
                let path = text(r.string("path")?);
                let real = self.jail.resolve(&path, false)?;
                fs::remove_file(&real).map_err(|e| from_io(&e))?;
                Ok(ok())
            }
            sftp::MKDIR => {
                let path = text(r.string("path")?);
                let a = Attrs::decode(r)?;
                let real = self.jail.resolve(&path, true)?;
                fs::create_dir(&real).map_err(|e| from_io(&e))?;
                if let Some(p) = a.permissions {
                    let perm = fs::Permissions::from_mode(p & 0o777);
                    fs::set_permissions(&real, perm)
                        .map_err(|e| from_io(&e))?;
                }
                Ok(ok())
            }
            sftp::RMDIR => {
                let path = text(r.string("path")?);
                let real = self.jail.resolve(&path, false)?;
                fs::remove_dir(&real).map_err(|e| from_io(&e))?;
                Ok(ok())
            }
            sftp::RENAME => {
                let from = text(r.string("oldpath")?);
                let to = text(r.string("newpath")?);
                let a = self.jail.resolve(&from, false)?;
                let b = self.jail.resolve(&to, false)?;
                // Draft 6.5: renaming onto an existing file is an error.
                if fs::symlink_metadata(&b).is_ok() {
                    return Err(refused(
                        sftp::FX_FAILURE,
                        "the new name exists",
                    )
                    .into());
                }
                fs::rename(&a, &b).map_err(|e| from_io(&e))?;
                Ok(ok())
            }
            // A link made by the client could point anywhere; reading
            // one would show where. conch's server does neither.
            sftp::READLINK | sftp::SYMLINK | sftp::EXTENDED => {
                Ok(Status::encode(
                    id,
                    sftp::FX_OP_UNSUPPORTED,
                    &format!("{} is not supported here", sftp::type_name(t)),
                ))
            }
            _ => Ok(Status::encode(
                id,
                sftp::FX_OP_UNSUPPORTED,
                &format!("type {t} is not supported here"),
            )),
        }
    }
}

enum Fail {
    Refused(Refused),
    Wire(WireError),
}

impl From<Refused> for Fail {
    fn from(r: Refused) -> Fail {
        Fail::Refused(r)
    }
}

impl From<WireError> for Fail {
    fn from(e: WireError) -> Fail {
        Fail::Wire(e)
    }
}

fn attrs_answer(id: u32, a: &Attrs) -> Vec<u8> {
    sftp::request(sftp::ATTRS, id, |w| a.encode(w))
}

/// SETSTAT's fields: the size (truncate), the mode, the two times.
/// Owner and group are left alone: only root may give a file away.
fn set_attrs(f: &File, a: &Attrs) -> std::io::Result<()> {
    if let Some(n) = a.size {
        f.set_len(n)?;
    }
    if let Some(p) = a.permissions {
        f.set_permissions(fs::Permissions::from_mode(p & 0o7777))?;
    }
    if let Some((at, mt)) = a.atime_mtime {
        let t = |s: u32| SystemTime::UNIX_EPOCH + Duration::from_secs(s.into());
        let times =
            fs::FileTimes::new().set_accessed(t(at)).set_modified(t(mt));
        f.set_times(times)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(name: &str) -> PathBuf {
        let d = std::env::temp_dir()
            .join(format!("conch-sftp-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(d.join("box")).unwrap();
        d
    }

    #[test]
    fn sftp_server_clean_names() {
        assert_eq!(Jail::clean("/a/./b/../c").unwrap(), ["a", "c"]);
        assert_eq!(Jail::clean(".").unwrap(), Vec::<String>::new());
        let e = Jail::clean("/../../etc/passwd").unwrap_err();
        assert_eq!(e.code, sftp::FX_PERMISSION_DENIED);
        assert!(Jail::clean("a/../../b").is_err());
    }

    #[test]
    fn sftp_server_jail() {
        let d = scratch("jail");
        let root = d.join("box");
        fs::write(root.join("ledger.csv"), b"Ramkali,387.63\n").unwrap();
        fs::write(d.join("outside.txt"), b"not yours").unwrap();
        std::os::unix::fs::symlink(&d, root.join("way-out")).unwrap();
        std::os::unix::fs::symlink("ledger.csv", root.join("same")).unwrap();
        let j = Jail::new(root.to_str().unwrap()).unwrap();
        assert!(j.resolve("/ledger.csv", true).is_ok());
        assert!(j.resolve("/new-file.csv", true).is_ok());
        assert!(j.resolve("/same", true).is_ok());
        let e = j.resolve("/way-out/outside.txt", true).unwrap_err();
        assert_eq!(e.code, sftp::FX_PERMISSION_DENIED);
        assert!(j.resolve("/way-out/new.txt", true).is_err());
        // the link itself may be looked at (LSTAT) and removed
        assert!(j.resolve("/way-out", false).is_ok());
        assert!(j.resolve("../outside.txt", true).is_err());
        assert_eq!(
            j.shown(&j.resolve("/./ledger.csv", true).unwrap()),
            "/ledger.csv"
        );
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn sftp_server_answers() {
        let d = scratch("answers");
        let root = d.join("box");
        fs::write(root.join("ledger.csv"), vec![b'7'; 1832]).unwrap();
        let mut s = Server {
            jail: Jail::new(root.to_str().unwrap()).unwrap(),
            handles: Vec::new(),
            log: None,
        };
        let one = |s: &mut Server, bytes: Vec<u8>| -> Packet {
            let mut st = sftp::Stream::new();
            st.push(&bytes);
            let p = st.packet().unwrap().unwrap();
            let a = s.answer(&p).unwrap();
            let mut st = sftp::Stream::new();
            st.push(&a);
            st.packet().unwrap().unwrap()
        };
        let v = one(&mut s, sftp::frame(sftp::INIT, &[0, 0, 0, 3]));
        assert_eq!(
            (v.t, v.body.as_slice()),
            (sftp::VERSION_REPLY, &[0, 0, 0, 3][..])
        );
        let open = sftp::request(sftp::OPEN, 1, |w| {
            w.string(b"/ledger.csv").uint32(sftp::FXF_READ);
            Attrs::default().encode(w);
        });
        let h = one(&mut s, open);
        assert_eq!((h.t, h.wire_len()), (sftp::HANDLE, 17));
        let handle = h.body[8..].to_vec();
        let read = |off: u64| {
            sftp::request(sftp::READ, 2, |w| {
                w.string(&handle).uint64(off).uint32(32768);
            })
        };
        let data = one(&mut s, read(0));
        assert_eq!((data.t, data.wire_len()), (sftp::DATA, 1845));
        let eof = one(&mut s, read(1832));
        assert_eq!(Status::decode(&eof).unwrap().code, sftp::FX_EOF);
        let bad = sftp::request(sftp::STAT, 3, |w| {
            w.string(b"../../etc/passwd");
        });
        let st = Status::decode(&one(&mut s, bad)).unwrap();
        assert_eq!(st.code, sftp::FX_PERMISSION_DENIED);
        let missing = sftp::request(sftp::OPEN, 4, |w| {
            w.string(b"/missing.csv").uint32(sftp::FXF_READ);
            Attrs::default().encode(w);
        });
        let st = Status::decode(&one(&mut s, missing)).unwrap();
        assert_eq!(st.code, sftp::FX_NO_SUCH_FILE);
        // a cut request: BAD_MESSAGE, not a panic
        let cut = sftp::request(sftp::READ, 5, |w| {
            w.uint32(4);
        });
        let st = Status::decode(&one(&mut s, cut)).unwrap();
        assert_eq!(st.code, sftp::FX_BAD_MESSAGE);
        fs::remove_dir_all(&d).unwrap();
    }
}
