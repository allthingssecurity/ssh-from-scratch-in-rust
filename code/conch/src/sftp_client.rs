//! Chapter 11: `conch sftp`, Kavya's side of SFTP version 3.
//!
//! After the login (chapters 1 to 6) conch opens one session channel
//! (chapter 7) and asks for the "sftp" subsystem instead of a command.
//! From then on the channel carries SFTP packets both ways: INIT and
//! VERSION, then requests, each with its own id, and their answers.
//!
//! A copy keeps several READ (or WRITE) requests in flight, up to
//! `--requests`, so the box is never left waiting for the next
//! question while an answer is on its way.
//!
//! Learning code: not audited, never for real secrets.

use crate::channel::{self, Inbound, Message, Outbound};
use crate::connect::{Connection, Log, Receiver, Sender};
use crate::msg;
use crate::sftp::{self, Attrs, Packet, Status};
use crate::wire::Writer;
use std::collections::{BTreeMap, HashMap};
use std::fs::{File, OpenOptions};
use std::os::unix::fs::{FileExt, MetadataExt};
use std::time::Instant;

pub struct Options {
    /// Requests in flight at once (OpenSSH's sftp: `-R`, default 64).
    pub requests: usize,
    /// Bytes asked for by one READ, or sent by one WRITE (OpenSSH's
    /// sftp: `-B`, default 32768).
    pub chunk: u32,
    /// One line per SFTP packet on standard error.
    pub trace: bool,
    /// Stop a `get` after this many bytes, as if the link had dropped.
    pub stop_after: Option<u64>,
    /// Go on from the end of the local file instead of starting again.
    pub resume: bool,
}

pub enum Command {
    Ls(String),
    Stat(String),
    Realpath(String),
    Get(String, String),
    Put(String, String),
}

/// The SFTP channel: one session channel on the sealed connection.
struct Session {
    log: Log,
    up: Sender,
    down: Receiver,
    theirs: u32,
    inbound: Inbound,
    outbound: Outbound,
    stream: sftp::Stream,
    next_id: u32,
    trace: bool,
    /// Packets and bytes on the wire since the login: [sent, received].
    packets: [usize; 2],
    bytes: [usize; 2],
}

/// conch's own number for its one channel.
const OURS: u32 = 0;

pub fn run(
    conn: Connection,
    cmd: &Command,
    opts: &Options,
) -> Result<(), String> {
    let mut s = Session::open(conn, opts.trace)?;
    let done = match cmd {
        Command::Ls(dir) => ls(&mut s, dir),
        Command::Stat(path) => stat(&mut s, path),
        Command::Realpath(path) => realpath(&mut s, path),
        Command::Get(remote, local) => get(&mut s, remote, local, opts),
        Command::Put(local, remote) => put(&mut s, local, remote, opts),
    };
    if let Err(e) = &done
        && e.starts_with("stopped")
    {
        // The link "dropped": no CLOSE, no goodbye, as on a cut line.
        return done;
    }
    s.close();
    eprintln!(
        "on the wire after the login: {} packets, {} bytes from Kavya; \
         {} packets, {} bytes from the box",
        s.packets[0], s.bytes[0], s.packets[1], s.bytes[1]
    );
    done
}

impl Session {
    fn open(conn: Connection, trace: bool) -> Result<Session, String> {
        let Connection { log, up, down, .. } = conn;
        let mut s = Session {
            log,
            up,
            down,
            theirs: 0,
            inbound: Inbound::new(channel::WINDOW),
            outbound: Outbound {
                left: 0,
                max_packet: 0,
            },
            stream: sftp::Stream::new(),
            next_id: 0,
            trace,
            packets: [0; 2],
            bytes: [0; 2],
        };
        let open = channel::open(
            channel::SESSION,
            OURS,
            channel::WINDOW,
            channel::MAX_PACKET,
        );
        s.send_ssh(&open, "type 90 (CHANNEL_OPEN): \"session\"")?;
        loop {
            match s.read_ssh()? {
                Some(Message::Confirmation {
                    theirs,
                    window,
                    max_packet,
                    ..
                }) => {
                    s.theirs = theirs;
                    s.outbound = Outbound {
                        left: window,
                        max_packet: max_packet.min(channel::MAX_PACKET),
                    };
                    break;
                }
                Some(Message::OpenFailure { reason, text, .. }) => {
                    return Err(format!(
                        "the box refused the channel: {reason} {text}"
                    ));
                }
                _ => {}
            }
        }
        // RFC 4254 6.5: a subsystem is a program the box runs by name.
        let mut w = Writer::new();
        w.byte(msg::CHANNEL_REQUEST).uint32(s.theirs);
        w.string(b"subsystem").boolean(true).string(b"sftp");
        let what = format!(
            "type 98 (CHANNEL_REQUEST): the box's channel {}, \"subsystem\", want reply yes, \"sftp\"",
            s.theirs
        );
        s.send_ssh(&w.finish(), &what)?;
        loop {
            match s.read_ssh()? {
                Some(Message::Success { .. }) => break,
                Some(Message::Failure { .. }) => {
                    return Err("the box said no to the sftp subsystem".into());
                }
                _ => {}
            }
        }
        // Draft 4: INIT carries the client's version; VERSION the
        // box's, and any extensions it offers.
        s.send(&sftp::frame(sftp::INIT, &sftp::VERSION.to_be_bytes()))?;
        let v = s.recv()?;
        if v.t != sftp::VERSION_REPLY || v.body.len() < 4 {
            return Err(format!(
                "expected VERSION, got {}",
                sftp::type_name(v.t)
            ));
        }
        let version = u32::from_be_bytes(v.body[..4].try_into().expect("4"));
        if version != sftp::VERSION {
            return Err(format!(
                "the box speaks SFTP version {version}, not 3"
            ));
        }
        Ok(s)
    }

    fn send_ssh(&mut self, payload: &[u8], what: &str) -> Result<(), String> {
        let (seq, n) = self.up.send(payload)?;
        self.packets[0] += 1;
        self.bytes[0] += n;
        self.log.sealed(true, seq, n, what);
        Ok(())
    }

    /// Reads one packet from the box and does what the channel needs:
    /// SFTP bytes into the stream, the window kept open.
    fn read_ssh(&mut self) -> Result<Option<Message>, String> {
        let r = self.down.read()?;
        self.packets[1] += 1;
        self.bytes[1] += r.packet.wire_len();
        let m =
            Message::decode(&r.packet.payload).map_err(|e| e.to_string())?;
        let what = match &m {
            Some(Message::Data { bytes, .. }) => format!(
                "type 94 (CHANNEL_DATA): Kavya's channel {OURS}, {} bytes",
                bytes.len()
            ),
            Some(Message::WindowAdjust { add, .. }) => {
                format!("type 93 (CHANNEL_WINDOW_ADJUST): add {add}")
            }
            _ => msg::label(r.packet.msg_type()),
        };
        self.log.sealed(false, r.seq, r.packet.wire_len(), &what);
        match &m {
            Some(Message::Data { bytes, .. }) => {
                self.inbound.arrived(bytes.len())?;
                self.stream.push(bytes);
                if let Some(add) = self.inbound.adjust() {
                    let what =
                        format!("type 93 (CHANNEL_WINDOW_ADJUST): add {add}");
                    self.send_ssh(
                        &channel::window_adjust(self.theirs, add),
                        &what,
                    )?;
                }
            }
            Some(Message::WindowAdjust { add, .. }) => {
                self.outbound.add(*add)?
            }
            Some(Message::ExtendedData { bytes, .. }) => {
                eprint!("{}", String::from_utf8_lossy(bytes));
            }
            Some(Message::Eof { .. }) | Some(Message::Close { .. }) => {
                return Err("the box closed the sftp channel".into());
            }
            Some(Message::Request {
                want_reply: true, ..
            }) => {
                let no = channel::only(msg::CHANNEL_FAILURE, self.theirs);
                self.send_ssh(&no, "type 100 (CHANNEL_FAILURE)")?;
            }
            Some(Message::Global {
                want_reply: true, ..
            }) => {
                self.send_ssh(
                    &channel::request_failure(),
                    "type 82 (REQUEST_FAILURE)",
                )?;
            }
            _ => {}
        }
        Ok(m)
    }

    /// One SFTP packet out, in as many CHANNEL_DATA messages as the
    /// box's window and largest packet allow.
    fn send(&mut self, p: &[u8]) -> Result<(), String> {
        if self.trace {
            let mut st = sftp::Stream::new();
            st.push(p);
            if let Ok(Some(q)) = st.packet() {
                eprintln!("-> {}", sftp::describe(&q));
            }
        }
        let mut rest = p;
        while !rest.is_empty() {
            let n = self.outbound.room(rest.len());
            if n == 0 {
                // the box's window is full: line busy, read until it
                // says how much more it will take
                self.read_ssh()?;
                continue;
            }
            let what = format!(
                "type 94 (CHANNEL_DATA): the box's channel {}, {n} bytes",
                self.theirs
            );
            self.send_ssh(&channel::data(self.theirs, &rest[..n]), &what)?;
            self.outbound.sent(n);
            rest = &rest[n..];
        }
        Ok(())
    }

    /// The next whole SFTP packet from the box.
    fn recv(&mut self) -> Result<Packet, String> {
        loop {
            if let Some(p) = self.stream.packet().map_err(|e| e.to_string())? {
                if self.trace {
                    eprintln!("<- {}", sftp::describe(&p));
                }
                return Ok(p);
            }
            self.read_ssh()?;
        }
    }

    fn id(&mut self) -> u32 {
        self.next_id += 1;
        self.next_id
    }

    /// One request, and its answer: nothing else in flight.
    fn call(
        &mut self,
        t: u8,
        f: impl FnOnce(&mut Writer),
    ) -> Result<Packet, String> {
        let id = self.id();
        self.send(&sftp::request(t, id, f))?;
        let p = self.recv()?;
        if p.id() != Some(id) {
            return Err(format!("an answer for id {:?}, not {id}", p.id()));
        }
        Ok(p)
    }

    /// CHANNEL_CLOSE, and the box's CLOSE back.
    fn close(&mut self) {
        let what = format!(
            "type 97 (CHANNEL_CLOSE): the box's channel {}",
            self.theirs
        );
        if self
            .send_ssh(&channel::only(msg::CHANNEL_CLOSE, self.theirs), &what)
            .is_err()
        {
            return;
        }
        for _ in 0..16 {
            match self.read_ssh() {
                Ok(_) => {}
                Err(_) => return,
            }
        }
    }
}

/// An answer that should be a STATUS OK, or the error it holds.
fn expect_ok(p: &Packet) -> Result<(), String> {
    if p.t != sftp::STATUS {
        return Err(format!("expected STATUS, got {}", sftp::type_name(p.t)));
    }
    let s = Status::decode(p).map_err(|e| e.to_string())?;
    if s.code != sftp::FX_OK {
        return Err(format!("the box said {s}"));
    }
    Ok(())
}

/// The handle in a HANDLE answer, or the STATUS that came instead.
fn handle_of(p: &Packet, what: &str) -> Result<Vec<u8>, String> {
    match p.t {
        sftp::HANDLE => {
            let mut r = crate::wire::Reader::new(&p.body[4..]);
            let h = r.string("handle").map_err(|e| e.to_string())?;
            if h.len() > sftp::MAX_HANDLE {
                return Err(format!("a handle of {} bytes", h.len()));
            }
            Ok(h.to_vec())
        }
        sftp::STATUS => {
            let s = Status::decode(p).map_err(|e| e.to_string())?;
            Err(format!("{what}: the box said {s}"))
        }
        t => Err(format!(
            "{what}: expected HANDLE, got {}",
            sftp::type_name(t)
        )),
    }
}

fn attrs_of(p: &Packet, what: &str) -> Result<Attrs, String> {
    match p.t {
        sftp::ATTRS => {
            let mut r = crate::wire::Reader::new(&p.body[4..]);
            Attrs::decode(&mut r).map_err(|e| e.to_string())
        }
        sftp::STATUS => {
            let s = Status::decode(p).map_err(|e| e.to_string())?;
            Err(format!("{what}: the box said {s}"))
        }
        t => Err(format!(
            "{what}: expected ATTRS, got {}",
            sftp::type_name(t)
        )),
    }
}

fn realpath(s: &mut Session, path: &str) -> Result<(), String> {
    let p = s.call(sftp::REALPATH, |w| {
        w.string(path.as_bytes());
    })?;
    if p.t == sftp::STATUS {
        let st = Status::decode(&p).map_err(|e| e.to_string())?;
        return Err(format!("{path}: the box said {st}"));
    }
    let names = sftp::decode_names(&p).map_err(|e| e.to_string())?;
    for n in names {
        println!("{}", n.name);
    }
    Ok(())
}

fn stat(s: &mut Session, path: &str) -> Result<(), String> {
    let p = s.call(sftp::STAT, |w| {
        w.string(path.as_bytes());
    })?;
    let a = attrs_of(&p, path)?;
    println!("{path}: {}", sftp::attrs_line(&a));
    Ok(())
}

fn ls(s: &mut Session, dir: &str) -> Result<(), String> {
    let p = s.call(sftp::OPENDIR, |w| {
        w.string(dir.as_bytes());
    })?;
    let h = handle_of(&p, dir)?;
    let mut all = Vec::new();
    loop {
        let p = s.call(sftp::READDIR, |w| {
            w.string(&h);
        })?;
        if p.t == sftp::STATUS {
            let st = Status::decode(&p).map_err(|e| e.to_string())?;
            if st.code == sftp::FX_EOF {
                break;
            }
            return Err(format!("{dir}: the box said {st}"));
        }
        all.extend(sftp::decode_names(&p).map_err(|e| e.to_string())?);
    }
    expect_ok(&s.call(sftp::CLOSE, |w| {
        w.string(&h);
    })?)?;
    all.retain(|e| e.name != "." && e.name != "..");
    all.sort_by(|a, b| a.name.cmp(&b.name));
    // From the attributes, not the box's longname: numbers, not text
    // to pick apart.
    for e in &all {
        let a = &e.attrs;
        println!(
            "{} {:>10} {} {}",
            sftp::mode_string(a.permissions.unwrap_or(0)),
            a.size.unwrap_or(0),
            a.atime_mtime.map(|(_, m)| sftp::utc(m)).unwrap_or_default(),
            e.name
        );
    }
    Ok(())
}

/// Byte ranges written so far; `upto` is how far the file is whole.
struct Whole {
    upto: u64,
    done: BTreeMap<u64, u64>,
}

impl Whole {
    fn add(&mut self, from: u64, to: u64) {
        self.done.insert(from, to);
        while let Some(end) = self.done.remove(&self.upto) {
            self.upto = end;
        }
    }
}

fn get(
    s: &mut Session,
    remote: &str,
    local: &str,
    o: &Options,
) -> Result<(), String> {
    // The box's file first: if it is not there, the local file is left
    // as it was.
    let p = s.call(sftp::OPEN, |w| {
        w.string(remote.as_bytes()).uint32(sftp::FXF_READ);
        Attrs::default().encode(w);
    })?;
    let h = handle_of(&p, remote)?;
    let p = s.call(sftp::FSTAT, |w| {
        w.string(&h);
    })?;
    let theirs = attrs_of(&p, remote)?;
    let size = theirs.size.unwrap_or(0);
    let file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(!o.resume)
        .open(local)
        .map_err(|e| format!("{local}: {e}"))?;
    let start = if o.resume {
        file.metadata().map_err(|e| e.to_string())?.len()
    } else {
        0
    };
    if start > size {
        return Err(format!(
            "{local} has {start} bytes, the box's file {size}"
        ));
    }
    if o.resume {
        eprintln!("resuming {remote} at byte {start} of {size}");
    }
    let t0 = Instant::now();
    let mut next = start;
    let mut inflight: HashMap<u32, (u64, u32)> = HashMap::new();
    let mut whole = Whole {
        upto: start,
        done: BTreeMap::new(),
    };
    let (mut reads, mut most, mut eof) = (0usize, 0usize, false);
    loop {
        while !eof && inflight.len() < o.requests.max(1) && next < size {
            let len = (size - next).min(o.chunk as u64) as u32;
            let id = s.id();
            s.send(&sftp::request(sftp::READ, id, |w| {
                w.string(&h).uint64(next).uint32(len);
            }))?;
            inflight.insert(id, (next, len));
            next += len as u64;
            reads += 1;
            most = most.max(inflight.len());
        }
        if inflight.is_empty() {
            break;
        }
        let p = s.recv()?;
        let id = p.id().unwrap_or(0);
        let Some((off, len)) = inflight.remove(&id) else {
            return Err(format!("an answer to id {id}, which was not asked"));
        };
        match p.t {
            sftp::DATA => {
                let mut r = crate::wire::Reader::new(&p.body[4..]);
                let data = r.string("data").map_err(|e| e.to_string())?;
                if data.is_empty() || data.len() > len as usize {
                    return Err(format!(
                        "id {id}: {} bytes for {len}",
                        data.len()
                    ));
                }
                file.write_all_at(data, off).map_err(|e| e.to_string())?;
                let n = data.len() as u64;
                whole.add(off, off + n);
                if n < len as u64 {
                    // Draft 6.4 lets the box send less: ask for the rest.
                    let id = s.id();
                    let rest = len - n as u32;
                    s.send(&sftp::request(sftp::READ, id, |w| {
                        w.string(&h).uint64(off + n).uint32(rest);
                    }))?;
                    inflight.insert(id, (off + n, rest));
                    reads += 1;
                }
            }
            sftp::STATUS => {
                let st = Status::decode(&p).map_err(|e| e.to_string())?;
                if st.code != sftp::FX_EOF {
                    file.set_len(whole.upto).map_err(|e| e.to_string())?;
                    return Err(format!(
                        "{remote}: the box said {st} at byte {off}; {local} \
                         keeps its first {} bytes",
                        whole.upto
                    ));
                }
                eof = true; // the file got shorter since FSTAT
            }
            t => {
                return Err(format!(
                    "expected DATA, got {}",
                    sftp::type_name(t)
                ));
            }
        }
        if let Some(limit) = o.stop_after
            && whole.upto - start >= limit
        {
            // Bytes past a gap would make the file look longer than
            // what is whole in it.
            file.set_len(whole.upto).map_err(|e| e.to_string())?;
            return Err(format!(
                "stopped after {} of {size} bytes (--stop-after: the link \
                 dropped); {local} has its first {} bytes",
                whole.upto - start,
                whole.upto
            ));
        }
    }
    expect_ok(&s.call(sftp::CLOSE, |w| {
        w.string(&h);
    })?)?;
    let got = file.metadata().map_err(|e| e.to_string())?.len();
    if got != size {
        return Err(format!("{local} has {got} bytes, the box said {size}"));
    }
    keep_attrs(&file, &theirs).map_err(|e| format!("{local}: {e}"))?;
    report("got", remote, size - start, reads, most, o, t0);
    Ok(())
}

/// The box's mode and modification time, on the copy: the ledger keeps
/// its rw------- and the time it was written, not the time it was copied.
fn keep_attrs(file: &File, a: &Attrs) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    if let Some(mode) = a.permissions {
        file.set_permissions(std::fs::Permissions::from_mode(mode & 0o777))?;
    }
    if let Some((at, mt)) = a.atime_mtime {
        let t = |s: u32| {
            std::time::SystemTime::UNIX_EPOCH
                + std::time::Duration::from_secs(s.into())
        };
        let times = std::fs::FileTimes::new()
            .set_accessed(t(at))
            .set_modified(t(mt));
        file.set_times(times)?;
    }
    Ok(())
}

fn put(
    s: &mut Session,
    local: &str,
    remote: &str,
    o: &Options,
) -> Result<(), String> {
    let file = File::open(local).map_err(|e| format!("{local}: {e}"))?;
    let m = file.metadata().map_err(|e| e.to_string())?;
    let size = m.len();
    let mode = m.mode() & 0o777;
    // Draft 6.3: the attributes a new file is made with.
    let made = Attrs {
        permissions: Some(mode),
        ..Attrs::default()
    };
    let p = s.call(sftp::OPEN, |w| {
        w.string(remote.as_bytes());
        w.uint32(sftp::FXF_WRITE | sftp::FXF_CREAT | sftp::FXF_TRUNC);
        made.encode(w);
    })?;
    let h = handle_of(&p, remote)?;
    let t0 = Instant::now();
    let mut next = 0u64;
    let mut inflight: HashMap<u32, u64> = HashMap::new();
    let (mut writes, mut most) = (0usize, 0usize);
    let mut buf = vec![0u8; o.chunk as usize];
    loop {
        while inflight.len() < o.requests.max(1) && next < size {
            let len = (size - next).min(o.chunk as u64) as usize;
            file.read_exact_at(&mut buf[..len], next)
                .map_err(|e| format!("{local}: {e}"))?;
            let id = s.id();
            s.send(&sftp::request(sftp::WRITE, id, |w| {
                w.string(&h).uint64(next).string(&buf[..len]);
            }))?;
            inflight.insert(id, next);
            next += len as u64;
            writes += 1;
            most = most.max(inflight.len());
        }
        if inflight.is_empty() {
            break;
        }
        let p = s.recv()?;
        let id = p.id().unwrap_or(0);
        let Some(off) = inflight.remove(&id) else {
            return Err(format!("an answer to id {id}, which was not asked"));
        };
        // Every WRITE gets its own answer: an error names its offset.
        expect_ok(&p).map_err(|e| format!("{remote}, write at {off}: {e}"))?;
    }
    // The mode, even for a file that was already there, and the time
    // the ledger was written, not the time it was copied.
    let keep = Attrs {
        permissions: Some(mode),
        atime_mtime: Some((m.mtime() as u32, m.mtime() as u32)),
        ..Attrs::default()
    };
    expect_ok(&s.call(sftp::FSETSTAT, |w| {
        w.string(&h);
        keep.encode(w);
    })?)?;
    expect_ok(&s.call(sftp::CLOSE, |w| {
        w.string(&h);
    })?)?;
    report("put", remote, size, writes, most, o, t0);
    Ok(())
}

fn report(
    verb: &str,
    path: &str,
    n: u64,
    reqs: usize,
    most: usize,
    o: &Options,
    t0: Instant,
) {
    let ms = t0.elapsed().as_secs_f64() * 1000.0;
    let kind = if verb == "got" { "READ" } else { "WRITE" };
    let mib = n as f64 / (1024.0 * 1024.0);
    let rate = if ms > 0.0 { mib / (ms / 1000.0) } else { 0.0 };
    let s = if reqs == 1 { "" } else { "s" };
    eprintln!(
        "{verb} {path}: {n} bytes in {reqs} {kind} request{s} of up to {} \
         bytes, at most {most} in flight (--requests {}), {ms:.0} ms, \
         {rate:.1} MiB/s",
        o.chunk, o.requests
    );
}
