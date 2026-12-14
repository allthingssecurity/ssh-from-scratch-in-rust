//! Chapter 10: Kavya's side of port forwarding, `conch exec -N` with
//! `-L`, `-R` and `-D`, and the jump host (`-J`).
//!
//! Every forwarded TCP call is one channel on the sealed connection
//! (chapter 7): its bytes go out as CHANNEL_DATA, within the other
//! side's window, and come back the same way.
//! - `-L`: conch listens on 127.0.0.1 here; for each call it opens a
//!   "direct-tcpip" channel, and the box connects to the target.
//! - `-D`: the same, but the program that calls says where to go, in
//!   SOCKS5 (`socks.rs`).
//! - `-R`: conch asks the box to listen ("tcpip-forward"); for each call
//!   there the box opens a "forwarded-tcpip" channel, and conch connects
//!   to the target here.
//! - `-J`: one "direct-tcpip" channel to the target's SSH port, joined to
//!   a pipe inside conch; a second whole login runs over that pipe.
//!
//! One loop sends everything; threads only read (the box's packets,
//! the listening ports, the local calls) and hand what they read to it.
//!
//! Learning code: not audited, never for real secrets.

use crate::channel::{self, Inbound, MAX_PACKET, Message, Outbound, WINDOW};
use crate::connect::{Connection, Log, Sender};
use crate::forward::{self, HostPort, Open, Spec};
use crate::msg;
use crate::socks;
use crate::wire::Writer;
use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream, ToSocketAddrs};
use std::os::unix::net::UnixStream;
use std::sync::mpsc;
use std::time::Duration;

pub struct Options {
    /// -L: listen here, the box connects there.
    pub local: Vec<Spec>,
    /// -R: the box listens there, conch connects here.
    pub remote: Vec<Spec>,
    /// -D: SOCKS ports.
    pub socks: Vec<HostPort>,
}

/// A local end of a forwarded call: a TCP connection, or (for a jump
/// host) one end of a pipe inside conch.
pub trait Pipe: Read + Write + Send {
    fn another(&self) -> std::io::Result<Box<dyn Pipe>>;
    fn end_writing(&self);
}

impl Pipe for TcpStream {
    fn another(&self) -> std::io::Result<Box<dyn Pipe>> {
        Ok(Box::new(self.try_clone()?))
    }
    fn end_writing(&self) {
        let _ = self.shutdown(Shutdown::Write);
    }
}

impl Pipe for UnixStream {
    fn another(&self) -> std::io::Result<Box<dyn Pipe>> {
        Ok(Box::new(self.try_clone()?))
    }
    fn end_writing(&self) {
        let _ = self.shutdown(Shutdown::Write);
    }
}

enum Event {
    Packet {
        seq: u32,
        wire: usize,
        payload: Vec<u8>,
    },
    Lost(String),
    /// A call came in here (-L, -D, or the jump's pipe): open a channel.
    Call {
        what: String,
        pipe: Box<dyn Pipe>,
        to: HostPort,
        from: HostPort,
        socks: bool,
    },
    Local {
        chan: u32,
        bytes: Vec<u8>,
    },
    LocalEnd {
        chan: u32,
    },
}

/// One forwarded call, from Kavya's side.
struct Tun {
    ours: u32,
    theirs: Option<u32>,
    what: String,
    pipe: Box<dyn Pipe>,
    /// The program that called with SOCKS waits for conch's answer.
    socks: bool,
    inbound: Inbound,
    outbound: Outbound,
    pending: Vec<u8>,
    local_done: bool,
    eof_sent: bool,
    eof_received: bool,
    close_sent: bool,
    /// Bytes [to the box, from the box].
    bytes: [usize; 2],
}

/// Listens, asks, and passes bytes until the connection ends.
pub fn run(conn: Connection, opts: &Options) -> Result<(), String> {
    let (tx, rx) = mpsc::channel();
    for spec in &opts.local {
        listen(&spec.listen, &tx, Some(spec.to.clone()))?;
    }
    for at in &opts.socks {
        listen(at, &tx, None)?;
    }
    drive(conn, opts, tx, rx, false)
}

/// The jump host: opens one "direct-tcpip" channel to `to` on the
/// logged-in connection `conn`, and returns the other end of a pipe
/// joined to it. A second login runs over that end.
pub fn jump(conn: Connection, to: HostPort) -> Result<UnixStream, String> {
    let (here, there) = UnixStream::pair().map_err(|e| e.to_string())?;
    let (tx, rx) = mpsc::channel();
    let call = Event::Call {
        what: "the jump".to_string(),
        pipe: Box::new(here),
        to,
        // OpenSSH's ssh -W says "127.0.0.1" and port 65535; conch says 0.
        from: HostPort::new("127.0.0.1", 0),
        socks: false,
    };
    tx.send(call).map_err(|e| e.to_string())?;
    let opts = Options {
        local: Vec::new(),
        remote: Vec::new(),
        socks: Vec::new(),
    };
    std::thread::spawn(move || {
        if let Err(e) = drive(conn, &opts, tx, rx, true) {
            eprintln!("conch: error: the jump host: {e}");
        }
    });
    Ok(there)
}

/// conch listens on 127.0.0.1 only: a -L or -D port is for the programs
/// on Kavya's own laptop, never for her neighbours on the network.
fn listen(
    at: &HostPort,
    tx: &mpsc::Sender<Event>,
    to: Option<HostPort>,
) -> Result<(), String> {
    if at.host != "127.0.0.1" && at.host != "localhost" {
        return Err(format!(
            "{at}: conch listens on 127.0.0.1 only, never on {}",
            at.host
        ));
    }
    let l = TcpListener::bind(("127.0.0.1", at.port as u16))
        .map_err(|e| format!("127.0.0.1:{}: {e}", at.port))?;
    match &to {
        Some(t) => eprintln!(
            "conch: -L: listening on 127.0.0.1:{}; each call goes to {t} \
             from the server's side",
            at.port
        ),
        None => eprintln!(
            "conch: -D: listening on 127.0.0.1:{} for SOCKS5",
            at.port
        ),
    }
    let tx = tx.clone();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { continue };
            let from = match s.peer_addr() {
                Ok(a) => HostPort::new(&a.ip().to_string(), a.port()),
                Err(_) => continue,
            };
            let tx = tx.clone();
            let to = to.clone();
            // The SOCKS handshake waits on the caller: its own thread.
            std::thread::spawn(move || {
                let (to, what, socks) = match to {
                    Some(t) => (t, "-L".to_string(), false),
                    None => match socks::handshake(&mut s) {
                        Ok((r, seen)) => (
                            HostPort::new(&r.host, r.port),
                            format!(
                                "-D; its SOCKS5 greeting {}, its request {}",
                                socks::hex_spaced(&seen.greeting),
                                socks::hex_spaced(&seen.request)
                            ),
                            true,
                        ),
                        Err(e) => {
                            eprintln!("conch: -D: {e}");
                            return;
                        }
                    },
                };
                let _ = tx.send(Event::Call {
                    what,
                    pipe: Box::new(s),
                    to,
                    from,
                    socks,
                });
            });
        }
    });
    Ok(())
}

fn drive(
    conn: Connection,
    opts: &Options,
    tx: mpsc::Sender<Event>,
    rx: mpsc::Receiver<Event>,
    once: bool,
) -> Result<(), String> {
    let Connection {
        log, mut up, down, ..
    } = conn;
    let net = tx.clone();
    let mut down = down;
    std::thread::spawn(move || {
        loop {
            match down.read() {
                Ok(r) => {
                    let ev = Event::Packet {
                        seq: r.seq,
                        wire: r.packet.wire_len(),
                        payload: r.packet.payload,
                    };
                    if net.send(ev).is_err() {
                        return;
                    }
                }
                Err(e) => {
                    let _ = net.send(Event::Lost(e));
                    return;
                }
            }
        }
    });
    let mut t = Tunnels {
        up: &mut up,
        log: &log,
        tx,
        opts,
        tuns: Vec::new(),
        next: 0,
        asked: std::collections::VecDeque::new(),
        opened: false,
    };
    // -R: ask the box to listen, one GLOBAL_REQUEST each; the answers
    // come back in the same order (RFC 4254 4).
    for (i, spec) in opts.remote.iter().enumerate() {
        let p = forward::tcpip_forward(forward::TCPIP_FORWARD, &spec.listen);
        let what = format!(
            "{}: \"tcpip-forward\", want reply yes, listen on {}",
            msg::label(msg::GLOBAL_REQUEST),
            spec.listen
        );
        t.send(&p, &what)?;
        t.asked.push_back(i);
    }
    loop {
        if once && t.opened && t.tuns.is_empty() {
            break;
        }
        let ev = rx.recv().map_err(|_| "lost every thread".to_string())?;
        match ev {
            Event::Packet { seq, wire, payload } => {
                if !t.packet(seq, wire, &payload)? {
                    return Ok(());
                }
            }
            Event::Lost(e) => {
                return Err(format!(
                    "the connection ended at +{} ms: {e}",
                    log.ms()
                ));
            }
            Event::Call {
                what,
                pipe,
                to,
                from,
                socks,
            } => t.call(what, pipe, to, from, socks)?,
            Event::Local { chan, bytes } => {
                if let Some(c) = t.tuns.iter_mut().find(|c| c.ours == chan) {
                    c.pending.extend_from_slice(&bytes);
                }
                t.pump(chan)?;
            }
            Event::LocalEnd { chan } => {
                if let Some(c) = t.tuns.iter_mut().find(|c| c.ours == chan) {
                    c.local_done = true;
                }
                t.pump(chan)?;
            }
        }
    }
    // RFC 4253 11.1: reason 11, "by application".
    let mut w = Writer::new();
    w.byte(msg::DISCONNECT)
        .uint32(11)
        .string(b"done")
        .string(b"");
    t.send(&w.finish(), "type 1 (DISCONNECT), reason 11")
}

struct Tunnels<'a> {
    up: &'a mut Sender,
    log: &'a Log,
    tx: mpsc::Sender<Event>,
    opts: &'a Options,
    tuns: Vec<Tun>,
    next: u32,
    /// -R requests still waiting for their answer.
    asked: std::collections::VecDeque<usize>,
    /// For a jump: a channel has been opened (and may now be gone).
    opened: bool,
}

impl Tunnels<'_> {
    fn send(&mut self, payload: &[u8], what: &str) -> Result<(), String> {
        let (seq, n) = self.up.send(payload)?;
        self.log.sealed(true, seq, n, what);
        Ok(())
    }

    fn note(&self, text: &str) {
        if self.log.on {
            eprintln!("   {text}");
        }
    }

    /// A call came in on our side (-L, -D, the jump): open a channel.
    fn call(
        &mut self,
        what: String,
        pipe: Box<dyn Pipe>,
        to: HostPort,
        from: HostPort,
        socks: bool,
    ) -> Result<(), String> {
        let ours = self.next;
        self.next += 1;
        self.note(&format!(
            "a call from {from} ({what}): our channel {ours}, to {to}"
        ));
        let p = forward::direct_tcpip(ours, WINDOW, MAX_PACKET, &to, &from);
        let label = format!(
            "{}: \"direct-tcpip\", our channel {ours}, to {to}, from \
             {from}",
            msg::label(msg::CHANNEL_OPEN)
        );
        self.send(&p, &label)?;
        self.opened = true;
        self.tuns.push(Tun {
            ours,
            theirs: None,
            what: format!("{}, to {to}", what.split(';').next().unwrap_or("")),
            pipe,
            socks,
            inbound: Inbound::new(WINDOW),
            outbound: Outbound {
                left: 0,
                max_packet: 0,
            },
            pending: Vec::new(),
            local_done: false,
            eof_sent: false,
            eof_received: false,
            close_sent: false,
            bytes: [0, 0],
        });
        Ok(())
    }

    /// Starts reading the local end, once the channel is open.
    fn start_reading(&self, c: &Tun) -> Result<(), String> {
        let mut r = c.pipe.another().map_err(|e| e.to_string())?;
        let (tx, chan) = (self.tx.clone(), c.ours);
        std::thread::spawn(move || {
            let mut buf = vec![0u8; MAX_PACKET as usize];
            loop {
                match r.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        let bytes = buf[..n].to_vec();
                        if tx.send(Event::Local { chan, bytes }).is_err() {
                            return;
                        }
                    }
                }
            }
            let _ = tx.send(Event::LocalEnd { chan });
        });
        Ok(())
    }

    /// Local bytes to the box, as far as its window allows; EOF once
    /// the local end has finished; CLOSE once both ends have.
    fn pump(&mut self, chan: u32) -> Result<(), String> {
        let Some(i) = self.tuns.iter().position(|c| c.ours == chan) else {
            return Ok(());
        };
        let Some(theirs) = self.tuns[i].theirs else {
            return Ok(());
        };
        loop {
            let c = &mut self.tuns[i];
            let n = c.outbound.room(c.pending.len());
            if n == 0 {
                break;
            }
            let chunk: Vec<u8> = c.pending.drain(..n).collect();
            c.outbound.sent(n);
            c.bytes[0] += n;
            let what = format!(
                "{}: their channel {theirs}, {n} bytes from {}",
                msg::label(msg::CHANNEL_DATA),
                c.what
            );
            self.send(&channel::data(theirs, &chunk), &what)?;
        }
        let c = &mut self.tuns[i];
        if c.pending.is_empty() && c.local_done && !c.eof_sent {
            c.eof_sent = true;
            let what = format!(
                "{}: their channel {theirs}",
                msg::label(msg::CHANNEL_EOF)
            );
            self.send(&channel::only(msg::CHANNEL_EOF, theirs), &what)?;
        }
        self.maybe_close(i)
    }

    fn maybe_close(&mut self, i: usize) -> Result<(), String> {
        let c = &mut self.tuns[i];
        let Some(theirs) = c.theirs else {
            return Ok(());
        };
        if c.eof_sent && c.eof_received && !c.close_sent {
            c.close_sent = true;
            let what = format!(
                "{}: their channel {theirs}",
                msg::label(msg::CHANNEL_CLOSE)
            );
            self.send(&channel::only(msg::CHANNEL_CLOSE, theirs), &what)?;
        }
        Ok(())
    }

    /// One packet from the box. Ok(false): the box hung up.
    fn packet(
        &mut self,
        seq: u32,
        wire: usize,
        payload: &[u8],
    ) -> Result<bool, String> {
        let t = payload.first().copied().unwrap_or(0);
        let log = self.log;
        let got = |what: &str| log.sealed(false, seq, wire, what);
        let bad = |e: crate::wire::WireError| format!("{}: {e}", msg::label(t));
        if let Some(open) = Open::decode(payload).map_err(bad)? {
            got(&format!(
                "{}: \"{}\", their channel {}",
                msg::label(t),
                open.kind,
                open.theirs
            ));
            self.incoming(open)?;
            return Ok(true);
        }
        if let Some(reply) = forward::global_reply(payload).map_err(bad)? {
            got(&msg::label(t));
            let spec = self
                .asked
                .pop_front()
                .and_then(|i| self.opts.remote.get(i))
                .ok_or("an answer to a request conch did not make")?;
            return match reply {
                Ok(port) => {
                    let port = port.unwrap_or(spec.listen.port);
                    eprintln!(
                        "conch: -R: the server said yes to {}:{port}; each call \
                         there comes to {} on this side",
                        spec.listen.host, spec.to
                    );
                    Ok(true)
                }
                Err(()) => Err(format!(
                    "the server would not listen on {} (REQUEST_FAILURE)",
                    spec.listen
                )),
            };
        }
        let Some(m) = Message::decode(payload).map_err(bad)? else {
            match t {
                msg::IGNORE | msg::DEBUG => {
                    got(&format!("{}: passed over", msg::label(t)))
                }
                msg::DISCONNECT => {
                    got(&msg::label(t));
                    return Ok(false);
                }
                _ => {
                    got(&msg::label(t));
                    // RFC 4253 11.4: a type we do not know gets type 3
                    let mut w = Writer::new();
                    w.byte(3).uint32(seq);
                    self.send(&w.finish(), "type 3 (UNIMPLEMENTED)")?;
                }
            }
            return Ok(true);
        };
        if let Message::Global { name, want_reply } = &m {
            got(&format!("{}: \"{name}\": passed over", msg::label(t)));
            if *want_reply {
                let p = channel::request_failure();
                self.send(&p, &msg::label(msg::REQUEST_FAILURE))?;
            }
            return Ok(true);
        }
        let ours = m.ours().unwrap_or(u32::MAX);
        let Some(i) = self.tuns.iter().position(|c| c.ours == ours) else {
            got(&msg::label(t));
            return Err(format!("{}: no channel {ours}", msg::label(t)));
        };
        match m {
            Message::Confirmation {
                theirs,
                window,
                max_packet,
                ..
            } => {
                got(&format!(
                    "{}: our channel {ours} is their channel {theirs}",
                    msg::label(t)
                ));
                let c = &mut self.tuns[i];
                c.theirs = Some(theirs);
                c.outbound = Outbound {
                    left: window,
                    max_packet,
                };
                if c.socks {
                    // RFC 1928 6: "succeeded"; the program may now talk
                    let _ = c.pipe.write_all(&socks::reply(socks::SUCCEEDED));
                    self.note("SOCKS5 reply to the program: 05 00 00 01 ...");
                }
                self.start_reading(&self.tuns[i])?;
                self.pump(ours)?;
            }
            Message::OpenFailure { reason, text, .. } => {
                got(&format!("{}: reason {reason}", msg::label(t)));
                let c = self.tuns.remove(i);
                eprintln!(
                    "conch: the server would not connect {} (reason {reason}): \
                     {text}",
                    c.what
                );
                let mut pipe = c.pipe;
                if c.socks {
                    let _ =
                        pipe.write_all(&socks::reply(socks::GENERAL_FAILURE));
                }
            }
            Message::WindowAdjust { add, .. } => {
                got(&format!(
                    "{}: our channel {ours}, add {add}",
                    msg::label(t)
                ));
                self.tuns[i].outbound.add(add)?;
                self.pump(ours)?;
            }
            Message::Data { bytes, .. } => {
                got(&format!(
                    "{}: our channel {ours}, {} bytes for {}",
                    msg::label(t),
                    bytes.len(),
                    self.tuns[i].what
                ));
                let c = &mut self.tuns[i];
                c.inbound.arrived(bytes.len()).map_err(|e| {
                    format!("channel {ours}: {e}: the box broke RFC 4254 5.2")
                })?;
                c.bytes[1] += bytes.len();
                if c.pipe.write_all(&bytes).is_err() {
                    // the local program has gone: nothing more to read
                    c.local_done = true;
                }
                if let (Some(add), Some(theirs)) =
                    (c.inbound.adjust(), c.theirs)
                {
                    let what = format!(
                        "{}: their channel {theirs}, add {add}",
                        msg::label(msg::CHANNEL_WINDOW_ADJUST)
                    );
                    self.send(&channel::window_adjust(theirs, add), &what)?;
                }
                self.pump(ours)?;
            }
            Message::ExtendedData { bytes, .. } => {
                got(&format!(
                    "{}: {} bytes, passed over",
                    msg::label(t),
                    bytes.len()
                ));
            }
            Message::Eof { .. } => {
                got(&format!("{}: our channel {ours}", msg::label(t)));
                let c = &mut self.tuns[i];
                c.eof_received = true;
                c.pipe.end_writing();
                self.maybe_close(i)?;
            }
            Message::Close { .. } => {
                got(&format!("{}: our channel {ours}", msg::label(t)));
                let c = &mut self.tuns[i];
                if !c.close_sent
                    && let Some(theirs) = c.theirs
                {
                    c.close_sent = true;
                    let what = format!(
                        "{}: their channel {theirs}",
                        msg::label(msg::CHANNEL_CLOSE)
                    );
                    self.send(
                        &channel::only(msg::CHANNEL_CLOSE, theirs),
                        &what,
                    )?;
                }
                let c = self.tuns.remove(i);
                c.pipe.end_writing();
                self.note(&format!(
                    "channel {ours} closed: {} bytes to the server, {} from it \
                     ({})",
                    c.bytes[0], c.bytes[1], c.what
                ));
            }
            Message::Request {
                name, want_reply, ..
            } => {
                got(&format!("{}: \"{name}\"", msg::label(t)));
                if want_reply && let Some(theirs) = self.tuns[i].theirs {
                    let p = channel::only(msg::CHANNEL_FAILURE, theirs);
                    self.send(&p, &msg::label(msg::CHANNEL_FAILURE))?;
                }
            }
            Message::Success { .. } | Message::Failure { .. } => {
                got(&msg::label(t))
            }
            Message::Global { .. } => unreachable!("handled above"),
        }
        Ok(true)
    }

    /// The box opens a channel: for -R, a call came in on its side.
    fn incoming(&mut self, open: Open) -> Result<(), String> {
        let theirs = open.theirs;
        let refuse = |me: &mut Self, reason: u32, text: &str| {
            let what = format!(
                "{}: their channel {theirs}, reason {reason}",
                msg::label(msg::CHANNEL_OPEN_FAILURE)
            );
            eprintln!("conch: refused a channel from the server: {text}");
            me.send(&forward::open_failure(theirs, reason, text), &what)
        };
        let Some((listened, from)) = open.ends.clone() else {
            return refuse(self, 3, "conch opens no channel of this kind");
        };
        // Only a port conch asked for (RFC 4254 7.2 lets the client
        // refuse the rest): otherwise the box, or whoever runs it, could
        // ask Kavya's side to connect anywhere it can reach.
        let spec = self.opts.remote.iter().find(|s| {
            open.kind == forward::FORWARDED_TCPIP
                && s.listen.port == listened.port
        });
        let Some(spec) = spec.cloned() else {
            let text = format!("conch did not ask for {listened}");
            return refuse(self, forward::PROHIBITED, &text);
        };
        let addr = (spec.to.host.as_str(), spec.to.port as u16)
            .to_socket_addrs()
            .ok()
            .and_then(|mut a| a.next());
        // A short wait: this loop sends for every channel.
        let stream = addr.and_then(|a| {
            TcpStream::connect_timeout(&a, Duration::from_secs(5)).ok()
        });
        let Some(stream) = stream else {
            let text = format!("connect to {} failed", spec.to);
            return refuse(self, forward::CONNECT_FAILED, &text);
        };
        let ours = self.next;
        self.next += 1;
        self.note(&format!(
            "a call came in on the server's {listened} from {from}: our \
             channel {ours}, connected to {}",
            spec.to
        ));
        let what = format!(
            "{}: their channel {theirs} is our channel {ours}",
            msg::label(msg::CHANNEL_OPEN_CONFIRMATION)
        );
        let p = forward::open_confirmation(theirs, ours, WINDOW, MAX_PACKET);
        self.send(&p, &what)?;
        let tun = Tun {
            ours,
            theirs: Some(theirs),
            what: format!("-R {listened}, to {}", spec.to),
            pipe: Box::new(stream),
            socks: false,
            inbound: Inbound::new(WINDOW),
            outbound: Outbound {
                left: open.window,
                max_packet: open.max_packet.min(MAX_PACKET),
            },
            pending: Vec::new(),
            local_done: false,
            eof_sent: false,
            eof_received: false,
            close_sent: false,
            bytes: [0, 0],
        };
        self.start_reading(&tun)?;
        self.tuns.push(tun);
        Ok(())
    }
}
