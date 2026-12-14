//! Chapter 7: `conch exec`: run commands on the box, one channel each,
//! over one sealed connection (RFC 4254 5 and 6.5).
//!
//! For each command conch opens a "session" channel, asks it to "exec"
//! the command, then passes bytes: standard input out as CHANNEL_DATA,
//! the command's standard output back as CHANNEL_DATA and its standard
//! error as CHANNEL_EXTENDED_DATA (type code 1), each kept to its own
//! place. The command's exit code arrives as an "exit-status" request,
//! then EOF and CLOSE; conch closes its side too.
//!
//! Two threads: one reads the box's packets, one reads standard input.
//! Both hand what they get to this loop, the only place that sends.
//!
//! Learning code: not audited, never for real secrets.

use crate::channel::{self, Inbound, Message, Outbound};
use crate::connect::{Connection, Log, Sender};
use crate::msg;
use crate::wire::Writer;
use std::io::{Read, Write};
use std::sync::mpsc;
use std::time::{Duration, Instant};

pub struct Options {
    /// One command per channel; all open at once on one connection.
    pub commands: Vec<String>,
    /// The window conch offers on each channel.
    pub window: u32,
    /// Wait this long before each WINDOW_ADJUST: a slow reader.
    pub slow: Duration,
    /// Dhruv's idea: send standard input without looking at the window.
    pub ignore_window: bool,
    /// Pass standard input to the first channel (OpenSSH's ssh does;
    /// `-n` turns it off).
    pub stdin: bool,
    /// Several commands: print each channel's results at the end
    /// instead of passing its bytes through.
    pub collect: bool,
}

/// One call on the trunk line, from Kavya's side.
struct Call {
    command: String,
    ours: u32,
    /// The box's number for it, once it has confirmed.
    theirs: Option<u32>,
    inbound: Inbound,
    outbound: Outbound,
    /// A WINDOW_ADJUST waiting for --slow to pass.
    adjust_due: Option<(Instant, u32)>,
    started: bool,
    pending: Vec<u8>,
    /// Standard input is waiting for the box's window to open.
    stalled: bool,
    /// Bytes of standard input sent on this channel so far.
    sent: usize,
    stdin_done: bool,
    eof_sent: bool,
    eof_received: bool,
    close_sent: bool,
    close_received: bool,
    exit: Option<String>,
    status: Option<u32>,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    bytes: [usize; 2],
}

enum Event {
    Packet {
        seq: u32,
        wire: usize,
        payload: Vec<u8>,
    },
    Lost(String),
    Stdin(Vec<u8>),
    StdinEnd,
}

/// Runs the commands; returns the exit code for conch itself: the
/// command's own, or (for several) the first that is not 0.
pub fn run(conn: Connection, opts: &Options) -> Result<u8, String> {
    let Connection {
        log, mut up, down, ..
    } = conn;
    let (tx, rx) = mpsc::channel();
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
    if opts.stdin {
        let keys = tx.clone();
        std::thread::spawn(move || {
            let mut buf = vec![0u8; channel::MAX_PACKET as usize];
            let mut inp = std::io::stdin().lock();
            loop {
                match inp.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if keys.send(Event::Stdin(buf[..n].to_vec())).is_err() {
                            return;
                        }
                    }
                }
            }
            let _ = keys.send(Event::StdinEnd);
        });
    }
    drop(tx);

    if log.on {
        eprintln!();
        eprintln!("The channels (RFC 4254):");
    }
    let mut calls = Vec::new();
    for (i, command) in opts.commands.iter().enumerate() {
        let ours = i as u32;
        let p = channel::open(
            channel::SESSION,
            ours,
            opts.window,
            channel::MAX_PACKET,
        );
        let what = format!(
            "{}: \"session\", Kavya's channel {ours}, window {}, max packet {}",
            msg::label(msg::CHANNEL_OPEN),
            opts.window,
            channel::MAX_PACKET
        );
        send(&mut up, &log, &p, &what)?;
        calls.push(Call {
            command: command.clone(),
            ours,
            theirs: None,
            inbound: Inbound::new(opts.window),
            outbound: Outbound {
                left: 0,
                max_packet: 0,
            },
            adjust_due: None,
            started: false,
            pending: Vec::new(),
            stalled: false,
            sent: 0,
            // only the first channel gets standard input
            stdin_done: !(opts.stdin && i == 0),
            eof_sent: false,
            eof_received: false,
            close_sent: false,
            close_received: false,
            exit: None,
            status: None,
            stdout: Vec::new(),
            stderr: Vec::new(),
            bytes: [0, 0],
        });
    }

    let done = drive(&mut up, &log, opts, &mut calls, &rx);
    if let Err(e) = done {
        let sent: usize = calls.iter().map(|c| c.sent).sum();
        if log.on && sent > 0 {
            eprintln!("   ({sent} bytes of standard input sent in all)");
        }
        return Err(why_lost(&log, &rx).unwrap_or(e));
    }

    // RFC 4253 11.1: hang up politely
    // reason 11, "by application".
    let mut w = Writer::new();
    w.byte(msg::DISCONNECT)
        .uint32(11)
        .string(b"done")
        .string(b"");
    send(&mut up, &log, &w.finish(), "type 1 (DISCONNECT), reason 11")?;
    if log.on {
        eprintln!();
        eprintln!("conch hangs up at +{} ms.", log.ms());
    }
    if opts.collect {
        report(&calls);
    }
    let codes: Vec<u8> = calls
        .iter()
        .map(|c| match c.status {
            Some(s) => s.min(255) as u8,
            None => 255,
        })
        .collect();
    Ok(codes.iter().copied().find(|&c| c != 0).unwrap_or(0))
}

/// The loop: packets from the box, bytes from standard input, and held
/// WINDOW_ADJUSTs, until every channel is closed both ways.
fn drive(
    up: &mut Sender,
    log: &Log,
    opts: &Options,
    calls: &mut [Call],
    rx: &mpsc::Receiver<Event>,
) -> Result<(), String> {
    while !calls.iter().all(|c| c.close_sent && c.close_received) {
        // A held WINDOW_ADJUST is due: send it.
        let now = Instant::now();
        for c in calls.iter_mut() {
            if let Some((when, add)) = c.adjust_due
                && when <= now
            {
                c.adjust_due = None;
                send_adjust(up, log, c, add)?;
            }
        }
        let next = calls.iter().filter_map(|c| c.adjust_due).map(|d| d.0).min();
        let ev = match next {
            Some(when) => {
                let wait = when.saturating_duration_since(Instant::now());
                match rx.recv_timeout(wait) {
                    Ok(ev) => ev,
                    Err(mpsc::RecvTimeoutError::Timeout) => continue,
                    Err(_) => return Err("lost both threads".into()),
                }
            }
            None => rx.recv().map_err(|_| "lost both threads".to_string())?,
        };
        match ev {
            Event::Packet { seq, wire, payload } => {
                packet(up, log, opts, calls, seq, wire, &payload)?
            }
            Event::Lost(e) => {
                return Err(format!(
                    "the connection ended at +{} ms: {e}",
                    log.ms()
                ));
            }
            Event::Stdin(b) => {
                calls[0].pending.extend_from_slice(&b);
                pump(up, log, opts, &mut calls[0])?;
            }
            Event::StdinEnd => {
                calls[0].stdin_done = true;
                pump(up, log, opts, &mut calls[0])?;
            }
        }
    }
    Ok(())
}

/// After a failed send: did the box say why it hung up? Its DISCONNECT
/// may be waiting in the reader thread's queue.
fn why_lost(log: &Log, rx: &mpsc::Receiver<Event>) -> Option<String> {
    let until = Instant::now() + Duration::from_secs(1);
    while let Ok(ev) =
        rx.recv_timeout(until.saturating_duration_since(Instant::now()))
    {
        if let Event::Packet { seq, wire, payload } = ev
            && payload.first() == Some(&msg::DISCONNECT)
        {
            log.sealed(false, seq, wire, &msg::label(msg::DISCONNECT));
            let mut r = crate::wire::Reader::new(&payload[1..]);
            let code = r.uint32("reason code").ok()?;
            let text = r.string("description").ok()?;
            return Some(format!(
                "the box hung up at +{} ms (reason {code}): {}",
                log.ms(),
                String::from_utf8_lossy(text)
            ));
        }
    }
    None
}

fn send(
    up: &mut Sender,
    log: &Log,
    payload: &[u8],
    what: &str,
) -> Result<(), String> {
    let (seq, n) = up.send(payload)?;
    log.sealed(true, seq, n, what);
    Ok(())
}

fn send_adjust(
    up: &mut Sender,
    log: &Log,
    c: &mut Call,
    add: u32,
) -> Result<(), String> {
    let theirs = c.theirs.ok_or("adjust before the channel opened")?;
    let what = format!(
        "{}: the box's channel {theirs}, add {add}",
        msg::label(msg::CHANNEL_WINDOW_ADJUST)
    );
    send(up, log, &channel::window_adjust(theirs, add), &what)
}

/// Sends what standard input has given, as far as the box's window
/// allows; EOF once it is all sent and standard input has ended.
fn pump(
    up: &mut Sender,
    log: &Log,
    opts: &Options,
    c: &mut Call,
) -> Result<(), String> {
    let Some(theirs) = c.theirs else {
        return Ok(());
    };
    if !c.started || c.eof_sent {
        return Ok(());
    }
    while !c.pending.is_empty() {
        let n = if opts.ignore_window {
            // Dhruv: "the window is bookkeeping; just send it"
            c.pending.len().min(c.outbound.max_packet as usize)
        } else {
            c.outbound.room(c.pending.len())
        };
        if n == 0 {
            if log.on && !c.stalled {
                eprintln!(
                    "   (the box's window for channel {theirs} is 0: conch \
                     holds {} bytes until a WINDOW_ADJUST)",
                    c.pending.len()
                );
            }
            c.stalled = true;
            return Ok(());
        }
        c.stalled = false;
        let chunk: Vec<u8> = c.pending.drain(..n).collect();
        let what = format!(
            "{}: the box's channel {theirs}, {n} bytes of standard input",
            msg::label(msg::CHANNEL_DATA)
        );
        send(up, log, &channel::data(theirs, &chunk), &what)?;
        c.outbound.left = c.outbound.left.saturating_sub(n as u32);
        c.sent += n;
    }
    if c.stdin_done {
        let what = format!(
            "{}: the box's channel {theirs}",
            msg::label(msg::CHANNEL_EOF)
        );
        send(up, log, &channel::only(msg::CHANNEL_EOF, theirs), &what)?;
        c.eof_sent = true;
    }
    Ok(())
}

/// One packet from the box.
fn packet(
    up: &mut Sender,
    log: &Log,
    opts: &Options,
    calls: &mut [Call],
    seq: u32,
    wire: usize,
    payload: &[u8],
) -> Result<(), String> {
    let t = payload.first().copied().unwrap_or(0);
    let got = |what: &str| log.sealed(false, seq, wire, what);
    let m = match Message::decode(payload)
        .map_err(|e| format!("{}: {e}", msg::label(t)))?
    {
        Some(m) => m,
        None => {
            match t {
                // RFC 4253 11.2, 11.3: notes the receiver may drop
                msg::IGNORE | msg::DEBUG => {
                    got(&format!("{}: passed over", msg::label(t)))
                }
                msg::DISCONNECT => {
                    got(&msg::label(t));
                    let mut r = crate::wire::Reader::new(&payload[1..]);
                    let code = r.uint32("reason code").unwrap_or(0);
                    let text = r.string("description").unwrap_or(b"");
                    return Err(format!(
                        "the box hung up (reason {code}): {}",
                        String::from_utf8_lossy(text)
                    ));
                }
                _ => {
                    got(&msg::label(t));
                    // RFC 4253 11.4: a type we do not know gets type 3
                    let mut w = Writer::new();
                    w.byte(3).uint32(seq);
                    send(up, log, &w.finish(), "type 3 (UNIMPLEMENTED)")?;
                }
            }
            return Ok(());
        }
    };
    if let Message::Global { name, want_reply } = &m {
        got(&format!(
            "{}: \"{name}\", want reply {}: conch does not offer it",
            msg::label(t),
            yes(*want_reply)
        ));
        if *want_reply {
            send(
                up,
                log,
                &channel::request_failure(),
                &msg::label(msg::REQUEST_FAILURE),
            )?;
        }
        return Ok(());
    }
    let ours = m.ours().unwrap_or(u32::MAX);
    let c = calls
        .iter_mut()
        .find(|c| c.ours == ours)
        .ok_or(format!("{}: no channel {ours}", msg::label(t)))?;
    let theirs = c.theirs.unwrap_or(u32::MAX);
    match m {
        Message::Confirmation {
            theirs: t2,
            window,
            max_packet,
            ..
        } => {
            got(&format!(
                "{}: Kavya's channel {ours} is the box's channel {t2}, \
                 window {window}, max packet {max_packet}",
                msg::label(t)
            ));
            c.theirs = Some(t2);
            c.outbound = Outbound {
                left: window,
                max_packet,
            };
            let what = format!(
                "{}: the box's channel {t2}, \"exec\", want reply yes, \"{}\"",
                msg::label(msg::CHANNEL_REQUEST),
                c.command
            );
            send(up, log, &channel::exec(t2, &c.command), &what)?;
        }
        Message::OpenFailure { reason, text, .. } => {
            got(&msg::label(t));
            return Err(format!(
                "the box would not open a channel ({reason}): {text}"
            ));
        }
        Message::Success { .. } => {
            got(&format!(
                "{}: Kavya's channel {ours}: the command runs",
                msg::label(t)
            ));
            c.started = true;
            pump(up, log, opts, c)?;
        }
        Message::Failure { .. } => {
            got(&msg::label(t));
            return Err(format!("the box would not run \"{}\"", c.command));
        }
        Message::WindowAdjust { add, .. } => {
            got(&format!(
                "{}: Kavya's channel {ours}, add {add}",
                msg::label(t)
            ));
            c.outbound.add(add)?;
            pump(up, log, opts, c)?;
        }
        Message::Data { bytes, .. } => {
            arrived(log, opts, c, 0, &bytes, || {
                got(&format!(
                    "{}: Kavya's channel {ours}, {} bytes of standard output",
                    msg::label(t),
                    bytes.len()
                ))
            })?;
            hold_or_adjust(up, log, opts, c)?;
        }
        Message::ExtendedData { code, bytes, .. } => {
            // RFC 4254 5.2 names one code, 1 (STDERR); conch passes
            // any other the same way, so nothing reaches standard output
            // that the box did not send as CHANNEL_DATA.
            arrived(log, opts, c, 1, &bytes, || {
                got(&format!(
                    "{}: Kavya's channel {ours}, type code {code}, {} bytes \
                     of standard error",
                    msg::label(t),
                    bytes.len()
                ))
            })?;
            hold_or_adjust(up, log, opts, c)?;
        }
        Message::Eof { .. } => {
            got(&format!("{}: Kavya's channel {ours}", msg::label(t)));
            c.eof_received = true;
        }
        Message::Request {
            name,
            want_reply,
            rest,
            ..
        } => {
            let detail = match name.as_str() {
                "exit-status" => {
                    let s = channel::exit_status(&rest)
                        .map_err(|e| e.to_string())?;
                    c.status = Some(s);
                    format!(", status {s}")
                }
                "exit-signal" => {
                    let s = channel::exit_signal(&rest)
                        .map_err(|e| e.to_string())?;
                    c.exit = Some(s.clone());
                    format!(", signal {s}")
                }
                _ => String::new(),
            };
            got(&format!(
                "{}: Kavya's channel {ours}, \"{name}\", want reply {}{detail}",
                msg::label(t),
                yes(want_reply)
            ));
            if want_reply {
                let what = format!(
                    "{}: the box's channel {theirs}",
                    msg::label(msg::CHANNEL_FAILURE)
                );
                send(
                    up,
                    log,
                    &channel::only(msg::CHANNEL_FAILURE, theirs),
                    &what,
                )?;
            }
        }
        Message::Close { .. } => {
            got(&format!("{}: Kavya's channel {ours}", msg::label(t)));
            c.close_received = true;
            if !c.close_sent {
                let what = format!(
                    "{}: the box's channel {theirs}",
                    msg::label(msg::CHANNEL_CLOSE)
                );
                send(
                    up,
                    log,
                    &channel::only(msg::CHANNEL_CLOSE, theirs),
                    &what,
                )?;
                c.close_sent = true;
            }
        }
        Message::Global { .. } => unreachable!("handled above"),
    }
    Ok(())
}

/// Data for standard output (0) or standard error (1): counted against
/// our window, then passed through or kept.
fn arrived(
    log: &Log,
    opts: &Options,
    c: &mut Call,
    which: usize,
    bytes: &[u8],
    print: impl FnOnce(),
) -> Result<(), String> {
    print();
    c.inbound.arrived(bytes.len()).map_err(|e| {
        format!("channel {}: {e}: the box broke RFC 4254 5.2", c.ours)
    })?;
    c.bytes[which] += bytes.len();
    if log.on {
        eprintln!("   window left for the box to fill: {}", c.inbound.left);
    }
    if opts.collect {
        let to = if which == 0 {
            &mut c.stdout
        } else {
            &mut c.stderr
        };
        to.extend_from_slice(bytes);
        return Ok(());
    }
    // Standard output to standard output, standard error to standard
    // error: never mixed.
    let r = if which == 0 {
        let mut o = std::io::stdout().lock();
        o.write_all(bytes).and_then(|_| o.flush())
    } else {
        let mut e = std::io::stderr().lock();
        e.write_all(bytes).and_then(|_| e.flush())
    };
    r.map_err(|e| format!("writing the command's output: {e}"))
}

/// Gives the window back once half of it is used, now or after --slow.
fn hold_or_adjust(
    up: &mut Sender,
    log: &Log,
    opts: &Options,
    c: &mut Call,
) -> Result<(), String> {
    if c.adjust_due.is_some() || c.eof_received {
        return Ok(());
    }
    let Some(add) = c.inbound.adjust() else {
        return Ok(());
    };
    if opts.slow.is_zero() {
        return send_adjust(up, log, c, add);
    }
    if log.on {
        eprintln!(
            "   (Kavya's side is slow: the WINDOW_ADJUST waits {} ms)",
            opts.slow.as_millis()
        );
    }
    c.adjust_due = Some((Instant::now() + opts.slow, add));
    Ok(())
}

fn yes(b: bool) -> &'static str {
    if b { "yes" } else { "no" }
}

/// Several commands: what each channel brought back.
fn report(calls: &[Call]) {
    for c in calls {
        let status = match (&c.status, &c.exit) {
            (Some(s), _) => format!("exit-status {s}"),
            (None, Some(sig)) => format!("exit-signal {sig}"),
            _ => "no exit-status".into(),
        };
        println!(
            "channel {}: \"{}\": {status}, {} bytes of standard output, {} of \
             standard error",
            c.ours, c.command, c.bytes[0], c.bytes[1]
        );
        for (name, b) in [("stdout", &c.stdout), ("stderr", &c.stderr)] {
            let text = String::from_utf8_lossy(b);
            let mut lines = text.lines();
            if let Some(first) = lines.next() {
                let more = lines.count();
                let more = if more > 0 {
                    format!("   (and {more} more lines)")
                } else {
                    String::new()
                };
                println!("  {name}: {first}{more}");
            }
        }
    }
}
