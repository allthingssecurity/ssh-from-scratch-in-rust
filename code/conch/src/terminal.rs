//! Chapter 8: `conch exec -t`: a session with a terminal at the box.
//!
//! conch opens one "session" channel and asks the box for a terminal
//! (pty-req, RFC 4254 6.2) with the size of Kavya's window and her
//! terminal's settings, then for the shell or the command. It puts
//! Kavya's own terminal into raw mode, so every key, Ctrl-C included,
//! goes to the box as a byte, and puts it back on every way out. When
//! the window changes size, it tells the box (window-change, 6.7).
//!
//! Learning code: not audited, never for real secrets.

use crate::channel::{self, Inbound, MAX_PACKET, Message, Outbound, WINDOW};
use crate::connect::{Connection, Log, Receiver, Sender};
use crate::msg;
use crate::pty::{self, WinSize};
use crate::term_unix::{self, Raw};
use crate::wire::Writer;
use std::io::{IsTerminal, Read, Write};
use std::sync::mpsc;
use std::time::{Duration, Instant};

pub struct Options {
    /// None: the account's shell (RFC 4254 6.5, "shell").
    pub command: Option<String>,
    /// Dhruv's idea: leave Kavya's own terminal as it is (no raw mode).
    pub cooked: bool,
    /// Ctrl-C as RFC 4254 6.9's "signal" request, not as a byte.
    pub ctrl_c_as_signal: bool,
    /// For the book's test of the way out: panic after this long.
    pub panic_after: Option<Duration>,
}

enum Event {
    Packet {
        seq: u32,
        wire: usize,
        payload: Vec<u8>,
    },
    Lost(String),
    Keys(Vec<u8>),
    KeysEnd,
    Resize,
}

/// What conch knows of the one channel.
struct Call {
    theirs: u32,
    inbound: Inbound,
    outbound: Outbound,
    /// Keys typed while the box's window was full.
    pending: Vec<u8>,
    status: Option<u32>,
    signal: Option<String>,
    close_sent: bool,
}

/// Runs the session; returns the exit code for conch itself.
pub fn run(conn: Connection, opts: &Options) -> Result<u8, String> {
    let Connection {
        log,
        mut up,
        mut down,
        ..
    } = conn;
    if !std::io::stdin().is_terminal() {
        return Err("standard input is not a terminal, and -t needs one; \
                    without -t, conch exec runs a command with no terminal"
            .into());
    }
    if log.on && std::io::stderr().is_terminal() {
        return Err("--log would draw over the screen: send it to a file \
                    (2>conch.log)"
            .into());
    }
    let e = |x: std::io::Error| x.to_string();
    // Kavya's terminal, as it is before conch changes anything.
    let saved = term_unix::get(0).map_err(e)?;
    let term = std::env::var("TERM").unwrap_or_else(|_| "vt100".into());
    let mut size = term_unix::window_size(0).unwrap_or(WinSize::chars(0, 0));
    let modes = term_unix::modes(&saved);
    let encoded = pty::encode_modes(&modes);

    if log.on {
        eprintln!();
        eprintln!("A session with a terminal (RFC 4254 6.2):");
    }
    let open = channel::open(channel::SESSION, 0, WINDOW, MAX_PACKET);
    let what = format!(
        "{}: \"session\", Kavya's channel 0, window {WINDOW}",
        msg::label(msg::CHANNEL_OPEN)
    );
    send(&mut up, &log, &open, &what)?;
    let (theirs, mut outbound) = match answer(&mut up, &mut down, &log)? {
        Message::Confirmation {
            theirs,
            window,
            max_packet,
            ..
        } => (
            theirs,
            Outbound {
                left: window,
                max_packet,
            },
        ),
        m => return Err(format!("the box did not open the channel: {m:?}")),
    };

    // RFC 4254 6.2: the terminal, then 6.5: the shell or the command.
    if log.on {
        eprintln!(
            "   pty-req: TERM {term}, {} × {} characters, {} × {} pixels, \
             {} modes in {} bytes",
            size.cols,
            size.rows,
            size.width_px,
            size.height_px,
            modes.len(),
            encoded.len()
        );
        print_modes(&modes);
    }
    let req = pty::pty_req(theirs, &term, size, &encoded);
    let what = format!(
        "{}: the box's channel {theirs}, \"pty-req\", want reply yes",
        msg::label(msg::CHANNEL_REQUEST)
    );
    send(&mut up, &log, &req, &what)?;
    expect_yes(&mut up, &mut down, &log, &mut outbound, "a terminal")?;
    let (req, what) = match &opts.command {
        None => (pty::shell(theirs), "\"shell\"".to_string()),
        Some(c) => (channel::exec(theirs, c), format!("\"exec\", \"{c}\"")),
    };
    let what = format!(
        "{}: the box's channel {theirs}, {what}, want reply yes",
        msg::label(msg::CHANNEL_REQUEST)
    );
    send(&mut up, &log, &req, &what)?;
    expect_yes(
        &mut up,
        &mut down,
        &log,
        &mut outbound,
        "the shell or the command",
    )?;

    // Kavya's terminal becomes a plain pipe, until `raw` is dropped.
    let raw = if opts.cooked {
        None
    } else {
        Some(Raw::enter(0).map_err(e)?)
    };
    if log.on {
        let now = term_unix::get(0).map_err(e)?;
        eprintln!("   Kavya's terminal: {}", term_unix::describe(&now));
    }

    let (tx, rx) = mpsc::channel();
    let net = tx.clone();
    std::thread::spawn(move || {
        loop {
            let ev = match down.read() {
                Ok(r) => Event::Packet {
                    seq: r.seq,
                    wire: r.packet.wire_len(),
                    payload: r.packet.payload,
                },
                Err(e) => Event::Lost(e),
            };
            let lost = matches!(ev, Event::Lost(_));
            if net.send(ev).is_err() || lost {
                return;
            }
        }
    });
    let keys = tx.clone();
    std::thread::spawn(move || {
        let mut buf = [0u8; 4096];
        let mut inp = std::io::stdin().lock();
        while let Ok(n) = inp.read(&mut buf) {
            if n == 0 || keys.send(Event::Keys(buf[..n].to_vec())).is_err() {
                break;
            }
        }
        let _ = keys.send(Event::KeysEnd);
    });
    let resized = tx.clone();
    term_unix::on_resize(move || {
        let _ = resized.send(Event::Resize);
    })
    .map_err(e)?;
    drop(tx);

    let mut call = Call {
        theirs,
        inbound: Inbound::new(WINDOW),
        outbound,
        pending: Vec::new(),
        status: None,
        signal: None,
        close_sent: false,
    };
    let panic_at = opts.panic_after.map(|d| Instant::now() + d);
    loop {
        let ev = match panic_at {
            Some(t) => {
                if Instant::now() >= t {
                    panic!("--panic-after: a deliberate panic, in raw mode");
                }
                match rx.recv_timeout(t - Instant::now()) {
                    Ok(ev) => ev,
                    Err(mpsc::RecvTimeoutError::Timeout) => continue,
                    Err(_) => return Err("lost every thread".into()),
                }
            }
            None => rx.recv().map_err(|_| "lost every thread")?,
        };
        match ev {
            Event::Keys(b) => keys_typed(&mut up, &log, opts, &mut call, &b)?,
            Event::KeysEnd => {
                let what = format!(
                    "{}: the box's channel {theirs}",
                    msg::label(msg::CHANNEL_EOF)
                );
                send(
                    &mut up,
                    &log,
                    &channel::only(msg::CHANNEL_EOF, theirs),
                    &what,
                )?;
            }
            Event::Resize => {
                // RFC 4254 6.7: tell the box; it answers nothing.
                if let Some(new) = term_unix::window_size(0)
                    && new != size
                {
                    size = new;
                    let what = format!(
                        "{}: the box's channel {theirs}, \"window-change\", \
                         want reply no, {} × {}",
                        msg::label(msg::CHANNEL_REQUEST),
                        size.cols,
                        size.rows
                    );
                    send(
                        &mut up,
                        &log,
                        &pty::window_change(theirs, size),
                        &what,
                    )?;
                }
            }
            Event::Lost(why) => {
                drop(raw);
                return Err(format!(
                    "the connection ended at +{} ms: {why}",
                    log.ms()
                ));
            }
            Event::Packet { seq, wire, payload } => {
                if packet(&mut up, &log, &mut call, seq, wire, &payload)? {
                    break;
                }
            }
        }
    }
    // The terminal back before anything else is printed.
    drop(raw);
    let mut w = Writer::new();
    w.byte(msg::DISCONNECT)
        .uint32(11)
        .string(b"done")
        .string(b"");
    send(&mut up, &log, &w.finish(), "type 1 (DISCONNECT), reason 11")?;
    if log.on {
        eprintln!("conch hangs up at +{} ms.", log.ms());
    }
    Ok(match (call.status, &call.signal) {
        (Some(s), _) => s.min(255) as u8,
        // like a shell: 128 + the signal's number
        (None, Some(name)) => crate::pty_unix::signal_number(name)
            .map_or(255, |n| (128 + n) as u8),
        _ => 255,
    })
}

/// The 49 modes, eight to a line, by RFC 4254 8's names.
fn print_modes(modes: &[pty::Mode]) {
    for row in modes.chunks(8) {
        let words: Vec<String> = row
            .iter()
            .map(|&(op, v)| format!("{} {v}", pty::mode_name(op)))
            .collect();
        eprintln!("     {}", words.join(", "));
    }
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

/// Before the session starts: the box's next message about our channel,
/// passing over what is not about it.
fn answer(
    up: &mut Sender,
    down: &mut Receiver,
    log: &Log,
) -> Result<Message, String> {
    loop {
        let r = down.read()?;
        let (seq, wire) = (r.seq, r.packet.wire_len());
        let t = r.packet.msg_type();
        let got = |what: &str| log.sealed(false, seq, wire, what);
        match Message::decode(&r.packet.payload).map_err(|x| x.to_string())? {
            Some(Message::Global { name, want_reply }) => {
                got(&format!(
                    "{}: \"{name}\": conch does not offer it",
                    msg::label(t)
                ));
                if want_reply {
                    send(
                        up,
                        log,
                        &channel::request_failure(),
                        &msg::label(msg::REQUEST_FAILURE),
                    )?;
                }
            }
            Some(m) => {
                got(&msg::label(t));
                return Ok(m);
            }
            None if t == msg::IGNORE || t == msg::DEBUG => got(&msg::label(t)),
            None => return Err(format!("unexpected {}", msg::label(t))),
        }
    }
}

fn expect_yes(
    up: &mut Sender,
    down: &mut Receiver,
    log: &Log,
    outbound: &mut Outbound,
    what: &str,
) -> Result<(), String> {
    loop {
        match answer(up, down, log)? {
            Message::Success { .. } => return Ok(()),
            Message::Failure { .. } => {
                return Err(format!("the box said no to {what}"));
            }
            // OpenSSH's sshd opens its window once the terminal is set
            Message::WindowAdjust { add, .. } => outbound.add(add)?,
            m => return Err(format!("asked for {what}, got {m:?}")),
        }
    }
}

/// Keys from Kavya's keyboard: each read goes out as CHANNEL_DATA, as
/// far as the box's window allows.
fn keys_typed(
    up: &mut Sender,
    log: &Log,
    opts: &Options,
    call: &mut Call,
    keys: &[u8],
) -> Result<(), String> {
    if !opts.ctrl_c_as_signal {
        call.pending.extend_from_slice(keys);
        return pump(up, log, call);
    }
    // The other way: each Ctrl-C (byte 3) becomes a "signal" request.
    for (i, part) in keys.split(|&b| b == 3).enumerate() {
        if i > 0 {
            let what = format!(
                "{}: the box's channel {}, \"signal\", \"INT\"",
                msg::label(msg::CHANNEL_REQUEST),
                call.theirs
            );
            send(up, log, &pty::signal(call.theirs, "INT"), &what)?;
        }
        call.pending.extend_from_slice(part);
        pump(up, log, call)?;
    }
    Ok(())
}

fn pump(up: &mut Sender, log: &Log, call: &mut Call) -> Result<(), String> {
    while !call.pending.is_empty() {
        let n = call.outbound.room(call.pending.len());
        if n == 0 {
            return Ok(()); // until the box's WINDOW_ADJUST
        }
        let chunk: Vec<u8> = call.pending.drain(..n).collect();
        let shown = if n <= 4 {
            let hex: Vec<String> =
                chunk.iter().map(|b| format!("{b:02x}")).collect();
            format!(": {}", hex.join(" "))
        } else {
            String::new()
        };
        let s = if n == 1 { "" } else { "s" };
        let what = format!(
            "{}: the box's channel {}, {n} byte{s} typed{shown}",
            msg::label(msg::CHANNEL_DATA),
            call.theirs
        );
        send(up, log, &channel::data(call.theirs, &chunk), &what)?;
        call.outbound.sent(n);
    }
    Ok(())
}

/// One packet from the box; true once the channel is closed both ways.
fn packet(
    up: &mut Sender,
    log: &Log,
    call: &mut Call,
    seq: u32,
    wire: usize,
    payload: &[u8],
) -> Result<bool, String> {
    let t = payload.first().copied().unwrap_or(0);
    let got = |what: &str| log.sealed(false, seq, wire, what);
    let theirs = call.theirs;
    let m = match Message::decode(payload)
        .map_err(|x| format!("{}: {x}", msg::label(t)))?
    {
        Some(m) => m,
        None if t == msg::DISCONNECT => {
            got(&msg::label(t));
            let mut r = crate::wire::Reader::new(&payload[1..]);
            let code = r.uint32("reason code").unwrap_or(0);
            let text = r.string("description").unwrap_or(b"");
            let text = String::from_utf8_lossy(text);
            return Err(format!("the box hung up (reason {code}): {text}"));
        }
        None => {
            got(&format!("{}: passed over", msg::label(t)));
            return Ok(false);
        }
    };
    match m {
        Message::Data { bytes, .. } | Message::ExtendedData { bytes, .. } => {
            got(&format!(
                "{}: Kavya's channel 0, {} bytes for the screen",
                msg::label(t),
                bytes.len()
            ));
            call.inbound.arrived(bytes.len())?;
            // A terminal has one screen: standard error arrives mixed in
            // already (the box's pty), and anything sent apart goes to
            // the same place.
            let mut o = std::io::stdout().lock();
            o.write_all(&bytes)
                .and_then(|_| o.flush())
                .map_err(|x| format!("writing to the screen: {x}"))?;
            if let Some(add) = call.inbound.adjust() {
                let what = format!(
                    "{}: the box's channel {theirs}, add {add}",
                    msg::label(msg::CHANNEL_WINDOW_ADJUST)
                );
                send(up, log, &channel::window_adjust(theirs, add), &what)?;
            }
        }
        Message::WindowAdjust { add, .. } => {
            got(&format!("{}: add {add}", msg::label(t)));
            call.outbound.add(add)?;
            pump(up, log, call)?;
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
                        .map_err(|x| x.to_string())?;
                    call.status = Some(s);
                    format!(", status {s}")
                }
                "exit-signal" => {
                    let s = channel::exit_signal(&rest)
                        .map_err(|x| x.to_string())?;
                    call.signal = Some(s.clone());
                    format!(", signal {s}")
                }
                _ => String::new(),
            };
            got(&format!("{}: \"{name}\"{detail}", msg::label(t)));
            if want_reply {
                let what = msg::label(msg::CHANNEL_FAILURE);
                send(
                    up,
                    log,
                    &channel::only(msg::CHANNEL_FAILURE, theirs),
                    &what,
                )?;
            }
        }
        Message::Global { name, want_reply } => {
            got(&format!(
                "{}: \"{name}\": conch does not offer it",
                msg::label(t)
            ));
            if want_reply {
                send(
                    up,
                    log,
                    &channel::request_failure(),
                    &msg::label(msg::REQUEST_FAILURE),
                )?;
            }
        }
        Message::Eof { .. } => got(&msg::label(t)),
        Message::Close { .. } => {
            got(&msg::label(t));
            if !call.close_sent {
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
                call.close_sent = true;
            }
            return Ok(true);
        }
        _ => got(&msg::label(t)),
    }
    Ok(false)
}
