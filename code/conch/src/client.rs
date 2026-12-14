//! `conch client`: Kavya's side. In chapter 2 it trades version lines,
//! reads the server's KEXINIT and prints its menus, sends conch's own,
//! and prints the names both sides agree on. Then it listens for a few
//! seconds, to see what the server sends next.

use crate::kexinit::{self, KexInit};
use crate::packet::{self, PacketError};
use crate::random::Random;
use crate::{msg, version};
use std::io::{BufReader, Write};
use std::net::TcpStream;
use std::time::{Duration, Instant};

pub struct Options {
    pub addr: String,
    /// Print every packet, and what Nikhil saw of it.
    pub log: bool,
    /// How long to listen after our KEXINIT.
    pub wait: Duration,
    /// Dhruv's idea: send our KEXINIT with no padding at all.
    pub no_padding: bool,
}

struct Log {
    on: bool,
    start: Instant,
    me: String,
    peer: String,
}

impl Log {
    fn ms(&self) -> u128 {
        self.start.elapsed().as_millis()
    }

    /// One packet (or version line), and what Nikhil saw of it.
    fn line(&self, sent: bool, what: &str, bytes: usize, detail: &str) {
        if !self.on {
            return;
        }
        let (arrow, from, to) = if sent {
            ("->", &self.me, &self.peer)
        } else {
            ("<-", &self.peer, &self.me)
        };
        println!("{arrow} {what}, {bytes} bytes{detail}");
        println!(
            "   Nikhil saw: {from} to {to}, {bytes} bytes, {what}, at +{} ms",
            self.ms()
        );
    }
}

pub fn run(opts: &Options) -> Result<(), String> {
    let mut rng = Random::from_env().map_err(|e| e.to_string())?;
    let stream = TcpStream::connect(&opts.addr)
        .map_err(|e| format!("connect to {}: {e}", opts.addr))?;
    let log = Log {
        on: opts.log,
        start: Instant::now(),
        me: addr(stream.local_addr()),
        peer: addr(stream.peer_addr()),
    };
    let mut out = stream.try_clone().map_err(|e| e.to_string())?;
    let mut inp = BufReader::new(stream);
    let source = if rng.is_seeded() {
        "CONCH_SEED"
    } else {
        "the OS"
    };
    println!(
        "conch {} client: {} to {} (random bytes from {source})",
        env!("CARGO_PKG_VERSION"),
        log.me,
        log.peer
    );

    // The version lines (chapter 1).
    let n = version::send(&mut out).map_err(|e| e.to_string())?;
    log.line(true, &format!("version line {}", version::line()), n, "");
    let (theirs, n) = version::read(&mut inp).map_err(|e| e.to_string())?;
    log.line(false, &format!("version line {theirs}"), n, "");

    // The server's KEXINIT: the first packet. No MAC yet (0 bytes).
    let p = packet::read(&mut inp, 0).map_err(|e| e.to_string())?;
    log.line(false, &msg::label(p.msg_type()), p.wire_len(), &sizes(&p));
    let server = KexInit::decode(&p.payload).map_err(|e| e.to_string())?;
    println!();
    println!(
        "The server's KEXINIT: {} bytes on the wire, payload {}",
        p.wire_len(),
        p.payload.len()
    );
    print_menus(&server);

    // Our KEXINIT.
    let mut cookie = [0u8; 16];
    rng.fill(&mut cookie).map_err(|e| e.to_string())?;
    let ours = KexInit::conch(cookie);
    let payload = ours.encode();
    let wire = if opts.no_padding {
        packet::frame(&payload, &[])
    } else {
        packet::build(&payload, &mut rng).map_err(|e| e.to_string())?
    };
    println!();
    println!(
        "conch's KEXINIT: {} bytes on the wire, payload {}",
        wire.len(),
        payload.len()
    );
    print_menus(&ours);
    out.write_all(&wire).map_err(|e| e.to_string())?;
    if log.on {
        println!();
    }
    let detail = format!(
        " (length {}, padding {}, payload {}, MAC 0)",
        wire.len() - 4,
        wire[4],
        payload.len()
    );
    log.line(true, &msg::label(msg::KEXINIT), wire.len(), &detail);

    // What both sides can now work out, each on its own.
    println!();
    match kexinit::negotiate(&ours, &server) {
        Ok(a) => {
            println!(
                "Agreed (the first name on conch's list that the server has):"
            );
            println!("  key exchange   {}", a.kex);
            println!("  host key       {}", a.host_key);
            println!("  cipher         {}, both ways", both(&a.cipher));
            match &a.mac {
                [None, None] => println!(
                    "  MAC            none chosen: the cipher checks its own packets"
                ),
                [c, s] => println!(
                    "  MAC            {}, {}",
                    c.as_deref().unwrap_or("-"),
                    s.as_deref().unwrap_or("-")
                ),
            }
            println!("  compression    {}, both ways", both(&a.compression));
        }
        Err(e) => println!("No agreement: {e}"),
    }

    // Listen: does the server answer?
    println!();
    let waited = Instant::now();
    inp.get_ref()
        .set_read_timeout(Some(opts.wait))
        .map_err(|e| e.to_string())?;
    match packet::read(&mut inp, 0) {
        Ok(p) => {
            log.line(
                false,
                &msg::label(p.msg_type()),
                p.wire_len(),
                &sizes(&p),
            );
            println!("The server sent {}.", msg::label(p.msg_type()));
            Ok(())
        }
        Err(PacketError::Io(e))
            if matches!(
                e.kind(),
                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
            ) =>
        {
            println!(
                "In {} ms the server sent nothing more. conch hangs up.",
                waited.elapsed().as_millis()
            );
            Ok(())
        }
        Err(PacketError::Closed { got }) => Err(format!(
            "the server closed the connection {} ms after our KEXINIT, \
             sending {got} bytes",
            waited.elapsed().as_millis()
        )),
        Err(e) => Err(e.to_string()),
    }
}

fn addr(a: std::io::Result<std::net::SocketAddr>) -> String {
    a.map(|a| a.to_string()).unwrap_or_else(|_| "?".into())
}

fn sizes(p: &packet::Packet) -> String {
    format!(
        " (length {}, padding {}, payload {}, MAC {})",
        p.packet_length,
        p.padding_length,
        p.payload.len(),
        p.mac.len()
    )
}

fn both(v: &[String; 2]) -> String {
    if v[0] == v[1] {
        v[0].clone()
    } else {
        format!("{} / {}", v[0], v[1])
    }
}

/// The ten menus, each list wrapped to fit 80 columns.
fn print_menus(k: &KexInit) {
    println!("  cookie         {}", crate::wire::hex(&k.cookie));
    for (i, list) in k.menus.iter().enumerate() {
        let label = kexinit::MENUS[i];
        if list.is_empty() {
            println!("  {label}: (empty)");
            continue;
        }
        let s = if list.len() == 1 { "" } else { "s" };
        println!("  {label}: {} name{s}", list.len());
        let mut line = String::from("   ");
        for (j, name) in list.iter().enumerate() {
            let piece = if j + 1 < list.len() {
                format!(" {name},")
            } else {
                format!(" {name}")
            };
            if line.len() + piece.len() > 78 {
                println!("{line}");
                line = String::from("   ");
            }
            line.push_str(&piece);
        }
        println!("{line}");
    }
    println!(
        "  first_kex_packet_follows {}, reserved {}",
        k.first_kex_packet_follows as u8, k.reserved
    );
}
