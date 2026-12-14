//! `conch tap`: what Nikhil sees. It sits between a client and a
//! server, copies every byte both ways unchanged, and prints each
//! version line and each packet it can find: its number, time,
//! direction, message type and size on the wire. When the packets stop
//! making sense as plain packets (the two sides have started to
//! scramble them), it counts the rest as sealed bytes.
//!
//! A Rust version of research/probes/sshtap.py. One connection, then it
//! prints the login table and exits.

use crate::{msg, packet};
use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Instant;

/// One row of the login table.
#[derive(Debug, Clone)]
pub struct Row {
    pub ms: u128,
    /// true: client to server (K to L).
    pub from_client: bool,
    pub what: String,
    pub bytes: usize,
}

struct Shared {
    start: Instant,
    rows: Vec<Row>,
    /// Bytes counted in each direction: [K to L, L to K].
    total: [usize; 2],
    /// Sealed bytes, and the time the first one passed.
    sealed: [(usize, Option<u128>); 2],
}

/// Watches one direction and cuts it into rows.
struct Side {
    from_client: bool,
    buf: Vec<u8>,
    version_done: bool,
    sealed: bool,
}

impl Side {
    fn feed(&mut self, data: &[u8], sh: &mut Shared) {
        let d = !self.from_client as usize;
        let ms = sh.start.elapsed().as_millis();
        sh.total[d] += data.len();
        if self.sealed {
            sh.sealed[d].0 += data.len();
            return;
        }
        self.buf.extend_from_slice(data);
        loop {
            if !self.version_done {
                let Some(i) = self.buf.iter().position(|&b| b == b'\n') else {
                    return;
                };
                let line: Vec<u8> = self.buf.drain(..=i).collect();
                let text =
                    String::from_utf8_lossy(&line).trim_end().to_string();
                self.version_done = text.starts_with("SSH-");
                self.row(sh, ms, format!("version line {text}"), line.len());
                continue;
            }
            match packet::parse(&self.buf, 0) {
                Ok(Some((p, used))) => {
                    self.buf.drain(..used);
                    let t = p.msg_type();
                    self.row(sh, ms, msg::label(t), used);
                    // RFC 4253 7.3: after a type 21, everything this
                    // side sends is scrambled with the new keys.
                    if t == 21 {
                        self.seal(sh, ms, d);
                        return;
                    }
                }
                Ok(None) => return,
                Err(_) => {
                    self.seal(sh, ms, d);
                    return;
                }
            }
        }
    }

    fn seal(&mut self, sh: &mut Shared, ms: u128, d: usize) {
        self.sealed = true;
        let rest = std::mem::take(&mut self.buf);
        sh.sealed[d].0 += rest.len();
        if !rest.is_empty() {
            sh.sealed[d].1 = Some(ms);
        }
    }

    fn row(&self, sh: &mut Shared, ms: u128, what: String, bytes: usize) {
        let n = sh.rows.len() + 1;
        let dir = if self.from_client { "K to L" } else { "L to K" };
        println!(
            "Nikhil saw: packet {n}, +{ms} ms, {dir}, {bytes} bytes, {what}"
        );
        sh.rows.push(Row {
            ms,
            from_client: self.from_client,
            what,
            bytes,
        });
    }
}

fn pump(
    mut from: TcpStream,
    mut to: TcpStream,
    mut side: Side,
    sh: Arc<Mutex<Shared>>,
) {
    let mut buf = [0u8; 65536];
    loop {
        let n = match from.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => n,
        };
        {
            let mut s = sh.lock().unwrap();
            let d = !side.from_client as usize;
            if side.sealed && s.sealed[d].1.is_none() {
                s.sealed[d].1 = Some(s.start.elapsed().as_millis());
            }
            side.feed(&buf[..n], &mut s);
        }
        if to.write_all(&buf[..n]).is_err() {
            break;
        }
    }
    let _ = to.shutdown(Shutdown::Write);
}

/// Listens on 127.0.0.1:`listen`, relays one connection to
/// 127.0.0.1:`target`, then prints the login table.
pub fn run(listen: u16, target: u16) -> Result<(), String> {
    let l = TcpListener::bind(("127.0.0.1", listen))
        .map_err(|e| format!("listen on 127.0.0.1:{listen}: {e}"))?;
    println!("tap: 127.0.0.1:{listen} to 127.0.0.1:{target}, one connection");
    let (client, _) = l.accept().map_err(|e| e.to_string())?;
    let server = TcpStream::connect(("127.0.0.1", target))
        .map_err(|e| format!("connect to 127.0.0.1:{target}: {e}"))?;
    let sh = Arc::new(Mutex::new(Shared {
        start: Instant::now(),
        rows: Vec::new(),
        total: [0, 0],
        sealed: [(0, None), (0, None)],
    }));
    let side = |from_client| Side {
        from_client,
        buf: Vec::new(),
        version_done: false,
        sealed: false,
    };
    let clone = |s: &TcpStream| s.try_clone().map_err(|e| e.to_string());
    let (c2, s2) = (clone(&client)?, clone(&server)?);
    let up = {
        let sh = sh.clone();
        thread::spawn(move || pump(client, server, side(true), sh))
    };
    let down = {
        let sh = sh.clone();
        thread::spawn(move || pump(s2, c2, side(false), sh))
    };
    let _ = up.join();
    let _ = down.join();
    let s = sh.lock().unwrap();
    print_table(&s);
    Ok(())
}

fn print_table(s: &Shared) {
    println!();
    println!("The login table");
    println!(" row  time      dir     bytes  what");
    let mut rows = s.rows.clone();
    for (d, (bytes, ms)) in s.sealed.iter().enumerate() {
        if *bytes > 0 {
            rows.push(Row {
                ms: ms.unwrap_or(0),
                from_client: d == 0,
                what: "sealed (packet borders unseen)".into(),
                bytes: *bytes,
            });
        }
    }
    let mut sums = [0usize; 2];
    for (i, r) in rows.iter().enumerate() {
        let dir = if r.from_client { "K to L" } else { "L to K" };
        sums[!r.from_client as usize] += r.bytes;
        println!(
            "{:>4}  +{:<6}  {dir}  {:>5}  {}",
            i + 1,
            format!("{} ms", r.ms),
            r.bytes,
            r.what
        );
    }
    for (d, dir) in ["K to L", "L to K"].iter().enumerate() {
        let ok = if sums[d] == s.total[d] {
            "match"
        } else {
            "DIFFER"
        };
        println!(
            "{dir}: rows add up to {}, the tap counted {}: {ok}",
            sums[d], s.total[d]
        );
    }
}
