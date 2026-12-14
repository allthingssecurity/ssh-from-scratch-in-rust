//! `conch tap`: what Nikhil sees. It sits between a client and a
//! server, copies every byte both ways unchanged, and prints each
//! version line and each packet it can find: its number, time,
//! direction, message type and size on the wire. When the packets stop
//! making sense as plain packets (the two sides have started to
//! scramble them), it counts the rest as sealed bytes.
//!
//! A Rust version of research/probes/sshtap.py. One connection, then it
//! prints the login table and exits.
//!
//! Chapter 5: it prints the sealed bytes as they pass, which is all
//! Nikhil has of them, and with `--flip N` it changes the lowest bit of
//! the Nth sealed byte from Kavya's side: Nikhil testing the seal.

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
    /// Chapter 5: every byte that passed, both ways, as Nikhil keeps it.
    capture: Option<std::fs::File>,
}

/// Watches one direction and cuts it into rows.
struct Side {
    from_client: bool,
    buf: Vec<u8>,
    version_done: bool,
    sealed: bool,
    /// How many bytes were left over in `buf` when sealing began.
    rest_at_seal: usize,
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
        self.rest_at_seal = rest.len();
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
    flip: Option<usize>,
) {
    let mut buf = [0u8; 65536];
    let mut sealed_seen = 0;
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
            let was_sealed = side.sealed;
            side.feed(&buf[..n], &mut s);
            // Chapter 5: the sealed bytes in this read, if any.
            let start = if was_sealed {
                Some(0)
            } else if side.sealed {
                Some(n - side.rest_at_seal.min(n))
            } else {
                None
            };
            if let Some(i) = start.filter(|&i| i < n) {
                let ms = s.start.elapsed().as_millis();
                let chunk = &mut buf[i..n];
                let hit = flip.filter(|_| side.from_client).filter(|f| {
                    (sealed_seen..sealed_seen + chunk.len()).contains(f)
                });
                if let Some(f) = hit {
                    let b = &mut chunk[f - sealed_seen];
                    let old = *b;
                    *b ^= 1;
                    println!(
                        "Nikhil changed: sealed byte {f} from K, {old:02x} to {:02x}",
                        *b
                    );
                }
                sealed_seen += chunk.len();
                print_sealed(ms, side.from_client, chunk);
            }
            if let Some(f) = s.capture.as_mut() {
                let _ = f.write_all(&buf[..n]);
            }
        }
        if to.write_all(&buf[..n]).is_err() {
            break;
        }
    }
    let _ = to.shutdown(Shutdown::Write);
}

/// What Nikhil has of a sealed read: its time, its size, its bytes.
fn print_sealed(ms: u128, from_client: bool, chunk: &[u8]) {
    let dir = if from_client { "K to L" } else { "L to K" };
    println!(
        "Nikhil saw: +{ms} ms, {dir}, {} sealed bytes in one read:",
        chunk.len()
    );
    for line in chunk.chunks(16).take(4) {
        println!("    {}", crate::wire::hex(line));
    }
    if chunk.len() > 64 {
        println!("    ... ({} more)", chunk.len() - 64);
    }
}

/// Listens on 127.0.0.1:`listen`, relays one connection to
/// 127.0.0.1:`target`, then prints the login table. `flip`: change the
/// lowest bit of that sealed byte from the client; `capture`: keep
/// every byte that passed in this file (chapter 5).
pub fn run(
    listen: u16,
    target: u16,
    flip: Option<usize>,
    capture: Option<&str>,
) -> Result<(), String> {
    let capture = match capture {
        None => None,
        Some(p) => {
            Some(std::fs::File::create(p).map_err(|e| format!("{p}: {e}"))?)
        }
    };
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
        capture,
    }));
    let side = |from_client| Side {
        from_client,
        buf: Vec::new(),
        version_done: false,
        sealed: false,
        rest_at_seal: 0,
    };
    let clone = |s: &TcpStream| s.try_clone().map_err(|e| e.to_string());
    let (c2, s2) = (clone(&client)?, clone(&server)?);
    let up = {
        let sh = sh.clone();
        thread::spawn(move || pump(client, server, side(true), sh, flip))
    };
    let down = {
        let sh = sh.clone();
        thread::spawn(move || pump(s2, c2, side(false), sh, None))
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
