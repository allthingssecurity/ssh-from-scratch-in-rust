//! Chapter 11: `conch lag`, a relay that holds every byte for a fixed
//! time before passing it on, both ways. It stands in for distance:
//! the Mac's own connections answer in microseconds, the line to a
//! village box in tens of milliseconds. It adds delay only: it does not
//! slow the bytes down or lose any.
//!
//! Learning code: not audited, never for real secrets.

use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

/// Listens on 127.0.0.1:`listen`; each connection is passed to
/// 127.0.0.1:`target`, every chunk held `ms` milliseconds each way.
/// Stops after `calls` connections, if given.
pub fn run(
    listen: u16,
    target: u16,
    ms: u64,
    calls: Option<usize>,
) -> Result<(), String> {
    let l = TcpListener::bind(("127.0.0.1", listen))
        .map_err(|e| format!("127.0.0.1:{listen}: {e}"))?;
    eprintln!(
        "conch lag: 127.0.0.1:{listen} to 127.0.0.1:{target}, every byte \
         held {ms} ms each way"
    );
    let delay = Duration::from_millis(ms);
    let mut threads = Vec::new();
    for (i, c) in l.incoming().enumerate() {
        let c = c.map_err(|e| e.to_string())?;
        let s = TcpStream::connect(("127.0.0.1", target))
            .map_err(|e| format!("127.0.0.1:{target}: {e}"))?;
        let _ = c.set_nodelay(true);
        let _ = s.set_nodelay(true);
        let (c2, s2) = (
            c.try_clone().map_err(|e| e.to_string())?,
            s.try_clone().map_err(|e| e.to_string())?,
        );
        threads.push(one_way(c, s2, delay));
        threads.push(one_way(s, c2, delay));
        if calls.is_some_and(|n| i + 1 >= n) {
            break;
        }
    }
    for t in threads {
        for h in t {
            let _ = h.join();
        }
    }
    Ok(())
}

/// Two threads for one direction: one reads and stamps each chunk,
/// the other writes it when its time has come.
fn one_way(
    mut from: TcpStream,
    mut to: TcpStream,
    delay: Duration,
) -> Vec<thread::JoinHandle<()>> {
    let (tx, rx) = mpsc::channel::<(Instant, Vec<u8>)>();
    let reader = thread::spawn(move || {
        let mut buf = vec![0u8; 64 * 1024];
        while let Ok(n) = from.read(&mut buf) {
            if n == 0 || tx.send((Instant::now(), buf[..n].to_vec())).is_err() {
                break;
            }
        }
    });
    let writer = thread::spawn(move || {
        while let Ok((at, bytes)) = rx.recv() {
            let due = at + delay;
            let now = Instant::now();
            if due > now {
                thread::sleep(due - now);
            }
            if to.write_all(&bytes).is_err() {
                break;
            }
        }
        let _ = to.shutdown(Shutdown::Write);
    });
    vec![reader, writer]
}
