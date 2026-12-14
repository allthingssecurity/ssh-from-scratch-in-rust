//! Chapter 1: a remote shell with no lock, the way telnet and rsh worked.
//!
//! Three programs, each its own process, all on 127.0.0.1:
//!
//! - `serve` is the Sanwer box. It greets the caller, asks for a name and
//!   a password, runs one command with `sh -c` in its folder, sends back
//!   what the command printed, and hangs up.
//! - `run` is Kavya's side. It answers the two questions, sends one
//!   command and prints what comes back.
//! - `tap` is Nikhil's shop. It passes the bytes on, both ways, and prints
//!   every piece as it went by. With `--change` it also edits them.
//!
//! Every byte crosses TCP exactly as it was typed: the name, the password,
//! the command and the ledger. Learning code: never for real secrets.

use std::io::{self, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::path::Path;
use std::process::Command;
use std::thread;
use std::time::{Duration, Instant};

/// What the box says first: who it is, then the question.
pub const GREETING: &str = "Sanwer collection centre\nlogin: ";
/// The second question.
pub const ASK_PASSWORD: &str = "password: ";
/// "Logged in; send your command."
pub const PROMPT: &str = "$ ";
/// A wrong name or password; the box hangs up after it.
pub const REFUSED: &str = "login incorrect\n";

/// The parties never listen beyond this machine (WRITERS.md, The lab).
pub const HOST: &str = "127.0.0.1";

/// The longest line the box reads; a longer one ends the call.
const MAX_LINE: usize = 1024;
/// How long either side waits for the other before giving up.
const WAIT: Duration = Duration::from_secs(10);

/// The one account the box knows.
pub struct Account {
    pub user: String,
    pub password: String,
}

/// The Sanwer box: answers calls one after another, for ever, or until
/// `calls` calls have been answered.
pub fn serve(
    listener: &TcpListener,
    dir: &Path,
    account: &Account,
    calls: Option<usize>,
) -> io::Result<()> {
    for (n, stream) in listener.incoming().enumerate() {
        let stream = stream?;
        let from = stream.peer_addr()?;
        let line = match answer(stream, dir, account) {
            Ok(what) => what,
            Err(e) => format!("call ended early: {e}"),
        };
        println!("plain: call from {from}: {line}");
        if calls.is_some_and(|max| n + 1 >= max) {
            break;
        }
    }
    Ok(())
}

/// One call: two questions, one command, its output, hang up.
fn answer(
    mut s: TcpStream,
    dir: &Path,
    account: &Account,
) -> io::Result<String> {
    s.set_read_timeout(Some(WAIT))?;
    s.write_all(GREETING.as_bytes())?;
    let user = read_line(&mut s)?;
    s.write_all(ASK_PASSWORD.as_bytes())?;
    let password = read_line(&mut s)?;
    if user != account.user || password != account.password {
        s.write_all(REFUSED.as_bytes())?;
        return Ok(format!("login incorrect for {user:?}"));
    }
    s.write_all(PROMPT.as_bytes())?;
    let command = read_line(&mut s)?;
    // The command runs as whoever started the box, in its folder.
    let out = Command::new("sh")
        .arg("-c")
        .arg(&command)
        .current_dir(dir)
        .output()?;
    let mut reply = out.stdout;
    reply.extend_from_slice(&out.stderr);
    s.write_all(&reply)?;
    s.shutdown(Shutdown::Both)?;
    Ok(format!(
        "{user} logged in, ran `{command}`, sent {} bytes",
        reply.len()
    ))
}

/// Reads up to a newline, one byte at a time; returns the line without it.
fn read_line(s: &mut TcpStream) -> io::Result<String> {
    let mut line = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        if s.read(&mut byte)? == 0 {
            return Err(io::Error::other("the caller hung up"));
        }
        if byte[0] == b'\n' {
            break;
        }
        line.push(byte[0]);
        if line.len() > MAX_LINE {
            return Err(io::Error::other("a line longer than 1024 bytes"));
        }
    }
    String::from_utf8(line).map_err(|_| io::Error::other("a line not in UTF-8"))
}

/// Kavya's side: log in, send one command, return what the box sent back.
pub fn run(
    to: SocketAddr,
    user: &str,
    password: &str,
    command: &str,
) -> io::Result<Vec<u8>> {
    let mut s = TcpStream::connect(to)?;
    s.set_read_timeout(Some(WAIT))?;
    wait_for(&mut s, &["login: "])?;
    s.write_all(format!("{user}\n").as_bytes())?;
    wait_for(&mut s, &[ASK_PASSWORD])?;
    s.write_all(format!("{password}\n").as_bytes())?;
    if wait_for(&mut s, &[PROMPT, REFUSED])? == REFUSED {
        return Err(io::Error::other("the box said: login incorrect"));
    }
    s.write_all(format!("{command}\n").as_bytes())?;
    let mut out = Vec::new();
    s.read_to_end(&mut out)?;
    Ok(out)
}

/// Reads until what arrived ends with one of `ends`; returns that one.
fn wait_for<'a>(s: &mut TcpStream, ends: &[&'a str]) -> io::Result<&'a str> {
    let mut got = Vec::new();
    let mut buf = [0u8; 512];
    loop {
        let n = s.read(&mut buf)?;
        if n == 0 {
            return Err(io::Error::other("the box hung up"));
        }
        got.extend_from_slice(&buf[..n]);
        if let Some(end) = ends.iter().find(|e| got.ends_with(e.as_bytes())) {
            return Ok(end);
        }
        if got.len() > MAX_LINE {
            return Err(io::Error::other("the box sent something unexpected"));
        }
    }
}

/// Nikhil's shop: every call to `listener` is passed on to `to`, and each
/// piece of it is printed as it goes by. `changes` are (old, new) pairs
/// replaced in what the box sends back.
pub fn tap(
    listener: &TcpListener,
    to: SocketAddr,
    changes: &[(Vec<u8>, Vec<u8>)],
    calls: Option<usize>,
) -> io::Result<()> {
    for (n, caller) in listener.incoming().enumerate() {
        let caller = caller?;
        let box_side = TcpStream::connect(to)?;
        say(&format!(
            "Nikhil saw: a call from {} to {}, passed on to {}\n",
            caller.peer_addr()?,
            caller.local_addr()?,
            to
        ));
        let start = Instant::now();
        let (k_in, l_out) = (caller.try_clone()?, box_side.try_clone()?);
        let k_to_l =
            thread::spawn(move || pass(k_in, l_out, "K to L", &[], start));
        let l_to_k = pass(box_side, caller, "L to K", changes, start);
        let k_to_l = k_to_l.join().unwrap_or((0, 0));
        say(&format!(
            "Nikhil saw: the call ended after {:.1} ms: K to L {} bytes \
             in {} pieces, L to K {} bytes in {} pieces\n",
            ms(start),
            k_to_l.0,
            k_to_l.1,
            l_to_k.0,
            l_to_k.1
        ));
        if calls.is_some_and(|max| n + 1 >= max) {
            break;
        }
    }
    Ok(())
}

/// Copies one direction until it ends; returns (bytes, pieces) passed on.
fn pass(
    mut from: TcpStream,
    mut to: TcpStream,
    dir: &str,
    changes: &[(Vec<u8>, Vec<u8>)],
    start: Instant,
) -> (usize, usize) {
    let (mut bytes, mut pieces) = (0, 0);
    let mut buf = vec![0u8; 65536];
    while let Ok(n) = from.read(&mut buf) {
        if n == 0 {
            break;
        }
        // A pattern split across two pieces is not changed: fine for a
        // lab, where every piece the box sends is one write.
        let mut piece = buf[..n].to_vec();
        for (old, new) in changes {
            if let Some(changed) = replace(&piece, old, new) {
                say(&format!(
                    "Nikhil changed: {} to {}\n",
                    show(old).trim_end(),
                    show(new).trim_end()
                ));
                piece = changed;
            }
        }
        let t = ms(start);
        say(&format!(
            "Nikhil saw: {dir}, {} bytes, at {t:.1} ms\n{}",
            piece.len(),
            indent(&show(&piece))
        ));
        if to.write_all(&piece).is_err() {
            break;
        }
        bytes += piece.len();
        pieces += 1;
    }
    let _ = to.shutdown(Shutdown::Write);
    (bytes, pieces)
}

/// Every `old` in `piece` replaced by `new`, or None if there was none.
pub fn replace(piece: &[u8], old: &[u8], new: &[u8]) -> Option<Vec<u8>> {
    if old.is_empty() {
        return None;
    }
    let (mut out, mut i, mut found) = (Vec::new(), 0, false);
    while i < piece.len() {
        if piece[i..].starts_with(old) {
            out.extend_from_slice(new);
            i += old.len();
            found = true;
        } else {
            out.push(piece[i]);
            i += 1;
        }
    }
    found.then_some(out)
}

/// Bytes as Nikhil reads them: letters as they are, a newline as `\n`
/// followed by a line break, any other byte as `\xNN`.
pub fn show(bytes: &[u8]) -> String {
    let mut s = String::new();
    for &b in bytes {
        match b {
            b'\n' => s.push_str("\\n\n"),
            b'\r' => s.push_str("\\r"),
            b'\t' => s.push_str("\\t"),
            0x20..=0x7e => s.push(b as char),
            _ => s.push_str(&format!("\\x{b:02x}")),
        }
    }
    s
}

fn indent(text: &str) -> String {
    let mut out = String::new();
    for line in text.lines() {
        out.push_str("    ");
        out.push_str(line);
        out.push('\n');
    }
    out
}

fn ms(start: Instant) -> f64 {
    start.elapsed().as_secs_f64() * 1000.0
}

/// One block of output at a time: one `print!` holds the lock on stdout
/// for the whole block, so the two directions never interleave.
fn say(text: &str) {
    print!("{text}");
    let _ = io::stdout().flush();
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kavya() -> Account {
        Account {
            user: "kavya".into(),
            password: "doodh-2026".into(),
        }
    }

    /// A box on a free port, answering one call in a thread.
    fn one_call_box() -> SocketAddr {
        let l = TcpListener::bind((HOST, 0)).unwrap();
        let at = l.local_addr().unwrap();
        let dir = std::env::temp_dir();
        thread::spawn(move || serve(&l, &dir, &kavya(), Some(1)));
        at
    }

    #[test]
    fn the_right_password_runs_the_command() {
        let at = one_call_box();
        let out = run(at, "kavya", "doodh-2026", "echo ledger").unwrap();
        assert_eq!(out, b"ledger\n");
    }

    #[test]
    fn a_wrong_password_is_refused() {
        let at = one_call_box();
        let err = run(at, "kavya", "doodh-2025", "echo ledger").unwrap_err();
        assert!(err.to_string().contains("login incorrect"));
    }

    #[test]
    fn the_tap_passes_and_changes_bytes() {
        let at = one_call_box();
        let l = TcpListener::bind((HOST, 0)).unwrap();
        let tap_at = l.local_addr().unwrap();
        let change = vec![(b"387.63".to_vec(), b"187.63".to_vec())];
        thread::spawn(move || tap(&l, at, &change, Some(1)));
        let cmd = "echo 1,Ramkali,387.63";
        let out = run(tap_at, "kavya", "doodh-2026", cmd).unwrap();
        assert_eq!(out, b"1,Ramkali,187.63\n");
    }

    #[test]
    fn the_greeting_and_questions_have_their_sizes() {
        // 25 + 7, 10, 2 and 16 bytes: the sizes chapter 1 counts by hand.
        assert_eq!(GREETING.len(), 32);
        assert_eq!(ASK_PASSWORD.len(), 10);
        assert_eq!(PROMPT.len(), 2);
        assert_eq!(REFUSED.len(), 16);
    }

    #[test]
    fn nikhil_reads_newlines_and_odd_bytes() {
        assert_eq!(show(b"kavya\n"), "kavya\\n\n");
        assert_eq!(show(b"\r\x00"), "\\r\\x00");
        assert_eq!(replace(b"a1a", b"a", b"bb").unwrap(), b"bb1bb");
        assert_eq!(replace(b"abc", b"x", b"y"), None);
    }
}
