//! Chapter 8: `conch drive`, a person at a terminal, played by a
//! program. It opens a pseudo-terminal, starts a program on it (conch,
//! for the book), types the keys a script names, changes the window's
//! size, and prints the screen when the script says `show`. The book's
//! terminal sessions are recorded with it, so nobody has to sit at the
//! keyboard and every run repeats.
//!
//! The script, one step a line:
//!   expect TEXT        wait until TEXT is on the screen (up to 10 s)
//!   sleep MS           wait MS milliseconds
//!   type TEXT          type TEXT; \r is Enter, \x03 is Ctrl-C, \e is Esc
//!   resize COLSxROWS   drag the window to a new size
//!   show LABEL         print the screen as it is now
//!   signal NAME        send the program a signal (TERM, HUP, INT, KILL)
//!   exit               wait for the program to end (up to 10 s)
//!
//! Learning code: not audited, never for real secrets.

use crate::pty::WinSize;
use crate::pty_unix::{self, Pty};
use crate::screen::Screen;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::fd::AsFd;
use std::os::unix::process::ExitStatusExt;
use std::process::Command;
use std::sync::mpsc;
use std::time::{Duration, Instant};

pub struct Options {
    pub size: WinSize,
    pub term: String,
    pub script: String,
    /// The program's standard error goes to this file (conch's --log).
    pub stderr: Option<String>,
    /// Every byte the program wrote, as it wrote it.
    pub record: Option<String>,
    /// Text to replace in what is printed: a login name, a host name.
    pub masks: Vec<(String, String)>,
    pub program: Vec<String>,
}

const WAIT: Duration = Duration::from_secs(10);

/// Parses "80x24".
pub fn size(s: &str) -> Result<WinSize, String> {
    let (c, r) = s.split_once('x').ok_or(format!("{s}: not COLSxROWS"))?;
    let n =
        |v: &str| v.parse::<u32>().map_err(|_| format!("{s}: not COLSxROWS"));
    Ok(WinSize::chars(n(c)?, n(r)?))
}

/// The escapes of `type`: \r \n \t \e \\ and \xHH.
fn keys(text: &str) -> Result<Vec<u8>, String> {
    let (mut out, b) = (Vec::new(), text.as_bytes());
    let mut i = 0;
    while i < b.len() {
        if b[i] != b'\\' {
            out.push(b[i]);
            i += 1;
            continue;
        }
        let next = b.get(i + 1).copied().ok_or("a \\ at the end")?;
        i += 2;
        out.push(match next {
            b'r' => b'\r',
            b'n' => b'\n',
            b't' => b'\t',
            b'e' => 0x1b,
            b'\\' => b'\\',
            b'x' => {
                let hex = text.get(i..i + 2).ok_or("\\x needs two digits")?;
                i += 2;
                u8::from_str_radix(hex, 16).map_err(|_| "\\x needs hex")?
            }
            _ => return Err(format!("unknown escape \\{}", next as char)),
        });
    }
    Ok(out)
}

struct Run {
    pty: Pty,
    screen: Screen,
    output: mpsc::Receiver<Vec<u8>>,
    record: Vec<u8>,
    masks: Vec<(String, String)>,
}

impl Run {
    fn mask(&self, s: &str) -> String {
        let mut s = s.to_string();
        for (from, to) in &self.masks {
            s = s.replace(from.as_str(), to);
        }
        s
    }

    /// Takes in what the program wrote, until `until` or `done` says so.
    fn pump(
        &mut self,
        until: Instant,
        mut done: impl FnMut(&Screen) -> bool,
    ) -> bool {
        loop {
            if done(&self.screen) {
                return true;
            }
            let left = until.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return false;
            }
            if let Ok(b) = self
                .output
                .recv_timeout(left.min(Duration::from_millis(20)))
            {
                self.screen.feed(&b);
                self.record.extend_from_slice(&b);
            }
        }
    }

    fn show(&self, label: &str) {
        let cols = self.screen.cols;
        println!(
            "screen \"{label}\", {} × {}:",
            self.screen.cols, self.screen.rows
        );
        println!("+{}+", "-".repeat(cols));
        for line in self.screen.lines() {
            let line = self.mask(&line);
            let pad = cols.saturating_sub(line.chars().count());
            println!("|{line}{}|", " ".repeat(pad));
        }
        println!("+{}+", "-".repeat(cols));
    }
}

/// Runs the script; the exit code is 1 if an `expect` was not met.
///
/// On the pty runs a small leader (`conch drive-leader`), which starts
/// the program and stays: it plays the shell of a terminal window. When
/// the program ends, the leader says how on a pipe, and the terminal is
/// still there to be read: macOS takes a terminal away from everyone
/// once the process that leads its session has gone.
pub fn run(opts: &Options) -> Result<u8, String> {
    let e = |x: std::io::Error| x.to_string();
    let pty = Pty::open(opts.size).map_err(e)?;
    let me = std::env::current_exe().map_err(e)?;
    let mut cmd = Command::new(me);
    cmd.arg("drive-leader");
    if let Some(f) = &opts.stderr {
        cmd.args(["--stderr", f]);
    }
    cmd.arg("--").args(&opts.program).env("TERM", &opts.term);
    let mut leader = pty.spawn(&mut cmd).map_err(e)?;
    let report = leader.stderr.take().ok_or("no pipe from the leader")?;
    let (tx, said) = mpsc::channel();
    std::thread::spawn(move || {
        for line in BufReader::new(report).lines().map_while(Result::ok) {
            if tx.send(line).is_err() {
                break;
            }
        }
    });
    let pid: u32 = match said.recv_timeout(WAIT) {
        Ok(l) => l
            .strip_prefix("pid ")
            .and_then(|p| p.parse().ok())
            .ok_or(format!("the leader said {l}"))?,
        Err(_) => return Err("the leader did not start the program".into()),
    };
    let (tx, output) = mpsc::channel();
    let mut from = pty.ours.try_clone().map_err(e)?;
    std::thread::spawn(move || {
        let mut buf = [0u8; 4096];
        while let Ok(n) = from.read(&mut buf) {
            if n == 0 || tx.send(buf[..n].to_vec()).is_err() {
                break;
            }
        }
    });
    let mut r = Run {
        pty,
        screen: Screen::new(opts.size.cols as usize, opts.size.rows as usize),
        output,
        record: Vec::new(),
        masks: opts.masks.clone(),
    };
    println!(
        "{}",
        r.mask(&format!(
            "drive: {} in a {} × {} terminal, TERM={}",
            opts.program.join(" "),
            opts.size.cols,
            opts.size.rows,
            opts.term
        ))
    );
    let mut failed = false;
    let mut ended: Option<String> = None;
    for (n, line) in opts.script.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (step, arg) = line.split_once(' ').unwrap_or((line, ""));
        let bad = |why: String| format!("script line {}: {why}", n + 1);
        match step {
            "expect" => {
                let until = Instant::now() + WAIT;
                let seen = r
                    .pump(until, |s| s.lines().iter().any(|l| l.contains(arg)));
                if !seen {
                    println!(
                        "> expect \"{arg}\": not on the screen after 10 s"
                    );
                    failed = true;
                }
            }
            "sleep" => {
                let ms = arg.parse().map_err(|_| bad("sleep MS".into()))?;
                r.pump(Instant::now() + Duration::from_millis(ms), |_| false);
            }
            "type" => {
                let k = keys(arg).map_err(bad)?;
                let hex: Vec<String> =
                    k.iter().map(|b| format!("{b:02x}")).collect();
                let s = if k.len() == 1 { "" } else { "s" };
                println!(
                    "> type \"{arg}\" ({} byte{s}: {})",
                    k.len(),
                    hex.join(" ")
                );
                r.pty.ours.write_all(&k).map_err(e)?;
            }
            "resize" => {
                let new = size(arg).map_err(bad)?;
                println!("> resize to {} × {}", new.cols, new.rows);
                r.pty.resize(new).map_err(e)?;
                r.screen.resize(new.cols as usize, new.rows as usize);
            }
            "show" => {
                // what is already on its way is drawn first
                r.pump(Instant::now() + Duration::from_millis(100), |_| false);
                r.show(arg);
            }
            "signal" => {
                let sig = pty_unix::signal_number(arg)
                    .ok_or(bad(format!("signal {arg}?")))?;
                println!("> signal {arg} to the program");
                pty_unix::kill(pid, sig).map_err(e)?;
            }
            "exit" => {
                let until = Instant::now() + WAIT;
                while Instant::now() < until && ended.is_none() {
                    ended = said.try_recv().ok();
                    r.pump(Instant::now() + Duration::from_millis(20), |_| {
                        false
                    });
                }
            }
            _ => return Err(bad(format!("unknown step {step}"))),
        }
    }
    let ended = match ended.or_else(|| said.try_recv().ok()) {
        Some(how) => how,
        None => {
            failed = true;
            let _ = pty_unix::kill(
                pid,
                pty_unix::signal_number("KILL").unwrap_or(9),
            );
            "still running: drive stopped it with KILL".into()
        }
    };
    println!("the program ended: {ended}");
    let t = r.pty.settings().map_err(e)?;
    println!("the terminal after it: {}", crate::term_unix::describe(&t));
    let _ = leader.kill();
    let _ = leader.wait();
    if r.screen.skipped > 0 {
        println!(
            "({} escape sequences were not drawn by drive's screen)",
            r.screen.skipped
        );
    }
    if let Some(f) = &opts.record {
        std::fs::write(f, &r.record).map_err(|x| format!("{f}: {x}"))?;
    }
    Ok(if failed { 1 } else { 0 })
}

/// `conch drive-leader`: on the pty, start the program (in the same
/// process group, so Ctrl-C and SIGWINCH from the pty reach it), tell
/// drive its pid and, at the end, how it ended, on standard error (a
/// pipe to drive); then stay, so the terminal stays.
pub fn leader(stderr: Option<&str>, program: &[String]) -> Result<(), String> {
    let (prog, args) = program.split_first().ok_or("no program")?;
    let mut cmd = Command::new(prog);
    cmd.args(args);
    match stderr {
        Some(f) => {
            let file =
                std::fs::File::create(f).map_err(|x| format!("{f}: {x}"))?;
            cmd.stderr(file);
        }
        // the program's standard error to the terminal, like stdout
        None => {
            let out = std::io::stdout().as_fd().try_clone_to_owned();
            cmd.stderr(out.map_err(|x| x.to_string())?);
        }
    }
    let mut child = cmd.spawn().map_err(|x| format!("{prog}: {x}"))?;
    // Ctrl-C on the pty is for the program, not for the leader.
    pty_unix::ignore_interrupts();
    eprintln!("pid {}", child.id());
    let status = child.wait().map_err(|x| x.to_string())?;
    let how = match (status.code(), status.signal()) {
        (Some(c), _) => format!("exit status {c}"),
        (_, Some(sig)) => {
            format!("killed by signal {}", pty_unix::signal_name(sig))
        }
        _ => "ended".into(),
    };
    eprintln!("{how}");
    std::thread::sleep(Duration::from_secs(60));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn drive_keys() {
        assert_eq!(keys("q"), Ok(vec![b'q']));
        assert_eq!(keys(":q\\r"), Ok(b":q\r".to_vec()));
        assert_eq!(keys("\\x03\\e"), Ok(vec![3, 0x1b]));
        assert!(keys("\\x0").is_err());
        assert_eq!(size("64x16"), Ok(WinSize::chars(64, 16)));
    }
}
