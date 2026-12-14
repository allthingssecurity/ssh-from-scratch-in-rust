//! Chapter 8: a pseudo-terminal of our own (openpty), and a program
//! started on it as if a person sat at it. `conch drive` uses this to
//! record conch's terminal sessions for the book without a person.
//!
//! Calls into the C library, inside `unsafe` blocks; each block says
//! why it is sound (`// SAFETY:`).
//!
//! Learning code: not audited, never for real secrets.
#![allow(unsafe_code)]

use crate::pty::WinSize;
use std::fs::File;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, Stdio};

/// The two ends: the program's end (it reads keys from it and writes
/// its screen to it, as to a terminal) and ours, where the keyboard and
/// the screen would be.
pub struct Pty {
    /// Our end: what we write here, the program reads as typed keys;
    /// what the program writes, we read here.
    pub ours: File,
    /// The program's end. We keep a copy open to read its settings
    /// after the program has gone.
    theirs: File,
}

fn winsize(s: WinSize) -> libc::winsize {
    libc::winsize {
        ws_col: s.cols as u16,
        ws_row: s.rows as u16,
        ws_xpixel: s.width_px as u16,
        ws_ypixel: s.height_px as u16,
    }
}

impl Pty {
    /// A new pseudo-terminal pair, with this window size and the
    /// operating system's usual settings (echo on, line editing on).
    pub fn open(size: WinSize) -> io::Result<Pty> {
        let (mut ours, mut theirs) = (-1, -1);
        let mut ws = winsize(size);
        // SAFETY: openpty writes two descriptors into the two ints; the
        // name and the settings may be null; ws lives across the call.
        // A raw pointer: macOS's openpty takes the size as *mut, Linux's
        // as *const, and a *mut serves both.
        let r = unsafe {
            libc::openpty(
                &mut ours,
                &mut theirs,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &raw mut ws,
            )
        };
        if r == -1 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: both descriptors are new and owned by nobody else.
        let (ours, theirs) =
            unsafe { (File::from_raw_fd(ours), File::from_raw_fd(theirs)) };
        Ok(Pty { ours, theirs })
    }

    /// Starts a program with the pty as its terminal (standard input
    /// and output) and its controlling terminal; standard error is a
    /// pipe back to us.
    pub fn spawn(&self, cmd: &mut Command) -> io::Result<Child> {
        cmd.stdin(Stdio::from(self.theirs.try_clone()?))
            .stdout(Stdio::from(self.theirs.try_clone()?))
            .stderr(Stdio::piped());
        // SAFETY: between fork and exec only async-signal-safe calls:
        // setsid makes the child a session of its own, and TIOCSCTTY
        // makes its standard input that session's controlling terminal,
        // so Ctrl-C and SIGWINCH from the pty reach its process group.
        unsafe {
            cmd.pre_exec(|| {
                if libc::setsid() == -1 {
                    return Err(io::Error::last_os_error());
                }
                if libc::ioctl(0, libc::TIOCSCTTY as _, 0) == -1 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        cmd.spawn()
    }

    /// A new window size. The kernel then sends SIGWINCH to the
    /// program, as a terminal window does when you drag its corner.
    pub fn resize(&self, size: WinSize) -> io::Result<()> {
        let ws = winsize(size);
        // SAFETY: the ioctl reads the winsize we pass.
        let fd = self.ours.as_raw_fd();
        if unsafe { libc::ioctl(fd, libc::TIOCSWINSZ, &ws) } == -1 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// The program's end's settings, as it left them.
    pub fn settings(&self) -> io::Result<libc::termios> {
        crate::term_unix::get(self.theirs.as_raw_fd())
    }
}

/// The leader ignores Ctrl-C and Ctrl-\\ from the pty; its program,
/// started before this call, keeps the usual dispositions.
pub fn ignore_interrupts() {
    // SAFETY: SIG_IGN is a valid disposition; no handler code runs.
    unsafe {
        libc::signal(libc::SIGINT, libc::SIG_IGN);
        libc::signal(libc::SIGQUIT, libc::SIG_IGN);
    }
}

/// Sends a signal to a process, as `kill -s NAME` does.
pub fn kill(pid: u32, sig: libc::c_int) -> io::Result<()> {
    // SAFETY: kill takes two integers and touches no memory of ours.
    if unsafe { libc::kill(pid as libc::pid_t, sig) } == -1 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// A signal's number from its name without "SIG", for the names RFC
/// 4254 6.10 lists that this chapter uses.
pub fn signal_number(name: &str) -> Option<libc::c_int> {
    Some(match name {
        "HUP" => libc::SIGHUP,
        "INT" => libc::SIGINT,
        "QUIT" => libc::SIGQUIT,
        "KILL" => libc::SIGKILL,
        "TERM" => libc::SIGTERM,
        "WINCH" => libc::SIGWINCH,
        _ => return None,
    })
}

/// And back, for printing how a program ended.
pub fn signal_name(n: libc::c_int) -> String {
    match n {
        libc::SIGHUP => "HUP".into(),
        libc::SIGINT => "INT".into(),
        libc::SIGQUIT => "QUIT".into(),
        libc::SIGKILL => "KILL".into(),
        libc::SIGTERM => "TERM".into(),
        libc::SIGABRT => "ABRT".into(),
        _ => format!("{n}"),
    }
}
