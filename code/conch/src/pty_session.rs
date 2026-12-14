//! Chapter 9: the box's side of a terminal. conch-server asks the
//! operating system who it runs as (getpwuid), and starts that account's
//! own login shell on a new pseudo-terminal: openpty, then fork, then in
//! the new process setsid, the terminal as its controlling terminal, and
//! execve. No privilege is needed for any of it: the server runs as you,
//! and the shell it starts is yours.
//!
//! Calls into the C library, inside `unsafe` blocks; each block says why
//! it is sound (`// SAFETY:`).
//!
//! Learning code: not audited, never for real secrets.
#![allow(unsafe_code)]

use crate::pty::{Mode, WinSize};
use crate::term_unix;
use std::ffi::{CStr, CString};
use std::fs::File;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd};

/// The account the server runs as, from the system's account list.
#[derive(Debug, Clone)]
pub struct Account {
    pub name: String,
    pub uid: u32,
    pub home: String,
    /// The login shell the account list names (`/bin/zsh` on a Mac).
    pub shell: String,
}

/// getpwuid_r(getuid()): who am I, where is my home, what is my shell.
pub fn me() -> io::Result<Account> {
    // SAFETY: getuid takes nothing and cannot fail.
    let uid = unsafe { libc::getuid() };
    // SAFETY: passwd is plain data; getpwuid_r fills it and points its
    // strings into buf, which outlives every read below.
    let mut pw: libc::passwd = unsafe { std::mem::zeroed() };
    let mut buf = vec![0 as libc::c_char; 16 * 1024];
    let mut found: *mut libc::passwd = std::ptr::null_mut();
    let r = unsafe {
        libc::getpwuid_r(uid, &mut pw, buf.as_mut_ptr(), buf.len(), &mut found)
    };
    if r != 0 || found.is_null() {
        return Err(io::Error::other(format!(
            "uid {uid}: not in the account list"
        )));
    }
    // SAFETY: on success the three fields are NUL-terminated strings in buf.
    let text = |p: *const libc::c_char| unsafe {
        CStr::from_ptr(p).to_string_lossy().into_owned()
    };
    Ok(Account {
        name: text(pw.pw_name),
        uid,
        home: text(pw.pw_dir),
        shell: text(pw.pw_shell),
    })
}

fn winsize(s: WinSize) -> libc::winsize {
    libc::winsize {
        ws_col: s.cols as u16,
        ws_row: s.rows as u16,
        ws_xpixel: s.width_px as u16,
        ws_ypixel: s.height_px as u16,
    }
}

/// A program running on a new pseudo-terminal.
pub struct Session {
    /// Our end: what the program prints arrives here; what we write
    /// here, the program reads as typed keys.
    pub ours: File,
    pub pid: i32,
    /// The program's end's name, `/dev/ttys012` on a Mac.
    pub tty: String,
}

/// openpty, fork, and in the child: setsid, the controlling terminal,
/// the pty as standard input, output and error, the home folder, and
/// execve of `argv[0]` with this environment. Everything the child needs
/// is made before fork: after it, the child calls only functions that
/// are safe there (no memory is allocated, no lock is taken).
pub fn start(
    path: &str,
    argv: &[String],
    env: &[String],
    home: &str,
    size: WinSize,
    modes: &[Mode],
) -> io::Result<Session> {
    let c = |s: &str| CString::new(s).map_err(io::Error::other);
    let path = c(path)?;
    let home = c(home)?;
    let argv: Vec<CString> =
        argv.iter().map(|a| c(a)).collect::<Result<_, _>>()?;
    let env: Vec<CString> =
        env.iter().map(|e| c(e)).collect::<Result<_, _>>()?;
    let mut argp: Vec<*const libc::c_char> =
        argv.iter().map(|a| a.as_ptr()).collect();
    argp.push(std::ptr::null());
    let mut envp: Vec<*const libc::c_char> =
        env.iter().map(|e| e.as_ptr()).collect();
    envp.push(std::ptr::null());

    let (mut ours, mut theirs) = (-1, -1);
    let mut name = [0 as libc::c_char; 128];
    let mut ws = winsize(size);
    // SAFETY: openpty writes two descriptors and the name (at most 128
    // bytes on macOS and Linux) into memory that lives across the call;
    // the settings pointer may be null (the system's defaults). The size
    // goes as a raw pointer: *mut on macOS, *const on Linux.
    let r = unsafe {
        libc::openpty(
            &mut ours,
            &mut theirs,
            name.as_mut_ptr(),
            std::ptr::null_mut(),
            &raw mut ws,
        )
    };
    if r == -1 {
        return Err(io::Error::last_os_error());
    }
    // The client's terminal modes (chapter 8's 49) on the program's end,
    // before the program starts: its Ctrl-C, its echo, its line editing.
    let mut t = term_unix::get(theirs)?;
    term_unix::apply(&mut t, modes);
    term_unix::set(theirs, &t)?;
    // SAFETY: openpty wrote a NUL-terminated name.
    let tty = unsafe { CStr::from_ptr(name.as_ptr()) }
        .to_string_lossy()
        .into_owned();

    // SAFETY: fork has no arguments; the child below calls only
    // async-signal-safe functions on memory made before the fork.
    let pid = unsafe { libc::fork() };
    if pid == -1 {
        let e = io::Error::last_os_error();
        // SAFETY: both descriptors are ours and still open.
        unsafe {
            libc::close(ours);
            libc::close(theirs);
        }
        return Err(e);
    }
    if pid == 0 {
        // The child. SAFETY: setsid, ioctl, dup2, close, chdir, execve
        // and _exit are async-signal-safe; the pointers are valid.
        unsafe {
            libc::setsid();
            libc::ioctl(theirs, libc::TIOCSCTTY as _, 0);
            libc::dup2(theirs, 0);
            libc::dup2(theirs, 1);
            libc::dup2(theirs, 2);
            if theirs > 2 {
                libc::close(theirs);
            }
            libc::close(ours);
            libc::chdir(home.as_ptr());
            libc::execve(path.as_ptr(), argp.as_ptr(), envp.as_ptr());
            libc::_exit(127);
        }
    }
    // The parent keeps only its own end: once the child and everything
    // it starts have closed theirs, reading ours ends.
    // SAFETY: theirs is ours to close; ours is a new descriptor that
    // nothing else owns.
    unsafe { libc::close(theirs) };
    let ours = unsafe { File::from_raw_fd(ours) };
    Ok(Session { ours, pid, tty })
}

/// window-change: the new size; the kernel sends the program SIGWINCH.
pub fn resize(ours: &File, size: WinSize) -> io::Result<()> {
    let ws = winsize(size);
    // SAFETY: the ioctl reads the winsize we pass, nothing else.
    if unsafe { libc::ioctl(ours.as_raw_fd(), libc::TIOCSWINSZ, &ws) } == -1 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// How a program ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Exit {
    Code(u32),
    /// The signal's name without "SIG" (RFC 4254 6.10).
    Signal(String),
}

/// Waits for the program to end (waitpid).
pub fn wait(pid: i32) -> io::Result<Exit> {
    let mut status = 0;
    loop {
        // SAFETY: waitpid writes one int we own.
        let r = unsafe { libc::waitpid(pid, &mut status, 0) };
        if r == pid {
            break;
        }
        let e = io::Error::last_os_error();
        if e.kind() != io::ErrorKind::Interrupted {
            return Err(e);
        }
    }
    if libc::WIFSIGNALED(status) {
        Ok(Exit::Signal(signal_name(libc::WTERMSIG(status))))
    } else {
        Ok(Exit::Code(libc::WEXITSTATUS(status) as u32))
    }
}

/// Sends SIGHUP to the program's whole session, as a terminal does
/// when it is closed ("the line was hung up").
pub fn hang_up(pid: i32) {
    // SAFETY: kill takes two integers; a negative pid names the process
    // group, which setsid made the same number as the program's pid.
    unsafe { libc::kill(-pid, libc::SIGHUP) };
}

/// RFC 4254 6.10: the names a signal goes by, without "SIG".
pub fn signal_name(n: libc::c_int) -> String {
    match n {
        libc::SIGHUP => "HUP",
        libc::SIGINT => "INT",
        libc::SIGQUIT => "QUIT",
        libc::SIGKILL => "KILL",
        libc::SIGTERM => "TERM",
        libc::SIGPIPE => "PIPE",
        libc::SIGALRM => "ALRM",
        libc::SIGABRT => "ABRT",
        libc::SIGSEGV => "SEGV",
        _ => return format!("{n}"),
    }
    .to_string()
}
