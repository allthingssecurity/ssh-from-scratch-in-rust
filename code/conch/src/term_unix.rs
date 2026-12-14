//! Chapter 8: Kavya's own terminal, as the operating system sees it:
//! its settings (termios), raw mode and the way back on every exit, its
//! window size, and SIGWINCH, the signal that says the size changed.
//!
//! These are calls into the C library, which Rust makes only inside
//! `unsafe` blocks; each block says why it is sound (`// SAFETY:`).
//!
//! Learning code: not audited, never for real secrets.
#![allow(unsafe_code)]

use crate::pty::{Mode, TTY_OP_ISPEED, TTY_OP_OSPEED, WinSize};
use std::io;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicI32, Ordering};

/// Reads a terminal's settings.
pub fn get(fd: i32) -> io::Result<libc::termios> {
    // SAFETY: termios is plain integers, so all zeros is a valid value,
    // and tcgetattr writes only into the struct we pass it.
    let mut t: libc::termios = unsafe { std::mem::zeroed() };
    if unsafe { libc::tcgetattr(fd, &mut t) } == -1 {
        return Err(io::Error::last_os_error());
    }
    Ok(t)
}

/// Writes a terminal's settings, after any output still queued.
pub fn set(fd: i32, t: &libc::termios) -> io::Result<()> {
    // SAFETY: tcsetattr only reads the struct we pass it.
    if unsafe { libc::tcsetattr(fd, libc::TCSADRAIN, t) } == -1 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// The window's size in characters and pixels (TIOCGWINSZ), or None
/// if fd is not a terminal.
pub fn window_size(fd: i32) -> Option<WinSize> {
    // SAFETY: winsize is four u16s; the ioctl writes only into it.
    let mut ws: libc::winsize = unsafe { std::mem::zeroed() };
    if unsafe { libc::ioctl(fd, libc::TIOCGWINSZ, &mut ws) } == -1 {
        return None;
    }
    Some(WinSize {
        cols: ws.ws_col.into(),
        rows: ws.ws_row.into(),
        width_px: ws.ws_xpixel.into(),
        height_px: ws.ws_ypixel.into(),
    })
}

// RFC 4254 8: the opcode for each key and switch, and where it lives
// in termios. Every one here exists on macOS and on Linux.
const KEYS: [(u8, usize); 14] = [
    (1, libc::VINTR),
    (2, libc::VQUIT),
    (3, libc::VERASE),
    (4, libc::VKILL),
    (5, libc::VEOF),
    (6, libc::VEOL),
    (7, libc::VEOL2),
    (8, libc::VSTART),
    (9, libc::VSTOP),
    (10, libc::VSUSP),
    (12, libc::VREPRINT),
    (13, libc::VWERASE),
    (14, libc::VLNEXT),
    (18, libc::VDISCARD),
];
const INPUT: [(u8, libc::tcflag_t); 12] = [
    (30, libc::IGNPAR),
    (31, libc::PARMRK),
    (32, libc::INPCK),
    (33, libc::ISTRIP),
    (34, libc::INLCR),
    (35, libc::IGNCR),
    (36, libc::ICRNL),
    (38, libc::IXON),
    (39, libc::IXANY),
    (40, libc::IXOFF),
    (41, libc::IMAXBEL),
    (42, libc::IUTF8),
];
const LOCAL: [(u8, libc::tcflag_t); 12] = [
    (50, libc::ISIG),
    (51, libc::ICANON),
    (53, libc::ECHO),
    (54, libc::ECHOE),
    (55, libc::ECHOK),
    (56, libc::ECHONL),
    (57, libc::NOFLSH),
    (58, libc::TOSTOP),
    (59, libc::IEXTEN),
    (60, libc::ECHOCTL),
    (61, libc::ECHOKE),
    (62, libc::PENDIN),
];
const OUTPUT: [(u8, libc::tcflag_t); 5] = [
    (70, libc::OPOST),
    (72, libc::ONLCR),
    (73, libc::OCRNL),
    (74, libc::ONOCR),
    (75, libc::ONLRET),
];

/// Kavya's terminal settings as RFC 4254 8's list: 14 keys, 33
/// switches and 2 speeds, 49 modes.
pub fn modes(t: &libc::termios) -> Vec<Mode> {
    let mut m = Vec::new();
    for (op, i) in KEYS {
        // RFC 4254 8: "255 if none"
        let c = t.c_cc[i];
        let none = c == libc::_POSIX_VDISABLE;
        m.push((op, if none { 255 } else { c.into() }));
    }
    let on =
        |flags: libc::tcflag_t, bit: libc::tcflag_t| (flags & bit != 0) as u32;
    for (op, bit) in INPUT {
        m.push((op, on(t.c_iflag, bit)));
    }
    for (op, bit) in LOCAL {
        m.push((op, on(t.c_lflag, bit)));
    }
    for (op, bit) in OUTPUT {
        m.push((op, on(t.c_oflag, bit)));
    }
    let size = t.c_cflag & libc::CSIZE;
    m.push((90, (size == libc::CS7) as u32));
    m.push((91, (size == libc::CS8) as u32));
    m.push((92, on(t.c_cflag, libc::PARENB)));
    m.push((93, on(t.c_cflag, libc::PARODD)));
    // SAFETY: both only read the struct.
    let (i, o) = unsafe { (libc::cfgetispeed(t), libc::cfgetospeed(t)) };
    m.push((TTY_OP_ISPEED, baud(i)));
    m.push((TTY_OP_OSPEED, baud(o)));
    m
}

/// Chapter 9, the other way: the box sets its pty from the modes the
/// client sent, with the same tables. Speeds are left as they are (a
/// pty has no line speed). Returns how many modes it set.
pub fn apply(t: &mut libc::termios, modes: &[Mode]) -> usize {
    let mut set = 0;
    let flip = |flags: &mut libc::tcflag_t, bit: libc::tcflag_t, on: u32| {
        if on != 0 {
            *flags |= bit
        } else {
            *flags &= !bit
        }
    };
    for &(op, value) in modes {
        if let Some((_, i)) = KEYS.iter().find(|(o, _)| *o == op) {
            // RFC 4254 8: "255 if none"
            t.c_cc[*i] = if value == 255 {
                libc::_POSIX_VDISABLE
            } else {
                value as libc::cc_t
            };
        } else if let Some((_, bit)) = INPUT.iter().find(|(o, _)| *o == op) {
            flip(&mut t.c_iflag, *bit, value);
        } else if let Some((_, bit)) = LOCAL.iter().find(|(o, _)| *o == op) {
            flip(&mut t.c_lflag, *bit, value);
        } else if let Some((_, bit)) = OUTPUT.iter().find(|(o, _)| *o == op) {
            flip(&mut t.c_oflag, *bit, value);
        } else {
            continue;
        }
        set += 1;
    }
    set
}

/// macOS stores the speed as bits per second; Linux as a code.
#[cfg(not(target_os = "linux"))]
fn baud(s: libc::speed_t) -> u32 {
    s as u32
}

#[cfg(target_os = "linux")]
fn baud(s: libc::speed_t) -> u32 {
    match s {
        libc::B1200 => 1200,
        libc::B2400 => 2400,
        libc::B4800 => 4800,
        libc::B9600 => 9600,
        libc::B19200 => 19200,
        libc::B38400 => 38400,
        libc::B57600 => 57600,
        libc::B115200 => 115200,
        libc::B230400 => 230400,
        _ => 0,
    }
}

/// Raw mode, as OpenSSH's sshtty.c sets it: every key goes straight to
/// the program as a byte. No line editing (ICANON), no echo (ECHO), no
/// Ctrl-C to SIGINT (ISIG), no CR to NL (ICRNL), no Ctrl-S pause
/// (IXON), and output as it is (OPOST off).
pub fn raw(saved: &libc::termios) -> libc::termios {
    let mut t = *saved;
    t.c_iflag |= libc::IGNPAR;
    t.c_iflag &= !(libc::ISTRIP | libc::INLCR | libc::IGNCR | libc::ICRNL);
    t.c_iflag &= !(libc::IXON | libc::IXANY | libc::IXOFF);
    t.c_lflag &= !(libc::ISIG | libc::ICANON | libc::ECHO | libc::IEXTEN);
    t.c_lflag &= !(libc::ECHOE | libc::ECHOK | libc::ECHONL);
    t.c_oflag &= !libc::OPOST;
    // read() returns as soon as one byte is there, and never sooner
    t.c_cc[libc::VMIN] = 1;
    t.c_cc[libc::VTIME] = 0;
    t
}

/// The settings before raw mode, kept where a signal handler and the
/// panic hook can reach them.
static SAVED: OnceLock<(i32, libc::termios)> = OnceLock::new();

/// Puts the saved settings back. Safe to call more than once, and from
/// a signal handler: tcsetattr is on POSIX's list of async-signal-safe
/// functions, and OnceLock::get is one atomic load.
pub fn restore() {
    if let Some((fd, t)) = SAVED.get() {
        // SAFETY: as in `set`.
        unsafe { libc::tcsetattr(*fd, libc::TCSADRAIN, t) };
    }
}

/// Raw mode while this value lives. Every way out of conch passes one
/// of four doors, and each puts the terminal back:
/// a return or an error drops the value (Drop); a panic runs the hook
/// first; SIGTERM, SIGHUP, SIGINT and SIGQUIT run `on_signal`. SIGKILL
/// cannot be caught: after `kill -9`, type `stty sane` (blind).
pub struct Raw(());

impl Raw {
    pub fn enter(fd: i32) -> io::Result<Raw> {
        let saved = get(fd)?;
        // One terminal per process: a second call keeps the first.
        let _ = SAVED.set((fd, saved));
        let previous = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            restore(); // so the panic message prints on a sane terminal
            previous(info);
        }));
        for sig in [libc::SIGTERM, libc::SIGHUP, libc::SIGINT, libc::SIGQUIT] {
            catch(sig, on_signal);
        }
        set(fd, &raw(&saved))?;
        Ok(Raw(()))
    }
}

impl Drop for Raw {
    fn drop(&mut self) {
        restore();
    }
}

/// The terminal back, then die of the same signal, so the shell that
/// started conch sees why it ended.
extern "C" fn on_signal(sig: libc::c_int) {
    restore();
    // SAFETY: signal and raise are async-signal-safe (POSIX).
    unsafe {
        libc::signal(sig, libc::SIG_DFL);
        libc::raise(sig);
    }
}

fn catch(sig: libc::c_int, f: extern "C" fn(libc::c_int)) {
    // SAFETY: a zeroed sigaction is valid (empty mask, no flags); the
    // handler only calls async-signal-safe functions.
    unsafe {
        let mut sa: libc::sigaction = std::mem::zeroed();
        sa.sa_sigaction = f as usize;
        libc::sigemptyset(&mut sa.sa_mask);
        libc::sigaction(sig, &sa, std::ptr::null_mut());
    }
}

/// Where SIGWINCH's handler writes one byte: a pipe that a thread
/// reads, because a handler may do almost nothing else.
static WINCH_PIPE: AtomicI32 = AtomicI32::new(-1);

extern "C" fn on_winch(_: libc::c_int) {
    let fd = WINCH_PIPE.load(Ordering::Relaxed);
    if fd >= 0 {
        // SAFETY: write is async-signal-safe; one byte from a local.
        unsafe { libc::write(fd, [1u8].as_ptr().cast(), 1) };
    }
}

/// Calls `f` on a thread of its own each time the window changes size.
pub fn on_resize(mut f: impl FnMut() + Send + 'static) -> io::Result<()> {
    let mut fds = [0; 2];
    // SAFETY: pipe writes two descriptors into the array.
    if unsafe { libc::pipe(fds.as_mut_ptr()) } == -1 {
        return Err(io::Error::last_os_error());
    }
    WINCH_PIPE.store(fds[1], Ordering::Relaxed);
    catch(libc::SIGWINCH, on_winch);
    std::thread::spawn(move || {
        let mut b = [0u8; 64];
        // SAFETY: read into a local buffer of the length we pass.
        while unsafe { libc::read(fds[0], b.as_mut_ptr().cast(), b.len()) } > 0
        {
            f();
        }
    });
    Ok(())
}

/// The switches that matter in this chapter, in words: what `stty`
/// would print as echo / -echo and so on.
pub fn describe(t: &libc::termios) -> String {
    let word = |on: bool, name: &str| {
        format!("{name} {}", if on { "on" } else { "off" })
    };
    [
        word(t.c_lflag & libc::ECHO != 0, "echo"),
        word(t.c_lflag & libc::ICANON != 0, "line editing (icanon)"),
        word(t.c_lflag & libc::ISIG != 0, "Ctrl-C as a signal (isig)"),
        word(t.c_oflag & libc::OPOST != 0, "output processing (opost)"),
    ]
    .join(", ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn term_raw_turns_off_the_drivers_work() {
        // SAFETY: a zeroed termios is valid (see `get`).
        let mut t: libc::termios = unsafe { std::mem::zeroed() };
        t.c_lflag = libc::ISIG | libc::ICANON | libc::ECHO | libc::IEXTEN;
        t.c_iflag = libc::ICRNL | libc::IXON;
        t.c_oflag = libc::OPOST | libc::ONLCR;
        t.c_cc[libc::VINTR] = 3;
        let r = raw(&t);
        assert_eq!(r.c_lflag & (libc::ISIG | libc::ICANON | libc::ECHO), 0);
        assert_eq!(r.c_iflag & (libc::ICRNL | libc::IXON), 0);
        assert_eq!(r.c_oflag & libc::OPOST, 0);
        // ONLCR stays set but does nothing while OPOST is off
        assert_ne!(r.c_oflag & libc::ONLCR, 0);
        assert_eq!(r.c_cc[libc::VMIN], 1);
        // the encoding of the saved settings: 49 modes, VINTR first
        let m = modes(&t);
        assert_eq!(m.len(), 49);
        assert_eq!(m[0], (1, 3));
        assert!(m.contains(&(53, 1)) && m.contains(&(51, 1)));
        assert!(describe(&r).starts_with("echo off"));
    }
}
