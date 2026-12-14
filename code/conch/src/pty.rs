//! Chapter 8: asking the box for a terminal (RFC 4254 6.2), telling it
//! the window changed (6.7), sending it a signal (6.9), and the encoded
//! terminal modes that travel inside the first request (RFC 4254 8).
//!
//! Only bytes here, no calls into the operating system: reading Kavya's
//! own terminal is `term_unix.rs`.
//!
//! Learning code: not audited, never for real secrets.

use crate::msg::CHANNEL_REQUEST;
use crate::wire::{Reader, WireError, Writer};

/// A terminal window's size: characters and pixels (RFC 4254 6.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WinSize {
    pub cols: u32,
    pub rows: u32,
    pub width_px: u32,
    pub height_px: u32,
}

impl WinSize {
    /// Characters only; 0 pixels means "not known" (RFC 4254 6.2:
    /// "Zero dimension parameters MUST be ignored").
    pub fn chars(cols: u32, rows: u32) -> WinSize {
        WinSize {
            cols,
            rows,
            width_px: 0,
            height_px: 0,
        }
    }
}

/// One terminal mode: an opcode (RFC 4254 8) and its value. A key such
/// as VINTR has the key's byte as its value (3 for Ctrl-C, 255 for
/// none); a switch such as ECHO has 1 for on and 0 for off.
pub type Mode = (u8, u32);

/// RFC 4254 8: the list ends with opcode 0, TTY_OP_END.
pub const TTY_OP_END: u8 = 0;
/// RFC 4254 8: the speeds, in bits per second.
pub const TTY_OP_ISPEED: u8 = 128;
pub const TTY_OP_OSPEED: u8 = 129;

/// RFC 4254 8: each mode is one byte of opcode and a uint32 of value,
/// 5 bytes, and the list ends with TTY_OP_END.
pub fn encode_modes(modes: &[Mode]) -> Vec<u8> {
    let mut w = Writer::new();
    for &(op, value) in modes {
        w.byte(op).uint32(value);
    }
    w.byte(TTY_OP_END);
    w.finish()
}

/// The other way, for tests and for printing what was sent. RFC 4254
/// 8: opcodes 160 to 255 "cause parsing to stop".
pub fn decode_modes(bytes: &[u8]) -> Result<Vec<Mode>, WireError> {
    let mut r = Reader::new(bytes);
    let mut modes = Vec::new();
    loop {
        let op = r.byte("opcode")?;
        if op == TTY_OP_END || op >= 160 {
            return Ok(modes);
        }
        modes.push((op, r.uint32("mode value")?));
    }
}

/// RFC 4254 8's name for an opcode.
pub fn mode_name(op: u8) -> &'static str {
    const NAMES: [(u8, &str); 56] = [
        (1, "VINTR"),
        (2, "VQUIT"),
        (3, "VERASE"),
        (4, "VKILL"),
        (5, "VEOF"),
        (6, "VEOL"),
        (7, "VEOL2"),
        (8, "VSTART"),
        (9, "VSTOP"),
        (10, "VSUSP"),
        (11, "VDSUSP"),
        (12, "VREPRINT"),
        (13, "VWERASE"),
        (14, "VLNEXT"),
        (15, "VFLUSH"),
        (16, "VSWTCH"),
        (17, "VSTATUS"),
        (18, "VDISCARD"),
        (30, "IGNPAR"),
        (31, "PARMRK"),
        (32, "INPCK"),
        (33, "ISTRIP"),
        (34, "INLCR"),
        (35, "IGNCR"),
        (36, "ICRNL"),
        (37, "IUCLC"),
        (38, "IXON"),
        (39, "IXANY"),
        (40, "IXOFF"),
        (41, "IMAXBEL"),
        (42, "IUTF8"),
        (50, "ISIG"),
        (51, "ICANON"),
        (52, "XCASE"),
        (53, "ECHO"),
        (54, "ECHOE"),
        (55, "ECHOK"),
        (56, "ECHONL"),
        (57, "NOFLSH"),
        (58, "TOSTOP"),
        (59, "IEXTEN"),
        (60, "ECHOCTL"),
        (61, "ECHOKE"),
        (62, "PENDIN"),
        (70, "OPOST"),
        (71, "OLCUC"),
        (72, "ONLCR"),
        (73, "OCRNL"),
        (74, "ONOCR"),
        (75, "ONLRET"),
        (90, "CS7"),
        (91, "CS8"),
        (92, "PARENB"),
        (93, "PARODD"),
        (128, "TTY_OP_ISPEED"),
        (129, "TTY_OP_OSPEED"),
    ];
    match NAMES.iter().find(|(o, _)| *o == op) {
        Some((_, name)) => name,
        None => "unknown",
    }
}

/// RFC 4254 6.2: "give this channel a terminal": its type (the TERM
/// variable), its size, and how its keys and switches are set.
pub fn pty_req(
    theirs: u32,
    term: &str,
    size: WinSize,
    modes: &[u8],
) -> Vec<u8> {
    let mut w = Writer::new();
    w.byte(CHANNEL_REQUEST).uint32(theirs).string(b"pty-req");
    w.boolean(true).string(term.as_bytes());
    w.uint32(size.cols).uint32(size.rows);
    w.uint32(size.width_px).uint32(size.height_px);
    w.string(modes);
    w.finish()
}

/// RFC 4254 6.5: "start the account's shell" (no command).
pub fn shell(theirs: u32) -> Vec<u8> {
    let mut w = Writer::new();
    w.byte(CHANNEL_REQUEST).uint32(theirs).string(b"shell");
    w.boolean(true);
    w.finish()
}

/// RFC 4254 6.7: the new size. want_reply is always FALSE: "A response
/// SHOULD NOT be sent to this message."
pub fn window_change(theirs: u32, size: WinSize) -> Vec<u8> {
    let mut w = Writer::new();
    w.byte(CHANNEL_REQUEST)
        .uint32(theirs)
        .string(b"window-change");
    w.boolean(false).uint32(size.cols).uint32(size.rows);
    w.uint32(size.width_px).uint32(size.height_px);
    w.finish()
}

/// RFC 4254 6.9: a signal by name, "without the "SIG" prefix".
pub fn signal(theirs: u32, name: &str) -> Vec<u8> {
    let mut w = Writer::new();
    w.byte(CHANNEL_REQUEST).uint32(theirs).string(b"signal");
    w.boolean(false).string(name.as_bytes());
    w.finish()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chachapoly::padding_len;

    /// Bytes on the wire once sealed (chapter 5).
    fn sealed(payload: usize) -> usize {
        4 + 1 + payload + padding_len(payload) + 16
    }

    // Section 8.4's by-hand example (code/ch08-terminal/byhand.py).
    #[test]
    fn pty_modes_by_hand() {
        let m = encode_modes(&[(1, 3), (53, 1), (128, 9600)]);
        let want = [
            1, 0, 0, 0, 3, // VINTR: Ctrl-C, byte 3
            53, 0, 0, 0, 1, // ECHO: on
            128, 0, 0, 0x25, 0x80, // TTY_OP_ISPEED: 9600
            0,    // TTY_OP_END
        ];
        assert_eq!(m, want);
        assert_eq!(decode_modes(&m), Ok(vec![(1, 3), (53, 1), (128, 9600)]));
        // RFC 4254 8: 160 and above stop the parse; a cut list is an error
        assert_eq!(decode_modes(&[53, 0, 0, 0, 1, 200, 9]), Ok(vec![(53, 1)]));
        assert!(decode_modes(&[53, 0, 0]).is_err());
        assert_eq!(mode_name(53), "ECHO");
    }

    #[test]
    fn pty_sizes() {
        let size = WinSize::chars(80, 24);
        // conch's list: 49 modes of 5 bytes and the end byte
        let modes = vec![0u8; 49 * 5 + 1];
        let p = pty_req(0, "xterm-256color", size, &modes);
        assert_eq!((p.len(), sealed(p.len())), (55 + 246, 332));
        let w = window_change(0, WinSize::chars(100, 30));
        assert_eq!((w.len(), sealed(w.len())), (39, 68));
        let s = signal(0, "INT");
        assert_eq!((s.len(), sealed(s.len())), (23, 52));
        assert_eq!(sealed(shell(0).len()), 44);
        // one key, Ctrl-C, as data: 1 + 4 + (4 + 1)
        assert_eq!(sealed(10), 36);
    }

    #[test]
    fn window_change_bytes() {
        let w = window_change(3, WinSize::chars(100, 30));
        let mut want = vec![98, 0, 0, 0, 3, 0, 0, 0, 13];
        want.extend_from_slice(b"window-change");
        want.extend_from_slice(&[0, 0, 0, 0, 100, 0, 0, 0, 30]);
        want.extend_from_slice(&[0; 8]);
        assert_eq!(w, want);
    }
}
