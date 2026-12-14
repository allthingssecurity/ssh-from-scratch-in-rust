//! Chapter 7: channels (RFC 4254), many numbered calls on one sealed
//! connection.
//!
//! Each side numbers a channel its own way: Kavya's laptop may call it
//! 0 and the box 3. Every message about a channel carries the number
//! the *receiver* uses (the "recipient channel"), so each side looks it
//! up in its own table.
//!
//! Each side also says how many bytes it is ready to take on the
//! channel: its window. The other side may send no more than that,
//! until a WINDOW_ADJUST adds to it.
//!
//! Learning code: not audited, never for real secrets.

use crate::msg::{
    CHANNEL_CLOSE, CHANNEL_DATA, CHANNEL_EOF, CHANNEL_EXTENDED_DATA,
    CHANNEL_FAILURE, CHANNEL_OPEN, CHANNEL_OPEN_CONFIRMATION,
    CHANNEL_OPEN_FAILURE, CHANNEL_REQUEST, CHANNEL_SUCCESS,
    CHANNEL_WINDOW_ADJUST, GLOBAL_REQUEST, REQUEST_FAILURE,
};
use crate::wire::{Reader, WireError, Writer};

/// RFC 4254 6.1: the kind of channel that runs a command or a shell.
pub const SESSION: &str = "session";

/// The window conch offers: what OpenSSH offers for a session
/// (channels.h, CHAN_SES_WINDOW_DEFAULT): 64 packets of 32 KiB.
pub const WINDOW: u32 = 64 * MAX_PACKET;
/// The largest data packet conch takes (CHAN_SES_PACKET_DEFAULT).
pub const MAX_PACKET: u32 = 32 * 1024;

/// RFC 4254 5.2: data type code 1 is standard error.
pub const STDERR: u32 = 1;

/// RFC 4254 5.1: "open a channel of this kind; I call it `ours`, I can
/// take `window` bytes, at most `max_packet` in one data packet".
pub fn open(kind: &str, ours: u32, window: u32, max_packet: u32) -> Vec<u8> {
    let mut w = Writer::new();
    w.byte(CHANNEL_OPEN).string(kind.as_bytes());
    w.uint32(ours).uint32(window).uint32(max_packet);
    w.finish()
}

/// RFC 4254 6.5: run one command on the channel, and say whether it
/// started (want reply: TRUE).
pub fn exec(theirs: u32, command: &str) -> Vec<u8> {
    let mut w = Writer::new();
    w.byte(CHANNEL_REQUEST).uint32(theirs).string(b"exec");
    w.boolean(true).string(command.as_bytes());
    w.finish()
}

/// RFC 4254 5.2: bytes for the command's standard input.
pub fn data(theirs: u32, bytes: &[u8]) -> Vec<u8> {
    let mut w = Writer::new();
    w.byte(CHANNEL_DATA).uint32(theirs).string(bytes);
    w.finish()
}

/// RFC 4254 5.2: "you may send `add` more bytes on this channel".
pub fn window_adjust(theirs: u32, add: u32) -> Vec<u8> {
    let mut w = Writer::new();
    w.byte(CHANNEL_WINDOW_ADJUST).uint32(theirs).uint32(add);
    w.finish()
}

/// RFC 4254 5.3: EOF, CLOSE, and a "no" to a channel request carry
/// only the type and the recipient channel.
pub fn only(msg_type: u8, theirs: u32) -> Vec<u8> {
    let mut w = Writer::new();
    w.byte(msg_type).uint32(theirs);
    w.finish()
}

/// RFC 4254 4: "no" to a global request; nothing but the type.
pub fn request_failure() -> Vec<u8> {
    vec![REQUEST_FAILURE]
}

/// Everything the other side can say about channels, taken apart.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Message {
    Confirmation {
        ours: u32,
        theirs: u32,
        window: u32,
        max_packet: u32,
    },
    OpenFailure {
        ours: u32,
        reason: u32,
        text: String,
    },
    WindowAdjust {
        ours: u32,
        add: u32,
    },
    Data {
        ours: u32,
        bytes: Vec<u8>,
    },
    ExtendedData {
        ours: u32,
        code: u32,
        bytes: Vec<u8>,
    },
    Eof {
        ours: u32,
    },
    Close {
        ours: u32,
    },
    Request {
        ours: u32,
        name: String,
        want_reply: bool,
        /// What follows the boolean: "exit-status" has a uint32 here.
        rest: Vec<u8>,
    },
    Success {
        ours: u32,
    },
    Failure {
        ours: u32,
    },
    Global {
        name: String,
        want_reply: bool,
    },
}

impl Message {
    /// Takes apart a payload of type 80 or 90 to 100. Any other type is
    /// `Ok(None)`: not a channel message.
    pub fn decode(payload: &[u8]) -> Result<Option<Message>, WireError> {
        let mut r = Reader::new(payload);
        let t = r.byte("message type")?;
        if t == GLOBAL_REQUEST {
            let name = text(r.string("request name")?);
            let want_reply = r.boolean("want reply")?;
            // the request's own fields are not needed: conch says no
            return Ok(Some(Message::Global { name, want_reply }));
        }
        if !(CHANNEL_OPEN_CONFIRMATION..=CHANNEL_FAILURE).contains(&t) {
            return Ok(None);
        }
        let ours = r.uint32("recipient channel")?;
        let m = match t {
            CHANNEL_OPEN_CONFIRMATION => Message::Confirmation {
                ours,
                theirs: r.uint32("sender channel")?,
                window: r.uint32("initial window size")?,
                max_packet: r.uint32("maximum packet size")?,
            },
            CHANNEL_OPEN_FAILURE => {
                let reason = r.uint32("reason code")?;
                let text = text(r.string("description")?);
                r.string("language tag")?;
                Message::OpenFailure { ours, reason, text }
            }
            CHANNEL_WINDOW_ADJUST => Message::WindowAdjust {
                ours,
                add: r.uint32("bytes to add")?,
            },
            CHANNEL_DATA => Message::Data {
                ours,
                bytes: r.string("data")?.to_vec(),
            },
            CHANNEL_EXTENDED_DATA => Message::ExtendedData {
                ours,
                code: r.uint32("data type code")?,
                bytes: r.string("data")?.to_vec(),
            },
            CHANNEL_EOF => Message::Eof { ours },
            CHANNEL_CLOSE => Message::Close { ours },
            CHANNEL_REQUEST => {
                let name = text(r.string("request type")?);
                let want_reply = r.boolean("want reply")?;
                let rest = r.take(r.remaining(), "request fields")?.to_vec();
                Message::Request {
                    ours,
                    name,
                    want_reply,
                    rest,
                }
            }
            CHANNEL_SUCCESS => Message::Success { ours },
            _ => Message::Failure { ours },
        };
        r.end("channel message")?;
        Ok(Some(m))
    }

    /// The recipient channel: conch's own number for the channel.
    pub fn ours(&self) -> Option<u32> {
        match self {
            Message::Confirmation { ours, .. }
            | Message::OpenFailure { ours, .. }
            | Message::WindowAdjust { ours, .. }
            | Message::Data { ours, .. }
            | Message::ExtendedData { ours, .. }
            | Message::Eof { ours }
            | Message::Close { ours }
            | Message::Request { ours, .. }
            | Message::Success { ours }
            | Message::Failure { ours } => Some(*ours),
            Message::Global { .. } => None,
        }
    }
}

fn text(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

/// RFC 4254 6.10: "exit-status" carries the command's exit code.
pub fn exit_status(rest: &[u8]) -> Result<u32, WireError> {
    let mut r = Reader::new(rest);
    let code = r.uint32("exit status")?;
    r.end("exit-status")?;
    Ok(code)
}

/// RFC 4254 6.10: "exit-signal": the signal's name without "SIG".
pub fn exit_signal(rest: &[u8]) -> Result<String, WireError> {
    let mut r = Reader::new(rest);
    Ok(text(r.string("signal name")?))
}

/// What the other side may still send us on one channel: our window.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Inbound {
    /// The window we offered when we opened the channel.
    pub size: u32,
    /// What is left of it.
    pub left: u32,
}

impl Inbound {
    pub fn new(size: u32) -> Inbound {
        Inbound { size, left: size }
    }

    /// n bytes of data arrived. More than the window is the other side
    /// breaking RFC 4254 5.2 ("MUST NOT send more data than the window").
    pub fn arrived(&mut self, n: usize) -> Result<(), String> {
        if n > self.left as usize {
            return Err(format!(
                "{n} bytes arrived with a window of {}",
                self.left
            ));
        }
        self.left -= n as u32;
        Ok(())
    }

    /// Once half the window is used, give it all back: the bytes to add
    /// in a WINDOW_ADJUST. (OpenSSH's channels.c, channel_check_window,
    /// gives back at half too, or after three maximum packets.)
    pub fn adjust(&mut self) -> Option<u32> {
        if self.left > self.size / 2 {
            return None;
        }
        let add = self.size - self.left;
        self.left = self.size;
        Some(add)
    }
}

/// What we may still send the other side on one channel: its window.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outbound {
    pub left: u32,
    pub max_packet: u32,
}

impl Outbound {
    /// How many of `want` bytes may go in the next data packet.
    pub fn room(&self, want: usize) -> usize {
        want.min(self.left as usize).min(self.max_packet as usize)
    }

    pub fn sent(&mut self, n: usize) {
        self.left -= n as u32;
    }

    /// RFC 4254 5.2: a window may grow to 2^32 - 1 bytes, no further.
    pub fn add(&mut self, add: u32) -> Result<(), String> {
        self.left = self.left.checked_add(add).ok_or(format!(
            "a window of {} + {add} is more than 2^32 - 1",
            self.left
        ))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chachapoly::padding_len;

    /// Bytes on the wire once sealed: 4 of length, the padding length,
    /// the payload, the padding, 16 of tag (chapter 5).
    fn sealed(payload: usize) -> usize {
        4 + 1 + payload + padding_len(payload) + 16
    }

    // The sizes the chapter works by hand (code/ch07-channels/byhand.py).
    #[test]
    fn channel_sizes() {
        let o = open(SESSION, 0, WINDOW, MAX_PACKET);
        assert_eq!((o.len(), sealed(o.len())), (24, 52));
        let e = exec(0, "uname -a");
        assert_eq!((e.len(), sealed(e.len())), (26, 52));
        assert_eq!(sealed(17), 44); // OPEN_CONFIRMATION
        assert_eq!(sealed(only(CHANNEL_EOF, 0).len()), 36);
        assert_eq!(sealed(window_adjust(0, 1000).len()), 36);
        // exit-status: 1 + 4 + (4 + 11) + 1 + 4
        assert_eq!(sealed(25), 52);
        assert_eq!(data(0, b"Sanwer").len(), 1 + 4 + 4 + 6);
        assert_eq!(WINDOW, 2_097_152);
    }

    #[test]
    fn channel_open_bytes() {
        let o = open(SESSION, 0, 2_097_152, 32_768);
        let want = [
            90, 0, 0, 0, 7, b's', b'e', b's', b's', b'i', b'o', b'n', 0, 0, 0,
            0, 0, 0x20, 0, 0, 0, 0, 0x80, 0,
        ];
        assert_eq!(o, want);
    }

    #[test]
    fn channel_decode() {
        // OPEN_CONFIRMATION: our 0, their 3, window 2097152, packet 32768
        let p = [91, 0, 0, 0, 0, 0, 0, 0, 3, 0, 32, 0, 0, 0, 0, 128, 0];
        let m = Message::decode(&p).unwrap().unwrap();
        let want = Message::Confirmation {
            ours: 0,
            theirs: 3,
            window: 2_097_152,
            max_packet: 32_768,
        };
        assert_eq!(m, want);
        // standard error: type 95, code 1
        let mut w = Writer::new();
        w.byte(95)
            .uint32(0)
            .uint32(STDERR)
            .string(b"no such file\n");
        let m = Message::decode(&w.finish()).unwrap().unwrap();
        assert!(matches!(m, Message::ExtendedData { code: 1, .. }));
        // exit-status 1
        let mut w = Writer::new();
        w.byte(98).uint32(0).string(b"exit-status");
        w.boolean(false).uint32(1);
        let m = Message::decode(&w.finish()).unwrap().unwrap();
        let Message::Request { name, rest, .. } = m else {
            panic!("not a request")
        };
        assert_eq!((name.as_str(), exit_status(&rest)), ("exit-status", Ok(1)));
        // not a channel message, and a short one: errors, not panics
        assert_eq!(Message::decode(&[52]), Ok(None));
        assert!(Message::decode(&[94, 0, 0]).is_err());
        assert!(Message::decode(&[94, 0, 0, 0, 0, 0, 0, 0, 9, 1]).is_err());
    }

    // Sharda bua's board (section 7.5): a window of 1,000, the 1,832-byte
    // ledger.
    #[test]
    fn channel_window_by_hand() {
        let mut w = Inbound::new(1000);
        w.arrived(1000).unwrap();
        assert_eq!(w.left, 0);
        assert!(w.arrived(1).is_err()); // line busy: not one byte more
        assert_eq!(w.adjust(), Some(1000));
        w.arrived(832).unwrap();
        assert_eq!(w.left, 168);
        assert_eq!(w.adjust(), Some(832));
        let mut w = Inbound::new(1000);
        w.arrived(400).unwrap();
        assert_eq!(w.adjust(), None); // 600 left: more than half
    }

    #[test]
    fn channel_outbound() {
        let mut o = Outbound {
            left: 40_000,
            max_packet: 32_768,
        };
        assert_eq!(o.room(100_000), 32_768);
        o.sent(32_768);
        assert_eq!(o.room(100_000), 7_232);
        o.sent(7_232);
        assert_eq!(o.room(100_000), 0);
        assert!(o.add(u32::MAX).is_ok());
        assert!(o.add(1).is_err());
    }
}
