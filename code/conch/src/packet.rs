//! Chapter 2: the binary packet (RFC 4253, section 6).
//!
//! ```text
//! uint32    packet_length   (everything after it, except the MAC)
//! byte      padding_length
//! byte[n1]  payload         (n1 = packet_length - padding_length - 1)
//! byte[n2]  random padding  (n2 = padding_length, at least 4)
//! byte[m]   mac             (m = 0 until the two sides share a key)
//! ```
//!
//! The first four fields together are a multiple of 8 bytes (or of the
//! cipher's block size, if that is larger). Every size the book prints
//! is the whole packet as it crosses TCP: 4 + packet_length + m.

use crate::random::Random;
use std::fmt;
use std::io::Read;

/// RFC 4253 6: "a multiple of the cipher block size or 8, whichever is
/// larger". Before any cipher is running, 8.
pub const BLOCK: usize = 8;
/// RFC 4253 6: "There MUST be at least four bytes of padding."
pub const MIN_PADDING: usize = 4;
/// RFC 4253 6.1: every side must accept packets of 35,000 bytes; conch
/// refuses anything larger before it reads it.
pub const MAX_PACKET: usize = 35000;

/// How many padding bytes a payload of `payload_len` bytes needs: the
/// fewest, at least 4, that bring 4 + 1 + payload + padding to a
/// multiple of `block`.
pub fn padding_len(payload_len: usize, block: usize) -> usize {
    let unpadded = 4 + 1 + payload_len;
    let mut pad = block - unpadded % block;
    if pad < MIN_PADDING {
        pad += block;
    }
    pad
}

/// Puts a payload and its padding into a packet, as they are: no rule
/// is checked here. `build` is the one conch uses.
pub fn frame(payload: &[u8], padding: &[u8]) -> Vec<u8> {
    let packet_length = 1 + payload.len() + padding.len();
    let mut out = Vec::with_capacity(4 + packet_length);
    out.extend_from_slice(&(packet_length as u32).to_be_bytes());
    out.push(padding.len() as u8);
    out.extend_from_slice(payload);
    out.extend_from_slice(padding);
    out
}

/// A packet with the padding RFC 4253 6 asks for, filled with random
/// bytes. No MAC yet: there is no key to make one with.
pub fn build(payload: &[u8], rng: &mut Random) -> std::io::Result<Vec<u8>> {
    let padding = rng.bytes(padding_len(payload.len(), BLOCK))?;
    Ok(frame(payload, &padding))
}

/// One packet, taken apart.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Packet {
    pub packet_length: u32,
    pub padding_length: u8,
    pub payload: Vec<u8>,
    pub padding: Vec<u8>,
    pub mac: Vec<u8>,
}

impl Packet {
    /// The size on the wire: the length field, what it counts, the MAC.
    pub fn wire_len(&self) -> usize {
        4 + self.packet_length as usize + self.mac.len()
    }

    /// The message type: the payload's first byte.
    pub fn msg_type(&self) -> u8 {
        self.payload[0]
    }
}

#[derive(Debug)]
pub enum PacketError {
    /// The connection ended; `got` bytes of a packet had arrived.
    Closed {
        got: usize,
    },
    /// The bytes break a rule of RFC 4253 6.
    Bad(String),
    Io(std::io::Error),
}

impl fmt::Display for PacketError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            PacketError::Closed { got: 0 } => write!(f, "connection closed"),
            PacketError::Closed { got } => {
                write!(f, "connection closed {got} bytes into a packet")
            }
            PacketError::Bad(s) => write!(f, "bad packet: {s}"),
            PacketError::Io(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for PacketError {}

impl From<std::io::Error> for PacketError {
    fn from(e: std::io::Error) -> Self {
        PacketError::Io(e)
    }
}

/// Checks the first 5 bytes of a packet; returns packet_length.
fn check_head(head: &[u8; 5], block: usize) -> Result<usize, PacketError> {
    let len = u32::from_be_bytes([head[0], head[1], head[2], head[3]]);
    let len = len as usize;
    let pad = head[4] as usize;
    let bad = |s: String| Err(PacketError::Bad(s));
    if 4 + len > MAX_PACKET {
        return bad(format!("{} bytes, more than {MAX_PACKET}", 4 + len));
    }
    if !(4 + len).is_multiple_of(block) {
        return bad(format!("4 + {len} is not a multiple of {block}"));
    }
    if pad < MIN_PADDING {
        return bad(format!("{pad} bytes of padding, fewer than 4"));
    }
    if pad + 1 >= len {
        return bad(format!("{pad} bytes of padding leave no payload"));
    }
    Ok(len)
}

/// Splits one packet off the front of `buf`, if a whole one is there.
/// Returns the packet and how many bytes it used.
pub fn parse(
    buf: &[u8],
    mac_len: usize,
) -> Result<Option<(Packet, usize)>, PacketError> {
    if buf.len() < 5 {
        return Ok(None);
    }
    let head: [u8; 5] = [buf[0], buf[1], buf[2], buf[3], buf[4]];
    let len = check_head(&head, BLOCK)?;
    let total = 4 + len + mac_len;
    if buf.len() < total {
        return Ok(None);
    }
    let pad = head[4] as usize;
    let p = Packet {
        packet_length: len as u32,
        padding_length: head[4],
        payload: buf[5..4 + len - pad].to_vec(),
        padding: buf[4 + len - pad..4 + len].to_vec(),
        mac: buf[4 + len..total].to_vec(),
    };
    Ok(Some((p, total)))
}

/// Reads exactly one packet from a stream.
pub fn read<R: Read>(r: &mut R, mac_len: usize) -> Result<Packet, PacketError> {
    let mut head = [0u8; 5];
    read_all(r, &mut head, 0)?;
    let len = check_head(&head, BLOCK)?;
    let mut rest = vec![0u8; len - 1 + mac_len];
    read_all(r, &mut rest, 5)?;
    let mut buf = head.to_vec();
    buf.extend_from_slice(&rest);
    match parse(&buf, mac_len)? {
        Some((p, _)) => Ok(p),
        None => Err(PacketError::Bad("short packet".into())),
    }
}

/// read_exact, but a closed connection says how far it got.
fn read_all<R: Read>(
    r: &mut R,
    buf: &mut [u8],
    before: usize,
) -> Result<(), PacketError> {
    let mut got = 0;
    while got < buf.len() {
        match r.read(&mut buf[got..]) {
            Ok(0) => return Err(PacketError::Closed { got: before + got }),
            Ok(n) => got += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(PacketError::Io(e)),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    // Sizes measured in research/lab-probe.md 2.2 and worked in the
    // chapter (code/ch02-packets/byhand.py).
    #[test]
    fn padding_rule() {
        assert_eq!(padding_len(1026, 8), 9); // OpenSSH's KEXINIT: 1,040
        assert_eq!(padding_len(1656, 8), 11); // ssh's KEXINIT: 1,672
        assert_eq!(padding_len(1, 8), 10); // the 16-byte smallest packet
        assert_eq!(padding_len(156, 8), 7); // conch's KEXINIT: 168
        for n in 1..2000 {
            let p = padding_len(n, 8);
            assert!((4..4 + 8).contains(&p));
            assert_eq!((5 + n + p) % 8, 0);
        }
    }

    #[test]
    fn build_and_parse() {
        let mut rng = Random::seeded(1);
        let pkt = build(&[20; 1026], &mut rng).unwrap();
        assert_eq!(pkt.len(), 1040);
        assert_eq!(&pkt[..5], &[0, 0, 4, 0x0c, 9]);
        let (p, used) = parse(&pkt, 0).unwrap().unwrap();
        assert_eq!(used, 1040);
        assert_eq!(p.wire_len(), 1040);
        assert_eq!(p.payload.len(), 1026);
        assert_eq!(p.msg_type(), 20);
        assert!(parse(&pkt[..1039], 0).unwrap().is_none());
        let mut cursor = &pkt[..];
        assert_eq!(read(&mut cursor, 0).unwrap(), p);
    }

    #[test]
    fn broken_rules() {
        // Dhruv's packet: no padding at all, 161 bytes
        let pkt = frame(&[20; 156], &[]);
        assert_eq!(pkt.len(), 161);
        let e = parse(&pkt, 0).unwrap_err().to_string();
        assert_eq!(e, "bad packet: 4 + 157 is not a multiple of 8");
        // a multiple of 8, but only 3 bytes of padding
        let e = parse(&frame(&[20; 8], &[0; 3]), 0).unwrap_err();
        assert!(e.to_string().contains("fewer than 4"));
        // a length far beyond 35,000
        let e = parse(&[0x7f, 0, 0, 0, 4, 0, 0, 0], 0).unwrap_err();
        assert!(e.to_string().contains("more than 35000"));
        // the stream ends halfway
        let pkt = build(&[20; 30], &mut Random::seeded(1)).unwrap();
        let mut cut = &pkt[..20];
        match read(&mut cut, 0) {
            Err(PacketError::Closed { got }) => assert_eq!(got, 20),
            other => panic!("{other:?}"),
        }
    }
}
