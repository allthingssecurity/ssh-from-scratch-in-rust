//! Chapter 5: one direction of the connection, packet by packet: its
//! sequence number, and from NEWKEYS on its seal.
//!
//! RFC 4253 6.4: every packet has a sequence number, "initialized to
//! zero for the first packet" (the KEXINIT), one more for each packet
//! after it, never sent on the wire, and "never reset, even if
//! keys/algorithms are renegotiated". OpenSSH resets it at NEWKEYS only
//! when both KEXINITs ask for strict key exchange; conch's does not.

use crate::chachapoly::{self, ChaChaPoly, TAG_LEN};
use crate::packet::{self, MAX_PACKET, MIN_PADDING, Packet, PacketError};
use crate::random::Random;
use std::io::{Read, Write};

/// One direction: how many packets have gone before, and the seal.
pub struct Direction {
    /// The next packet's sequence number.
    pub seq: u32,
    seal: Option<ChaChaPoly>,
}

/// A packet as it was sent: before the seal, and on the wire.
pub struct Sent {
    pub seq: u32,
    /// length, padding_length, payload, padding: before the seal.
    pub plain: Vec<u8>,
    /// What crossed TCP (the same bytes as `plain` before NEWKEYS).
    pub wire: Vec<u8>,
}

/// A packet as it arrived, opened.
pub struct Received {
    pub seq: u32,
    pub packet: Packet,
    /// The first bytes as they crossed TCP, still sealed.
    pub wire: Vec<u8>,
}

impl Direction {
    /// A direction where `seq` packets have already passed.
    pub fn new(seq: u32) -> Direction {
        Direction { seq, seal: None }
    }

    /// RFC 4253 7.3: after NEWKEYS, every packet in this direction is
    /// sealed with the new key (C one way, D the other).
    pub fn start_sealing(&mut self, key: &[u8; chachapoly::KEY_LEN]) {
        self.seal = Some(ChaChaPoly::new(key));
    }

    pub fn is_sealed(&self) -> bool {
        self.seal.is_some()
    }

    /// What these 4 sealed bytes open to as a length under sequence
    /// number `seq`: how the other end reads them if it counts `seq`.
    pub fn length_as(&self, seq: u32, head: [u8; 4]) -> Option<u32> {
        let c = self.seal.as_ref()?;
        Some(u32::from_be_bytes(c.length(seq, head)))
    }

    /// Pads, seals (once NEWKEYS has passed) and sends one payload.
    pub fn send<W: Write>(
        &mut self,
        out: &mut W,
        payload: &[u8],
        rng: &mut Random,
    ) -> std::io::Result<Sent> {
        let seq = self.seq;
        let (plain, wire) = match &self.seal {
            None => {
                let p = packet::build(payload, rng)?;
                (p.clone(), p)
            }
            Some(c) => {
                let pad = rng.bytes(chachapoly::padding_len(payload.len()))?;
                let p = packet::frame(payload, &pad);
                let w = c.seal(seq, &p);
                (p, w)
            }
        };
        out.write_all(&wire)?;
        // RFC 4253 6.4: wraps to zero after 2^32 packets
        self.seq = seq.wrapping_add(1);
        Ok(Sent { seq, plain, wire })
    }

    /// Reads one packet; once sealed, checks its tag and opens it.
    pub fn read<R: Read>(
        &mut self,
        inp: &mut R,
    ) -> Result<Received, PacketError> {
        let seq = self.seq;
        let Some(c) = &self.seal else {
            let p = packet::read(inp, 0)?;
            self.seq = seq.wrapping_add(1);
            let mut wire = (p.packet_length).to_be_bytes().to_vec();
            wire.push(p.padding_length);
            return Ok(Received {
                seq,
                packet: p,
                wire,
            });
        };
        // The draft, section 7: the length first, with the second half.
        let mut head = [0u8; 4];
        fill(inp, &mut head, 0)?;
        let len = u32::from_be_bytes(c.length(seq, head)) as usize;
        let bad = |s: String| Err(PacketError::Bad(s));
        if 4 + len > MAX_PACKET {
            return bad(format!("sealed length {len}: more than {MAX_PACKET}"));
        }
        if len < 8 || !len.is_multiple_of(chachapoly::BLOCK) {
            return bad(format!("sealed length {len}: not a multiple of 8"));
        }
        let mut sealed = head.to_vec();
        sealed.resize(4 + len + TAG_LEN, 0);
        fill(inp, &mut sealed[4..], 4)?;
        let plain = c.open(seq, &sealed).map_err(|e| {
            PacketError::Bad(format!("sequence number {seq}: {e}"))
        })?;
        let pad = plain[4] as usize;
        if pad < MIN_PADDING || pad + 1 >= len {
            return bad(format!("{pad} bytes of padding in {len}"));
        }
        self.seq = seq.wrapping_add(1);
        let packet = Packet {
            packet_length: len as u32,
            padding_length: plain[4],
            payload: plain[5..4 + len - pad].to_vec(),
            padding: plain[4 + len - pad..].to_vec(),
            mac: sealed[4 + len..].to_vec(),
        };
        Ok(Received {
            seq,
            packet,
            wire: sealed,
        })
    }
}

/// read_exact, but a closed connection says how far it got.
fn fill<R: Read>(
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

    // Both ends of one direction, as two Directions that count alike.
    #[test]
    fn transport_sealed_round_trip() {
        let key = [9u8; 64];
        let mut rng = Random::seeded(5);
        let (mut a, mut b) = (Direction::new(2), Direction::new(2));
        // NEWKEYS in clear: 16 bytes, sequence number 2
        let mut wire = Vec::new();
        let s = a.send(&mut wire, &[21], &mut rng).unwrap();
        assert_eq!((s.seq, s.wire.len()), (2, 16));
        let r = b.read(&mut &wire[..]).unwrap();
        assert_eq!((r.seq, r.packet.payload.clone()), (2, vec![21]));
        a.start_sealing(&key);
        b.start_sealing(&key);
        // SERVICE_REQUEST "ssh-userauth": 17 bytes of payload, 44 sealed
        let mut req = vec![5, 0, 0, 0, 12];
        req.extend_from_slice(b"ssh-userauth");
        let mut wire = Vec::new();
        let s = a.send(&mut wire, &req, &mut rng).unwrap();
        assert_eq!((s.seq, s.plain.len(), s.wire.len()), (3, 28, 44));
        assert_eq!(&s.plain[..5], &[0, 0, 0, 24, 6]);
        let r = b.read(&mut &wire[..]).unwrap();
        assert_eq!((r.seq, r.packet.payload.clone()), (3, req));
        assert_eq!(a.seq, 4);
        assert_eq!(b.seq, 4);
    }

    // Dhruv's count from zero: the tag is made for nonce 0, the other
    // end checks it with nonce 3.
    #[test]
    fn transport_counts_must_agree() {
        let key = [9u8; 64];
        let mut rng = Random::seeded(5);
        let (mut a, mut b) = (Direction::new(0), Direction::new(3));
        a.start_sealing(&key);
        b.start_sealing(&key);
        let mut wire = Vec::new();
        a.send(&mut wire, &[5, 0, 0, 0, 0], &mut rng).unwrap();
        // the length opens to garbage, or the tag does not match
        assert!(b.read(&mut &wire[..]).is_err());
    }
}
