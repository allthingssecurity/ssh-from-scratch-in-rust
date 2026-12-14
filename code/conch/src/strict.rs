//! Chapter 16: strict key exchange, the answer to Terrapin
//! (CVE-2023-48795). OpenSSH added it in 9.6 (18 December 2023); the
//! IETF draft draft-ietf-sshm-strict-kex-03 (17 November 2026) writes it
//! down. It changes two things, and only when both sides' first KEXINITs
//! ask for it:
//!
//!   - before the first NEWKEYS, only the key exchange's own messages
//!     may arrive, each the expected number of times, and the first one
//!     must be the KEXINIT (draft 3.2); an IGNORE or a DEBUG there ends
//!     the connection;
//!   - after every NEWKEYS a side sends, its sequence number for that
//!     direction starts again at 0, and the same for every NEWKEYS it
//!     reads (draft 3.3).
//!
//! Learning code: not audited, never for real secrets.

use crate::connect::Log;
use crate::kexinit::KexInit;
use crate::msg;
use crate::transport::{Direction, Received};
use crate::wire::Reader;
use std::io::Read;

/// The client's markers on the key exchange menu (draft 3.1): the
/// standard name, then OpenSSH's pre-standard one. Not methods: "I can
/// do strict KEX". conch offers both, as the draft advises.
pub const CLIENT: [&str; 2] = ["kex-strict-c", "kex-strict-c-v00@openssh.com"];
/// The server's markers.
pub const SERVER: [&str; 2] = ["kex-strict-s", "kex-strict-s-v00@openssh.com"];

/// What conch's own first KEXINIT says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Offer {
    /// Both markers: strict KEX if the other side's KEXINIT has its own.
    Ask,
    /// No markers (`--no-strict`): conch as chapter 15 left it.
    No,
    /// Dhruv's way (`--reset-alone`): no markers, and the counts reset
    /// at NEWKEYS anyway, whatever the other side does.
    Alone,
}

/// Adds the two markers to the end of a first KEXINIT's key exchange
/// menu: the client's or the server's.
pub fn offer(mut k: KexInit, client: bool) -> KexInit {
    let names = if client { CLIENT } else { SERVER };
    k.menus[0].extend(names.iter().map(|s| s.to_string()));
    k
}

/// Draft 3.1: strict when the client's first KEXINIT names the client
/// marker and the server's the matching server marker: both standard,
/// or both pre-standard. One of each is not enough.
pub fn agreed(client: &KexInit, server: &KexInit) -> bool {
    let has = |k: &KexInit, name: &str| k.menus[0].iter().any(|n| n == name);
    (0..2).any(|i| has(client, CLIENT[i]) && has(server, SERVER[i]))
}

/// Draft 3.3: after a NEWKEYS goes out or comes in, that direction's
/// count starts again at 0. Without strict KEX it runs on (RFC 4253
/// 6.4: "never reset").
pub fn reset(dir: &mut Direction, strict: bool) {
    if strict {
        dir.seq = 0;
    }
}

/// The next packet of the key exchange, before the first NEWKEYS.
///
/// RFC 4253 11.2 and 11.3: an IGNORE or a DEBUG may come "at any time"
/// and is passed over, but it is a packet, so it takes a sequence
/// number. Under strict KEX (`Some(true)`), it ends the login instead.
/// `None`: the KEXINITs are not both in yet; the caller checks later
/// that nothing came before the first KEXINIT (`passed` counts them).
pub fn kex_read<R: Read>(
    dir: &mut Direction,
    inp: &mut R,
    strict: Option<bool>,
    passed: &mut u32,
    log: &Log,
) -> Result<Received, String> {
    loop {
        let r = dir.read(inp).map_err(|e| e.to_string())?;
        let t = r.packet.msg_type();
        if t == msg::DISCONNECT {
            log.short(false, Some(r.seq), r.packet.wire_len(), &msg::label(t));
            return Err(hung_up(&r.packet.payload));
        }
        if t != msg::IGNORE && t != msg::DEBUG {
            return Ok(r);
        }
        if strict == Some(true) {
            log.short(false, Some(r.seq), r.packet.wire_len(), &msg::label(t));
            return Err(violation(t, r.seq));
        }
        log.short(
            false,
            Some(r.seq),
            r.packet.wire_len(),
            &format!("{}, passed over", msg::label(t)),
        );
        *passed += 1;
    }
}

/// Draft 3.2: the first packet from the other side must be its KEXINIT.
/// Called once both KEXINITs are in, with what came before it.
pub fn first_was_kexinit(strict: bool, before: u32) -> Result<(), String> {
    if strict && before > 0 {
        return Err(format!(
            "strict KEX: {before} packet(s) came before the first KEXINIT"
        ));
    }
    Ok(())
}

/// RFC 4253 11.1: a DISCONNECT's reason code and its sentence.
fn hung_up(payload: &[u8]) -> String {
    let mut r = Reader::new(payload);
    let _ = r.byte("type");
    match (r.uint32("reason"), r.string("description")) {
        (Ok(code), Ok(text)) => format!(
            "the other side hung up before NEWKEYS: reason {code}, \"{}\"",
            String::from_utf8_lossy(text)
        ),
        _ => "the other side hung up before NEWKEYS".to_string(),
    }
}

fn violation(t: u8, seq: u32) -> String {
    format!(
        "strict KEX: {} as packet {seq}, before the first NEWKEYS; \
         conch hangs up",
        msg::label(t)
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::random::Random;
    use std::time::Instant;

    fn menu(names: &[&str]) -> KexInit {
        let mut k = KexInit::conch([0; 16]);
        k.menus[0] = names.iter().map(|s| s.to_string()).collect();
        k
    }

    #[test]
    fn strict_needs_a_matching_pair() {
        let c = offer(menu(&["curve25519-sha256"]), true);
        let s = offer(menu(&["curve25519-sha256"]), false);
        assert!(agreed(&c, &s));
        // OpenSSH 10.5p1 sends only the pre-standard names
        let old_c = menu(&["x", "kex-strict-c-v00@openssh.com"]);
        let old_s = menu(&["x", "kex-strict-s-v00@openssh.com"]);
        assert!(agreed(&old_c, &s) && agreed(&c, &old_s));
        // draft 3.1: one standard name and one pre-standard: no
        let new_c = menu(&["x", "kex-strict-c"]);
        assert!(!agreed(&new_c, &old_s));
        // a client marker on the server's menu means nothing
        assert!(!agreed(&c, &menu(&["x", "kex-strict-c"])));
        assert!(!agreed(&menu(&["curve25519-sha256"]), &s));
    }

    #[test]
    fn strict_sizes() {
        // conch's client KEXINIT payload: 189 bytes in chapter 14, plus
        // ",kex-strict-c" (13) and ",kex-strict-c-v00@openssh.com" (29)
        let k = offer(KexInit::conch_client([0; 16]), true);
        assert_eq!(k.encode().len(), 189 + 13 + 29);
    }

    // An IGNORE before NEWKEYS: passed over and counted without strict
    // KEX, the end of the login with it.
    #[test]
    fn strict_ignore_before_newkeys() {
        let mut rng = Random::seeded(16);
        let mut wire = Vec::new();
        let mut out = Direction::new(1);
        out.send(&mut wire, &[msg::IGNORE, 0, 0, 0, 0], &mut rng)
            .unwrap();
        out.send(&mut wire, &[msg::NEWKEYS], &mut rng).unwrap();
        let log = Log {
            on: false,
            start: Instant::now(),
            me: String::new(),
            peer: String::new(),
            watcher: "Nikhil",
        };
        let mut passed = 0;
        let mut dir = Direction::new(1);
        let r =
            kex_read(&mut dir, &mut &wire[..], Some(false), &mut passed, &log)
                .unwrap();
        assert_eq!((r.seq, r.packet.msg_type(), passed), (2, msg::NEWKEYS, 1));
        let mut dir = Direction::new(1);
        match kex_read(&mut dir, &mut &wire[..], Some(true), &mut 0, &log) {
            Err(e) => assert!(e.contains("(IGNORE) as packet 1"), "{e}"),
            Ok(_) => panic!("strict KEX passed an IGNORE over"),
        }
        reset(&mut dir, true);
        assert_eq!(dir.seq, 0);
    }
}
