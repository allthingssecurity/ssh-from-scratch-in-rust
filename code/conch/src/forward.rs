//! Chapter 10: port forwarding (RFC 4254 7): a TCP connection carried
//! inside the SSH connection as a channel. This file only builds and
//! takes apart the messages; `tunnel.rs` (the client) and `server.rs`
//! (the box) move the bytes.
//!
//! Three messages:
//! - "direct-tcpip" (7.2): a CHANNEL_OPEN from the client, "connect to
//!   this host and port for me, and join the call to this channel" (-L,
//!   -D, and a jump host);
//! - "tcpip-forward" (7.1): a GLOBAL_REQUEST from the client, "listen on
//!   this address and port on your side, and tell me about every call"
//!   (-R);
//! - "forwarded-tcpip" (7.2): the CHANNEL_OPEN the server sends for each
//!   call that comes in on such a port.
//!
//! Learning code: not audited, never for real secrets.

use crate::msg::{
    CHANNEL_OPEN, CHANNEL_OPEN_CONFIRMATION, CHANNEL_OPEN_FAILURE,
    GLOBAL_REQUEST, REQUEST_FAILURE, REQUEST_SUCCESS,
};
use crate::wire::{Reader, WireError, Writer};

pub const DIRECT_TCPIP: &str = "direct-tcpip";
pub const FORWARDED_TCPIP: &str = "forwarded-tcpip";
pub const TCPIP_FORWARD: &str = "tcpip-forward";
pub const CANCEL_TCPIP_FORWARD: &str = "cancel-tcpip-forward";

/// RFC 4254 5.1: reason 1, SSH_OPEN_ADMINISTRATIVELY_PROHIBITED.
pub const PROHIBITED: u32 = 1;
/// RFC 4254 5.1: reason 2, SSH_OPEN_CONNECT_FAILED.
pub const CONNECT_FAILED: u32 = 2;

/// A host and a port, as the messages carry them: a string and a
/// uint32 (a port fits in 16 bits; the field has 32).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostPort {
    pub host: String,
    pub port: u32,
}

impl HostPort {
    pub fn new(host: &str, port: u16) -> HostPort {
        HostPort {
            host: host.to_string(),
            port: port as u32,
        }
    }
}

impl std::fmt::Display for HostPort {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(f, "{}:{}", self.host, self.port)
    }
}

/// RFC 4254 7.2: "open a channel joined to a TCP call to `to`; the
/// call came from `from`". The client sends it.
pub fn direct_tcpip(
    ours: u32,
    window: u32,
    max_packet: u32,
    to: &HostPort,
    from: &HostPort,
) -> Vec<u8> {
    open(DIRECT_TCPIP, ours, window, max_packet, to, from)
}

/// RFC 4254 7.2: "a call came in on the port you asked me to listen
/// on (`listened`), from `from`". The server sends it.
pub fn forwarded_tcpip(
    ours: u32,
    window: u32,
    max_packet: u32,
    listened: &HostPort,
    from: &HostPort,
) -> Vec<u8> {
    open(FORWARDED_TCPIP, ours, window, max_packet, listened, from)
}

fn open(
    kind: &str,
    ours: u32,
    window: u32,
    max_packet: u32,
    a: &HostPort,
    b: &HostPort,
) -> Vec<u8> {
    let mut w = Writer::new();
    w.byte(CHANNEL_OPEN).string(kind.as_bytes());
    w.uint32(ours).uint32(window).uint32(max_packet);
    w.string(a.host.as_bytes()).uint32(a.port);
    w.string(b.host.as_bytes()).uint32(b.port);
    w.finish()
}

/// RFC 4254 7.1: "listen on `at` for me" (want reply: TRUE), or, as
/// "cancel-tcpip-forward", "stop listening there".
pub fn tcpip_forward(name: &str, at: &HostPort) -> Vec<u8> {
    let mut w = Writer::new();
    w.byte(GLOBAL_REQUEST).string(name.as_bytes()).boolean(true);
    w.string(at.host.as_bytes()).uint32(at.port);
    w.finish()
}

/// RFC 4254 4 and 7.1: "yes"; with the port the server picked when the
/// client asked for port 0, and nothing more otherwise.
pub fn request_success(bound: Option<u32>) -> Vec<u8> {
    let mut w = Writer::new();
    w.byte(REQUEST_SUCCESS);
    if let Some(p) = bound {
        w.uint32(p);
    }
    w.finish()
}

/// RFC 4254 5.1: "opened": the receiver's number, ours, our window.
pub fn open_confirmation(
    theirs: u32,
    ours: u32,
    window: u32,
    max_packet: u32,
) -> Vec<u8> {
    let mut w = Writer::new();
    w.byte(CHANNEL_OPEN_CONFIRMATION)
        .uint32(theirs)
        .uint32(ours);
    w.uint32(window).uint32(max_packet);
    w.finish()
}

/// RFC 4254 5.1: "not opened", a reason code and a sentence.
pub fn open_failure(theirs: u32, reason: u32, text: &str) -> Vec<u8> {
    let mut w = Writer::new();
    w.byte(CHANNEL_OPEN_FAILURE).uint32(theirs).uint32(reason);
    w.string(text.as_bytes()).string(b"");
    w.finish()
}

/// A CHANNEL_OPEN, taken apart. `ends` is filled for the two kinds of
/// this chapter: (where to connect, or where the call came in; where
/// it came from).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Open {
    pub kind: String,
    pub theirs: u32,
    pub window: u32,
    pub max_packet: u32,
    pub ends: Option<(HostPort, HostPort)>,
}

impl Open {
    /// Takes apart a payload of type 90; any other type is Ok(None).
    pub fn decode(payload: &[u8]) -> Result<Option<Open>, WireError> {
        let mut r = Reader::new(payload);
        if r.byte("message type")? != CHANNEL_OPEN {
            return Ok(None);
        }
        let kind = text(r.string("channel type")?);
        let theirs = r.uint32("sender channel")?;
        let window = r.uint32("initial window size")?;
        let max_packet = r.uint32("maximum packet size")?;
        let ends = if kind == DIRECT_TCPIP || kind == FORWARDED_TCPIP {
            let a = host_port(&mut r, "host", "port")?;
            let b = host_port(&mut r, "originator address", "originator port")?;
            r.end("CHANNEL_OPEN")?;
            Some((a, b))
        } else {
            None
        };
        Ok(Some(Open {
            kind,
            theirs,
            window,
            max_packet,
            ends,
        }))
    }
}

/// The answer to a global request: Some(Ok(port)) for REQUEST_SUCCESS
/// (the port only when the server picked it), Some(Err(())) for
/// REQUEST_FAILURE, None for any other type.
pub type GlobalReply = Option<Result<Option<u32>, ()>>;

pub fn global_reply(payload: &[u8]) -> Result<GlobalReply, WireError> {
    let mut r = Reader::new(payload);
    match r.byte("message type")? {
        REQUEST_SUCCESS => {
            let port = if r.remaining() >= 4 {
                Some(r.uint32("port that was bound")?)
            } else {
                None
            };
            r.end("REQUEST_SUCCESS")?;
            Ok(Some(Ok(port)))
        }
        REQUEST_FAILURE => Ok(Some(Err(()))),
        _ => Ok(None),
    }
}

/// A "tcpip-forward" or "cancel-tcpip-forward" request, taken apart:
/// (its name, want reply, the address and port to listen on). None for
/// any other global request.
pub fn decode_forward_request(
    payload: &[u8],
) -> Result<Option<(String, bool, HostPort)>, WireError> {
    let mut r = Reader::new(payload);
    if r.byte("message type")? != GLOBAL_REQUEST {
        return Ok(None);
    }
    let name = text(r.string("request name")?);
    let want = r.boolean("want reply")?;
    if name != TCPIP_FORWARD && name != CANCEL_TCPIP_FORWARD {
        return Ok(None);
    }
    let at = host_port(&mut r, "address to bind", "port number to bind")?;
    r.end("tcpip-forward")?;
    Ok(Some((name, want, at)))
}

fn host_port(
    r: &mut Reader,
    host: &str,
    port: &str,
) -> Result<HostPort, WireError> {
    Ok(HostPort {
        host: text(r.string(host)?),
        port: r.uint32(port)?,
    })
}

fn text(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

/// One -L or -R, as OpenSSH's `ssh` writes it:
/// `[bind_address:]port:host:hostport`. Without a bind address the
/// listening end is 127.0.0.1: only programs on that machine can call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Spec {
    pub listen: HostPort,
    pub to: HostPort,
}

pub fn parse_spec(s: &str) -> Result<Spec, String> {
    let parts: Vec<&str> = s.split(':').collect();
    let (bind, rest) = match parts.len() {
        3 => ("127.0.0.1", &parts[..]),
        4 => (parts[0], &parts[1..]),
        _ => return Err(format!("{s}: not [bind_address:]port:host:hostport")),
    };
    let port = |p: &str| -> Result<u16, String> {
        p.parse().map_err(|_| format!("{s}: {p} is not a port"))
    };
    Ok(Spec {
        listen: HostPort::new(bind, port(rest[0])?),
        to: HostPort::new(rest[1], port(rest[2])?),
    })
}

/// One -D: `[bind_address:]port`, the SOCKS port.
pub fn parse_socks(s: &str) -> Result<HostPort, String> {
    let (bind, port) = match s.rsplit_once(':') {
        Some((b, p)) => (b, p),
        None => ("127.0.0.1", s),
    };
    let p: u16 = port.parse().map_err(|_| format!("{s}: not a port"))?;
    Ok(HostPort::new(bind, p))
}

/// One -J: `[user@]host[:port]`.
pub fn parse_jump(s: &str) -> Result<(Option<String>, String, u16), String> {
    let (user, rest) = match s.rsplit_once('@') {
        Some((u, r)) => (Some(u.to_string()), r),
        None => (None, s),
    };
    let (host, port) = match rest.rsplit_once(':') {
        Some((h, p)) => {
            (h, p.parse().map_err(|_| format!("{s}: {p} is not a port"))?)
        }
        None => (rest, 22),
    };
    Ok((user, host.to_string(), port))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chachapoly::padding_len;
    use crate::channel::{MAX_PACKET, WINDOW};

    fn sealed(payload: usize) -> usize {
        4 + 1 + payload + padding_len(payload) + 16
    }

    // The sizes section 10.3 and 10.4 work by hand (byhand.py).
    #[test]
    fn forward_sizes() {
        let here = HostPort::new("127.0.0.1", 2290);
        let from = HostPort::new("127.0.0.1", 50000);
        let d = direct_tcpip(1, WINDOW, MAX_PACKET, &here, &from);
        assert_eq!((d.len(), sealed(d.len())), (63, 92));
        let f = forwarded_tcpip(0, WINDOW, MAX_PACKET, &here, &from);
        assert_eq!((f.len(), sealed(f.len())), (66, 92));
        let g = tcpip_forward(TCPIP_FORWARD, &HostPort::new("127.0.0.1", 2291));
        assert_eq!((g.len(), sealed(g.len())), (36, 68));
        assert_eq!(sealed(request_success(None).len()), 28);
        assert_eq!(request_success(Some(2291)).len(), 5);
        assert_eq!(
            sealed(open_confirmation(0, 1, WINDOW, MAX_PACKET).len()),
            44
        );
    }

    #[test]
    fn forward_direct_tcpip_bytes() {
        let d = direct_tcpip(
            1,
            WINDOW,
            MAX_PACKET,
            &HostPort::new("127.0.0.1", 2290),
            &HostPort::new("127.0.0.1", 50000),
        );
        assert_eq!(&d[..5], &[90, 0, 0, 0, 12]);
        assert_eq!(&d[5..17], b"direct-tcpip");
        // the port 2290 = 8 × 256 + 242: 00 00 08 f2
        assert_eq!(&d[42..46], &[0, 0, 0x08, 0xf2]);
        let o = Open::decode(&d).unwrap().unwrap();
        assert_eq!(o.kind, DIRECT_TCPIP);
        assert_eq!(o.theirs, 1);
        let (to, from) = o.ends.unwrap();
        assert_eq!(
            (to.to_string(), from.port),
            ("127.0.0.1:2290".into(), 50000)
        );
        // short and wrong: errors, never panics
        assert!(Open::decode(&d[..40]).is_err());
        assert_eq!(Open::decode(&[91, 0]), Ok(None));
    }

    #[test]
    fn forward_global_messages() {
        let g = tcpip_forward(TCPIP_FORWARD, &HostPort::new("0.0.0.0", 2291));
        let (name, want, at) = decode_forward_request(&g).unwrap().unwrap();
        assert_eq!((name.as_str(), want), (TCPIP_FORWARD, true));
        assert_eq!(at, HostPort::new("0.0.0.0", 2291));
        assert_eq!(global_reply(&[81]), Ok(Some(Ok(None))));
        assert_eq!(
            global_reply(&[81, 0, 0, 8, 0xf3]),
            Ok(Some(Ok(Some(2291))))
        );
        assert_eq!(global_reply(&[82]), Ok(Some(Err(()))));
        assert_eq!(global_reply(&[94]), Ok(None));
        assert!(global_reply(&[81, 0, 0]).is_err());
    }

    #[test]
    fn forward_specs() {
        let s = parse_spec("2292:127.0.0.1:2290").unwrap();
        assert_eq!(s.listen, HostPort::new("127.0.0.1", 2292));
        assert_eq!(s.to, HostPort::new("127.0.0.1", 2290));
        let s = parse_spec("0.0.0.0:2291:127.0.0.1:2223").unwrap();
        assert_eq!(s.listen.host, "0.0.0.0");
        assert!(parse_spec("2292:x").is_err());
        assert!(parse_spec("99999:x:1").is_err());
        assert_eq!(
            parse_socks("2293").unwrap(),
            HostPort::new("127.0.0.1", 2293)
        );
        let j = parse_jump("kavya@127.0.0.1:2222").unwrap();
        assert_eq!(j, (Some("kavya".into()), "127.0.0.1".into(), 2222));
    }
}
