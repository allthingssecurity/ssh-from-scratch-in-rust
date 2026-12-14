//! Chapter 10: a small SOCKS5 server (RFC 1928), for `conch exec -D`.
//!
//! SOCKS is how a program says "connect me to this host and port"
//! before its own bytes start. A browser, `curl` or `git` with a proxy
//! setting speaks it to conch on 127.0.0.1; conch reads where the
//! program wants to go and opens a "direct-tcpip" channel there.
//!
//! Only what that needs: version 5, no password (method 0), and the
//! CONNECT command, with an IPv4 address, a name, or an IPv6 address.
//!
//! Learning code: not audited, never for real secrets.

use std::io::{Read, Write};

/// RFC 1928 3: method 0, "NO AUTHENTICATION REQUIRED".
pub const NO_AUTH: u8 = 0x00;
/// RFC 1928 3: "NO ACCEPTABLE METHODS".
pub const NO_METHOD: u8 = 0xff;
/// RFC 1928 4: CMD 1, CONNECT.
pub const CONNECT: u8 = 0x01;
/// RFC 1928 6: reply codes.
pub const SUCCEEDED: u8 = 0x00;
pub const GENERAL_FAILURE: u8 = 0x01;
pub const COMMAND_NOT_SUPPORTED: u8 = 0x07;
pub const ADDRESS_NOT_SUPPORTED: u8 = 0x08;

/// What a program asked for: where to connect.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    pub host: String,
    pub port: u16,
}

/// RFC 1928 3, the greeting: VER 5, NMETHODS, then that many methods.
/// Returns the method conch picks: 0 if offered, else 0xff.
pub fn pick_method(greeting: &[u8]) -> Result<u8, String> {
    match greeting {
        [5, n, methods @ ..] if *n as usize == methods.len() && *n > 0 => {
            Ok(if methods.contains(&NO_AUTH) {
                NO_AUTH
            } else {
                NO_METHOD
            })
        }
        [5, ..] => Err("a SOCKS5 greeting with a wrong method count".into()),
        [v, ..] => Err(format!("SOCKS version {v}: conch speaks only 5")),
        [] => Err("an empty SOCKS greeting".into()),
    }
}

/// RFC 1928 4, the request: VER 5, CMD, RSV 0, ATYP, the address, and
/// the port in 2 bytes, biggest first. Err carries the reply code to
/// send back.
pub fn parse_request(req: &[u8]) -> Result<Request, (u8, String)> {
    let short = || (GENERAL_FAILURE, "a short SOCKS5 request".to_string());
    if req.len() < 4 || req[0] != 5 {
        return Err(short());
    }
    if req[1] != CONNECT {
        return Err((
            COMMAND_NOT_SUPPORTED,
            format!("SOCKS command {}: conch does only CONNECT (1)", req[1]),
        ));
    }
    let (host, rest) = match req[3] {
        // IPv4: 4 bytes
        1 if req.len() >= 8 => {
            let a = &req[4..8];
            (format!("{}.{}.{}.{}", a[0], a[1], a[2], a[3]), &req[8..])
        }
        // a name: 1 byte of length, then the name
        3 if req.len() >= 5 && req.len() >= 5 + req[4] as usize => {
            let n = req[4] as usize;
            let name = std::str::from_utf8(&req[5..5 + n])
                .map_err(|_| short())?
                .to_string();
            (name, &req[5 + n..])
        }
        // IPv6: 16 bytes
        4 if req.len() >= 20 => {
            let a: [u8; 16] = req[4..20].try_into().expect("16 bytes");
            (std::net::Ipv6Addr::from(a).to_string(), &req[20..])
        }
        1 | 3 | 4 => return Err(short()),
        t => {
            return Err((
                ADDRESS_NOT_SUPPORTED,
                format!("SOCKS address type {t}"),
            ));
        }
    };
    match rest {
        [hi, lo] => Ok(Request {
            host,
            port: u16::from_be_bytes([*hi, *lo]),
        }),
        _ => Err(short()),
    }
}

/// RFC 1928 6: VER 5, the reply code, RSV 0, then an address. conch
/// sends IPv4 0.0.0.0 port 0, as OpenSSH's `ssh -D` does: 10 bytes.
pub fn reply(code: u8) -> [u8; 10] {
    [5, code, 0, 1, 0, 0, 0, 0, 0, 0]
}

/// The bytes of one handshake, for the log: greeting, request.
pub struct Seen {
    pub greeting: Vec<u8>,
    pub request: Vec<u8>,
}

/// Reads the greeting, answers it, reads the request. The program then
/// waits for `reply`, which conch sends once the box has answered the
/// direct-tcpip open.
pub fn handshake<S: Read + Write>(
    s: &mut S,
) -> Result<(Request, Seen), String> {
    let io = |e: std::io::Error| format!("SOCKS: {e}");
    let mut greeting = vec![0u8; 2];
    s.read_exact(&mut greeting).map_err(io)?;
    let mut methods = vec![0u8; greeting[1] as usize];
    s.read_exact(&mut methods).map_err(io)?;
    greeting.extend_from_slice(&methods);
    let method = pick_method(&greeting)?;
    s.write_all(&[5, method]).map_err(io)?;
    if method == NO_METHOD {
        return Err("the program offered no method conch knows".into());
    }
    let mut request = vec![0u8; 5];
    s.read_exact(&mut request).map_err(io)?;
    let more = match request[3] {
        1 => 4 - 1 + 2,
        3 => request[4] as usize + 2,
        4 => 16 - 1 + 2,
        _ => 0,
    };
    let mut rest = vec![0u8; more];
    s.read_exact(&mut rest).map_err(io)?;
    request.extend_from_slice(&rest);
    match parse_request(&request) {
        Ok(r) => Ok((r, Seen { greeting, request })),
        Err((code, why)) => {
            let _ = s.write_all(&reply(code));
            Err(why)
        }
    }
}

/// Bytes as the log prints them: `05 01 00`.
pub fn hex_spaced(b: &[u8]) -> String {
    let h: Vec<String> = b.iter().map(|x| format!("{x:02x}")).collect();
    h.join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    // Section 10.5 by hand: curl's greeting, its request for
    // localhost:2290, and conch's two answers.
    #[test]
    fn socks_by_hand() {
        assert_eq!(pick_method(&[5, 1, 0]), Ok(NO_AUTH));
        assert_eq!(pick_method(&[5, 2, 0, 2]), Ok(NO_AUTH));
        assert_eq!(pick_method(&[5, 1, 2]), Ok(NO_METHOD));
        assert!(pick_method(&[4, 1, 0]).is_err());
        assert!(pick_method(&[5, 3, 0]).is_err());
        let mut req = vec![5, 1, 0, 3, 9];
        req.extend_from_slice(b"localhost");
        req.extend_from_slice(&[0x08, 0xf2]);
        assert_eq!(req.len(), 16);
        let r = parse_request(&req).unwrap();
        assert_eq!((r.host.as_str(), r.port), ("localhost", 2290));
        let ip = [5, 1, 0, 1, 127, 0, 0, 1, 0x08, 0xf2];
        assert_eq!(parse_request(&ip).unwrap().host, "127.0.0.1");
        assert_eq!(reply(SUCCEEDED).len(), 10);
    }

    #[test]
    fn socks_refusals() {
        // BIND (2) and UDP (3) are not CONNECT
        let e = parse_request(&[5, 2, 0, 1, 127, 0, 0, 1, 0, 80]);
        assert_eq!(e.unwrap_err().0, COMMAND_NOT_SUPPORTED);
        let e = parse_request(&[5, 1, 0, 9, 0, 0]);
        assert_eq!(e.unwrap_err().0, ADDRESS_NOT_SUPPORTED);
        // a name longer than the bytes that came: an error, no panic
        assert!(parse_request(&[5, 1, 0, 3, 200, b'a', 0, 80]).is_err());
        assert!(parse_request(&[5, 1, 0, 1, 127]).is_err());
        assert!(parse_request(&[]).is_err());
    }

    #[test]
    fn socks_handshake_over_a_stream() {
        // a fake program: its bytes in, conch's answers collected
        struct Fake(std::io::Cursor<Vec<u8>>, Vec<u8>);
        impl Read for Fake {
            fn read(&mut self, b: &mut [u8]) -> std::io::Result<usize> {
                self.0.read(b)
            }
        }
        impl Write for Fake {
            fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
                self.1.extend_from_slice(b);
                Ok(b.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let mut input = vec![5, 1, 0, 5, 1, 0, 3, 9];
        input.extend_from_slice(b"localhost");
        input.extend_from_slice(&[0x08, 0xf2]);
        let mut f = Fake(std::io::Cursor::new(input), Vec::new());
        let (r, seen) = handshake(&mut f).unwrap();
        assert_eq!((r.host.as_str(), r.port), ("localhost", 2290));
        assert_eq!((seen.greeting.len(), seen.request.len()), (3, 16));
        assert_eq!(f.1, vec![5, 0]);
    }
}
