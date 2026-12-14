//! Chapter 12: the agent protocol (RFC 9987, May 2026).
//!
//! An agent is a program that holds opened private keys and signs with
//! them for other programs, which never see the keys. It listens on a
//! Unix socket, a file-like name on one machine; the environment
//! variable SSH_AUTH_SOCK names it (RFC 9987 6). Every message, both
//! ways, is (RFC 9987 5):
//!
//!   uint32  length   of what follows
//!   byte    type
//!   ...     the contents
//!
//! The requests conch's agent answers, and the answers (RFC 9987 8.1):
//!
//!   11 REQUEST_IDENTITIES             -> 12 IDENTITIES_ANSWER
//!   13 SIGN_REQUEST blob, data, flags -> 14 SIGN_RESPONSE signature
//!   17 ADD_IDENTITY key, comment      -> 6 SUCCESS or 5 FAILURE
//!   18 REMOVE_IDENTITY blob           -> 6 SUCCESS or 5 FAILURE
//!   19 REMOVE_ALL_IDENTITIES          -> 6 SUCCESS
//!   anything else (LOCK, constraints, extensions) -> 5 FAILURE
//!
//! Learning code: not audited, never for real secrets.

use crate::ed25519::{self, SigningKey};
use crate::hostkey::{self, ED25519, HostKey};
use crate::wire::{Reader, WireError, Writer};
use std::io::{self, Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::{Arc, Mutex};

pub const FAILURE: u8 = 5;
pub const SUCCESS: u8 = 6;
pub const REQUEST_IDENTITIES: u8 = 11;
pub const IDENTITIES_ANSWER: u8 = 12;
pub const SIGN_REQUEST: u8 = 13;
pub const SIGN_RESPONSE: u8 = 14;
pub const ADD_IDENTITY: u8 = 17;
pub const REMOVE_IDENTITY: u8 = 18;
pub const REMOVE_ALL_IDENTITIES: u8 = 19;
pub const LOCK: u8 = 22;
pub const UNLOCK: u8 = 23;
pub const ADD_ID_CONSTRAINED: u8 = 25;
pub const EXTENSION: u8 = 27;

/// RFC 9987 8.3: ask an "ssh-rsa" key for a SHA-2 signature. They mean
/// nothing for Ed25519, which has one way to sign.
pub const RSA_SHA2_256: u32 = 2;
pub const RSA_SHA2_512: u32 = 4;

/// OpenSSH's ssh-agent refuses messages over 256 KiB (AGENT_MAX_LEN);
/// conch's does the same, so a stranger's length cannot ask for 4 GiB.
pub const MAX_LEN: usize = 256 * 1024;

/// "type 13 (SIGN_REQUEST)", as conch's logs print every type.
pub fn label(t: u8) -> String {
    let name = match t {
        FAILURE => "FAILURE",
        SUCCESS => "SUCCESS",
        REQUEST_IDENTITIES => "REQUEST_IDENTITIES",
        IDENTITIES_ANSWER => "IDENTITIES_ANSWER",
        SIGN_REQUEST => "SIGN_REQUEST",
        SIGN_RESPONSE => "SIGN_RESPONSE",
        ADD_IDENTITY => "ADD_IDENTITY",
        REMOVE_IDENTITY => "REMOVE_IDENTITY",
        REMOVE_ALL_IDENTITIES => "REMOVE_ALL_IDENTITIES",
        LOCK => "LOCK",
        UNLOCK => "UNLOCK",
        ADD_ID_CONSTRAINED => "ADD_ID_CONSTRAINED",
        EXTENSION => "EXTENSION",
        _ => "unknown",
    };
    format!("type {t} ({name})")
}

/// Sends one message: its length, then the type and contents.
pub fn send(w: &mut impl Write, body: &[u8]) -> io::Result<usize> {
    w.write_all(&(body.len() as u32).to_be_bytes())?;
    w.write_all(body)?;
    w.flush()?;
    Ok(4 + body.len())
}

/// Reads one message (type and contents). None: the other side hung up
/// between messages, which is how every conversation ends.
pub fn receive(r: &mut impl Read) -> io::Result<Option<Vec<u8>>> {
    let mut len = [0u8; 4];
    match r.read_exact(&mut len) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => {
            return Ok(None);
        }
        Err(e) => return Err(e),
    }
    let n = u32::from_be_bytes(len) as usize;
    if n == 0 || n > MAX_LEN {
        let why = format!("a message of {n} bytes (1 to {MAX_LEN} allowed)");
        return Err(io::Error::new(io::ErrorKind::InvalidData, why));
    }
    let mut body = vec![0u8; n];
    r.read_exact(&mut body)?;
    Ok(Some(body))
}

/// RFC 9987 5.6: sign `data` with the key whose blob this is.
pub fn sign_request(blob: &[u8], data: &[u8], flags: u32) -> Vec<u8> {
    let mut w = Writer::new();
    w.byte(SIGN_REQUEST).string(blob).string(data).uint32(flags);
    w.finish()
}

/// RFC 9987 5.2.3: an Ed25519 key for the agent to hold: the 32-byte
/// public key ENC(A), then the seed k followed by ENC(A) again.
pub fn add_ed25519(seed: &[u8; 32], comment: &str) -> Vec<u8> {
    let public = SigningKey::from_seed(seed).public();
    let mut both = seed.to_vec();
    both.extend_from_slice(&public);
    let mut w = Writer::new();
    w.byte(ADD_IDENTITY).string(ED25519.as_bytes());
    w.string(&public).string(&both).string(comment.as_bytes());
    w.finish()
}

/// One key as the agent lists it: its blob and its comment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Identity {
    pub blob: Vec<u8>,
    pub comment: String,
}

/// What a client asked for, decoded (the agent's side).
pub enum Request {
    List,
    Sign {
        blob: Vec<u8>,
        data: Vec<u8>,
        flags: u32,
    },
    Add {
        key: SigningKey,
        comment: String,
    },
    Remove {
        blob: Vec<u8>,
    },
    RemoveAll,
    /// Any other type; for an extension (27), its name.
    Unsupported(u8, Option<String>),
}

impl Request {
    pub fn decode(body: &[u8]) -> Result<Request, WireError> {
        let mut r = Reader::new(body);
        let t = r.byte("message type")?;
        let req = match t {
            REQUEST_IDENTITIES => Request::List,
            SIGN_REQUEST => Request::Sign {
                blob: r.string("key blob")?.to_vec(),
                data: r.string("data")?.to_vec(),
                flags: r.uint32("flags")?,
            },
            ADD_IDENTITY => decode_add(&mut r)?,
            REMOVE_IDENTITY => Request::Remove {
                blob: r.string("key blob")?.to_vec(),
            },
            REMOVE_ALL_IDENTITIES => Request::RemoveAll,
            EXTENSION => {
                let name = r.string("extension type")?;
                let name = String::from_utf8_lossy(name).into_owned();
                // the rest belongs to the extension; conch knows none
                return Ok(Request::Unsupported(t, Some(name)));
            }
            other => return Ok(Request::Unsupported(other, None)),
        };
        r.end("agent message")?;
        Ok(req)
    }
}

/// RFC 9987 5.2.3, the Ed25519 case; any other key type is refused.
fn decode_add(r: &mut Reader) -> Result<Request, WireError> {
    let at = r.pos();
    let bad = |what: String| WireError { at, what };
    let kind = r.string("key type")?;
    if kind != ED25519.as_bytes() {
        let kind = String::from_utf8_lossy(kind);
        return Err(bad(format!("a {kind} key: conch holds only {ED25519}")));
    }
    let public = r.string("ENC(A)")?;
    let both = r.string("k || ENC(A)")?;
    if public.len() != 32 || both.len() != 64 || both[32..] != *public {
        return Err(bad("not a 32-byte key and its 64-byte pair".into()));
    }
    let seed: [u8; 32] = both[..32].try_into().expect("32 bytes");
    let key = SigningKey::from_seed(&seed);
    if key.public() != public {
        return Err(bad("the seed does not make this public key".into()));
    }
    let comment = String::from_utf8_lossy(r.string("comment")?).into();
    Ok(Request::Add { key, comment })
}

/// The keys an agent holds, and its answer to each request.
#[derive(Default)]
pub struct Keyring {
    keys: Vec<(SigningKey, HostKey, String)>,
}

impl Keyring {
    pub fn len(&self) -> usize {
        self.keys.len()
    }

    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    /// The answer to one request, and a line saying what it did.
    pub fn answer(&mut self, req: Request) -> (Vec<u8>, String) {
        let one = |t: u8, why: String| (vec![t], why);
        match req {
            Request::List => {
                let mut w = Writer::new();
                w.byte(IDENTITIES_ANSWER).uint32(self.keys.len() as u32);
                for (_, public, comment) in &self.keys {
                    w.string(&public.blob()).string(comment.as_bytes());
                }
                (w.finish(), format!("{} key(s)", self.keys.len()))
            }
            Request::Sign { blob, data, flags } => {
                let found = self.keys.iter().find(|k| k.1.blob() == blob);
                let Some((key, public, _)) = found else {
                    return one(FAILURE, "no such key here".into());
                };
                // RFC 9987 5.6.1: the RSA flags are for "ssh-rsa" keys
                // only; an Ed25519 key signs one way whatever they say.
                let sig = hostkey::signature_blob(&key.sign(&data));
                let mut w = Writer::new();
                w.byte(SIGN_RESPONSE).string(&sig);
                let why = format!(
                    "signed {} bytes with {} (flags {flags})",
                    data.len(),
                    public.fingerprint()
                );
                (w.finish(), why)
            }
            Request::Add { key, comment } => {
                let public = HostKey(key.public());
                let why =
                    format!("now holds {} \"{comment}\"", public.fingerprint());
                // the same key again replaces the old one, as ssh-agent does
                self.keys.retain(|k| k.1 != public);
                self.keys.push((key, public, comment));
                one(SUCCESS, why)
            }
            Request::Remove { blob } => {
                let before = self.keys.len();
                self.keys.retain(|k| k.1.blob() != blob);
                if self.keys.len() == before {
                    return one(FAILURE, "no such key here".into());
                }
                one(SUCCESS, "removed one key".into())
            }
            Request::RemoveAll => {
                let n = self.keys.len();
                self.keys.clear();
                one(SUCCESS, format!("removed {n} key(s)"))
            }
            Request::Unsupported(t, ext) => {
                let what = match ext {
                    Some(name) => format!("extension \"{name}\""),
                    None => label(t),
                };
                // RFC 9987 5.1 and 5.8: unknown or unsupported: FAILURE
                one(FAILURE, format!("{what}: conch's agent does not do it"))
            }
        }
    }
}

/// Kavya's side: one conversation with an agent.
pub struct Client {
    stream: UnixStream,
    /// What each message was, for the caller's log: (sent?, type, bytes).
    pub seen: Vec<(bool, u8, usize)>,
}

impl Client {
    pub fn connect(path: &str) -> Result<Client, String> {
        let stream = UnixStream::connect(path)
            .map_err(|e| format!("the agent at SSH_AUTH_SOCK: {e}"))?;
        Ok(Client {
            stream,
            seen: Vec::new(),
        })
    }

    fn call(&mut self, body: &[u8]) -> Result<Vec<u8>, String> {
        let e = |e: io::Error| format!("the agent: {e}");
        let n = send(&mut self.stream, body).map_err(e)?;
        self.seen.push((true, body[0], n));
        let reply = receive(&mut self.stream)
            .map_err(e)?
            .ok_or("the agent hung up without an answer")?;
        self.seen.push((false, reply[0], 4 + reply.len()));
        Ok(reply)
    }

    /// RFC 9987 5.5: the keys the agent holds.
    pub fn identities(&mut self) -> Result<Vec<Identity>, String> {
        let reply = self.call(&[REQUEST_IDENTITIES])?;
        let mut r = Reader::new(&reply);
        let wire = |e: WireError| format!("the agent's answer: {e}");
        if r.byte("type").map_err(wire)? != IDENTITIES_ANSWER {
            return Err(format!("the agent answered {}", label(reply[0])));
        }
        let n = r.uint32("nkeys").map_err(wire)?;
        let mut keys = Vec::new();
        for _ in 0..n {
            let blob = r.string("key blob").map_err(wire)?.to_vec();
            let comment = r.string("comment").map_err(wire)?;
            let comment = String::from_utf8_lossy(comment).into_owned();
            keys.push(Identity { blob, comment });
        }
        r.end("IDENTITIES_ANSWER").map_err(wire)?;
        Ok(keys)
    }

    /// RFC 9987 5.6: the agent signs; the answer is a signature blob.
    pub fn sign(
        &mut self,
        blob: &[u8],
        data: &[u8],
    ) -> Result<Vec<u8>, String> {
        let reply = self.call(&sign_request(blob, data, 0))?;
        let mut r = Reader::new(&reply);
        let wire = |e: WireError| format!("the agent's answer: {e}");
        if r.byte("type").map_err(wire)? != SIGN_RESPONSE {
            return Err(format!(
                "the agent would not sign: {}",
                label(reply[0])
            ));
        }
        let sig = r.string("signature").map_err(wire)?.to_vec();
        r.end("SIGN_RESPONSE").map_err(wire)?;
        // trust, but check: the signature must fit the key and the data
        let key = HostKey::from_blob(blob).map_err(wire)?;
        let s = hostkey::signature_from_blob(&sig).map_err(wire)?;
        ed25519::verify(&key.0, data, &s)
            .map_err(|e| format!("the agent's signature: {e}"))?;
        Ok(sig)
    }
}

pub struct Options {
    /// Where to listen: the path SSH_AUTH_SOCK will name.
    pub socket: String,
    /// One line a message on standard error.
    pub log: bool,
}

/// `conch agent`: a keyring on a Unix socket, for OpenSSH's `ssh-add`
/// and `ssh` as much as for conch. It starts empty and forgets
/// everything when it stops; keys reach it only through ADD_IDENTITY.
pub fn serve(opts: Options) -> Result<(), String> {
    let path = &opts.socket;
    if UnixStream::connect(path).is_ok() {
        return Err(format!("{path}: another agent is listening there"));
    }
    // a socket file left by an agent that has stopped
    let _ = std::fs::remove_file(path);
    let l = UnixListener::bind(path).map_err(|e| format!("{path}: {e}"))?;
    // only this account may call it (on its own machine, root still can)
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
        .map_err(|e| format!("{path}: {e}"))?;
    eprintln!(
        "conch agent {}: listening on {path} (mode 600), 0 keys",
        env!("CARGO_PKG_VERSION")
    );
    let ring = Arc::new(Mutex::new(Keyring::default()));
    for (n, stream) in l.incoming().enumerate() {
        let stream = stream.map_err(|e| e.to_string())?;
        let (ring, log) = (ring.clone(), opts.log);
        std::thread::spawn(move || {
            if let Err(e) = conversation(stream, &ring, log, n + 1) {
                eprintln!("conch agent: call {}: {e}", n + 1);
            }
        });
    }
    Ok(())
}

/// One caller, until it hangs up: a request, an answer, and again.
fn conversation(
    mut s: UnixStream,
    ring: &Mutex<Keyring>,
    log: bool,
    call: usize,
) -> Result<(), String> {
    let e = |e: io::Error| e.to_string();
    while let Some(body) = receive(&mut s).map_err(e)? {
        let t = body[0];
        let (reply, why) = match Request::decode(&body) {
            Ok(req) => ring.lock().expect("one keyring").answer(req),
            Err(err) => (vec![FAILURE], format!("refused: {err}")),
        };
        let n = send(&mut s, &reply).map_err(e)?;
        if log {
            eprintln!("call {call}: <- {}, {} bytes", label(t), 4 + body.len());
            eprintln!("call {call}: -> {}, {n} bytes: {why}", label(reply[0]));
        }
    }
    if log {
        eprintln!("call {call}: hung up");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::userauth;

    /// RFC 8032 7.1 TEST 1's seed: a key everyone can check.
    fn seed() -> [u8; 32] {
        let hex = "9d61b19deffd5a60ba844af492ec2cc4\
                   4449c5697b326919703bac031cae7f60";
        let mut s = [0u8; 32];
        for (i, b) in s.iter_mut().enumerate() {
            *b = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap();
        }
        s
    }

    #[test]
    fn request_identities_is_5_bytes() {
        let mut out = Vec::new();
        assert_eq!(send(&mut out, &[REQUEST_IDENTITIES]).unwrap(), 5);
        assert_eq!(out, [0, 0, 0, 1, 11]);
    }

    /// Chapter 12's by-hand SIGN_REQUEST: the 148 bytes "kavya" signs
    /// in a publickey login (chapter 6), with a session id of 32 bytes
    /// of 0x11: 4 + 1 + (4 + 51) + (4 + 148) + 4 = 216 bytes.
    #[test]
    fn sign_request_by_hand() {
        let key = SigningKey::from_seed(&seed());
        let blob = HostKey(key.public()).blob();
        let data = userauth::signed_data(&[0x11; 32], "kavya", &blob);
        assert_eq!(data.len(), 148);
        let mut out = Vec::new();
        let n = send(&mut out, &sign_request(&blob, &data, 0)).unwrap();
        assert_eq!(n, 216);
        assert_eq!(&out[..5], &[0, 0, 0, 212, SIGN_REQUEST]);
        println!("SIGN_REQUEST {}", crate::wire::hex(&out));
        let mut ring = Keyring::default();
        let add = add_ed25519(&seed(), "kavya@laptop");
        assert_eq!(4 + add.len(), 128 + "kavya@laptop".len());
        let (ok, _) = ring.answer(Request::decode(&add).unwrap());
        assert_eq!(ok, [SUCCESS]);
        let (reply, _) = ring.answer(Request::decode(&out[4..]).unwrap());
        assert_eq!(4 + reply.len(), 92);
        assert_eq!(reply[0], SIGN_RESPONSE);
    }

    #[test]
    fn list_add_sign_remove() {
        let mut ring = Keyring::default();
        let (r, _) = ring.answer(Request::List);
        assert_eq!(r, [IDENTITIES_ANSWER, 0, 0, 0, 0]);
        let add = add_ed25519(&seed(), "t");
        ring.answer(Request::decode(&add).unwrap());
        let (r, _) = ring.answer(Request::List);
        // 1 + 4 + (4 + 51) + (4 + 1)
        assert_eq!(r.len(), 65);
        let blob = HostKey(SigningKey::from_seed(&seed()).public()).blob();
        let mut rm = Writer::new();
        rm.byte(REMOVE_IDENTITY).string(&blob);
        let rm = Request::decode(&rm.finish()).unwrap();
        assert_eq!(ring.answer(rm).0, [SUCCESS]);
        assert!(ring.is_empty());
        let sign = Request::decode(&sign_request(&blob, b"x", 0)).unwrap();
        assert_eq!(ring.answer(sign).0, [FAILURE]);
    }

    #[test]
    fn strangers_get_failure_not_a_panic() {
        let mut ring = Keyring::default();
        // an extension conch does not know, then a type nobody knows
        let mut ext = Writer::new();
        ext.byte(EXTENSION).string(b"session-bind@openssh.com");
        let r = Request::decode(&ext.finish()).unwrap();
        assert_eq!(ring.answer(r).0, [FAILURE]);
        let r = Request::decode(&[200]).unwrap();
        assert_eq!(ring.answer(r).0, [FAILURE]);
        // a SIGN_REQUEST cut short, and a length of 4 GiB
        assert!(Request::decode(&[SIGN_REQUEST, 0, 0]).is_err());
        let mut big: &[u8] = &[0xff, 0xff, 0xff, 0xff, 13];
        assert!(receive(&mut big).is_err());
    }
}
