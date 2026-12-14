//! Chapter 3: curve25519-sha256 (RFC 8731), the key exchange conch and
//! OpenSSH agreed on in chapter 2.
//!
//! ```text
//! K -> L  type 30  string Q_C              Kavya's 32-byte public key
//! L -> K  type 31  string K_S              the server's host key (51 bytes)
//!                  string Q_S              the server's 32-byte public key
//!                  string signature        over H (83 bytes)
//! ```
//!
//! Both sides then work out, each on its own: the shared secret K
//! (X25519), the exchange hash H (SHA-256 of everything said so far),
//! the session id (the first H), and six keys lettered A to F.
//!
//! For learning: not audited, never for real secrets.

use crate::msg::{KEX_ECDH_INIT, KEX_ECDH_REPLY};
use crate::sha256::{self, Sha256};
use crate::wire::{Reader, WireError, Writer};
use crate::x25519;

/// The method's name on the menu (RFC 8731).
pub const NAME: &str = "curve25519-sha256";

/// RFC 8731 3: 32-byte public keys, both ways.
pub const KEY: usize = x25519::LEN;

/// Kavya's message: byte 30, then her public key as a string. RFC 5656
/// 4 calls it SSH_MSG_KEX_ECDH_INIT, and the key Q_C.
pub fn init_payload(q_c: &[u8; KEY]) -> Vec<u8> {
    let mut w = Writer::new();
    w.byte(KEX_ECDH_INIT).string(q_c);
    w.finish()
}

/// The server's answer, SSH_MSG_KEX_ECDH_REPLY (RFC 5656 4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reply {
    /// K_S: the server's host key, as a string of its own fields.
    pub host_key: Vec<u8>,
    /// Q_S: the server's public key for this one exchange.
    pub q_s: [u8; KEY],
    /// The server's signature over H. conch cannot check it yet.
    pub signature: Vec<u8>,
}

impl Reply {
    pub fn decode(payload: &[u8]) -> Result<Reply, WireError> {
        let mut r = Reader::new(payload);
        let t = r.byte("message type")?;
        if t != KEX_ECDH_REPLY {
            return Err(WireError {
                at: 0,
                what: format!("type {t}, not {KEX_ECDH_REPLY}"),
            });
        }
        let host_key = r.string("host key")?.to_vec();
        let at = r.pos();
        // RFC 8731 3: a key of any other length ends the exchange.
        let q_s: [u8; KEY] =
            r.string("Q_S")?.try_into().map_err(|_| WireError {
                at,
                what: "Q_S is not 32 bytes".into(),
            })?;
        let signature = r.string("signature")?.to_vec();
        r.end("KEX_ECDH_REPLY")?;
        Ok(Reply {
            host_key,
            q_s,
            signature,
        })
    }
}

/// A host key or a signature: a name, then the bytes, each a string
/// (RFC 8709 4 and 6). Split here, not checked.
pub fn split_blob(blob: &[u8]) -> Result<(String, Vec<u8>), WireError> {
    let mut r = Reader::new(blob);
    let name = String::from_utf8_lossy(r.string("name")?).into_owned();
    let bytes = r.string("key or signature")?.to_vec();
    r.end("blob")?;
    Ok((name, bytes))
}

/// How the shared secret goes into the hashes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KAs {
    /// RFC 8731 3.1: the 32 bytes read as one big number, sent as an
    /// mpint: leading 00 bytes dropped, a 00 added if the top bit is 1.
    Mpint,
    /// Dhruv's fix: the 32 bytes as a plain string. Wrong for this key
    /// exchange whenever the first byte is 00 or 128 or more.
    String,
}

/// K as the hashes take it: a length, then the bytes.
pub fn encode_k(x: &[u8; KEY], how: KAs) -> Vec<u8> {
    let mut w = Writer::new();
    match how {
        // RFC 8731 3.1: "interpreting the octets as an unsigned
        // fixed-length integer encoded in network byte order"
        KAs::Mpint => w.mpint(x),
        KAs::String => w.string(x),
    };
    w.finish()
}

/// The eight things both sides hash, in RFC 5656 4's order.
pub struct Exchange<'a> {
    /// The version lines, without CR LF.
    pub v_c: &'a str,
    pub v_s: &'a str,
    /// The two KEXINIT payloads, type byte 20 included.
    pub i_c: &'a [u8],
    pub i_s: &'a [u8],
    pub k_s: &'a [u8],
    /// The two public keys: 32 bytes each here; chapter 14's hybrid
    /// sends 1,216 and 1,120 in the same places.
    pub q_c: &'a [u8],
    pub q_s: &'a [u8],
    /// K, already encoded (`encode_k`).
    pub k: &'a [u8],
}

impl Exchange<'_> {
    /// Everything H is made from, as one row of bytes.
    pub fn hashed(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.string(self.v_c.as_bytes()).string(self.v_s.as_bytes());
        w.string(self.i_c).string(self.i_s).string(self.k_s);
        w.string(self.q_c).string(self.q_s).bytes(self.k);
        w.finish()
    }

    /// RFC 5656 4: H = SHA-256 of the eight fields above.
    pub fn hash(&self) -> [u8; sha256::LEN] {
        sha256::sha256(&self.hashed())
    }
}

/// RFC 4253 7.2: the six keys, by letter and job.
pub const LETTERS: [(u8, &str); 6] = [
    (b'A', "IV, client to server"),
    (b'B', "IV, server to client"),
    (b'C', "cipher key, client to server"),
    (b'D', "cipher key, server to client"),
    (b'E', "MAC key, client to server"),
    (b'F', "MAC key, server to client"),
];

/// chacha20-poly1305@openssh.com takes a 64-byte key. OpenSSH makes all
/// six at the largest size any of them needs (kex.c, kex_choose_conf).
pub const NEED: usize = 64;

/// RFC 4253 7.2: HASH(K || H || letter || session_id), then, while
/// more is needed, HASH(K || H || everything so far). K is encoded.
pub fn derive(
    k: &[u8],
    h: &[u8],
    letter: u8,
    session_id: &[u8],
    need: usize,
) -> Vec<u8> {
    let mut first = Sha256::new();
    first.update(k);
    first.update(h);
    first.update(&[letter]);
    first.update(session_id);
    let mut out = first.finish().to_vec();
    while out.len() < need {
        let mut more = Sha256::new();
        more.update(k);
        more.update(h);
        more.update(&out);
        out.extend_from_slice(&more.finish());
    }
    out.truncate(need);
    out
}

/// All six, A to F, `need` bytes each.
pub fn keys(
    k: &[u8],
    h: &[u8],
    session_id: &[u8],
    need: usize,
) -> [Vec<u8>; 6] {
    LETTERS.map(|(letter, _)| derive(k, h, letter, session_id, need))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet;

    /// One field of the golden login (code/ch03-shared-secret/golden.txt):
    /// a line "NAME hex".
    fn field(name: &str) -> Vec<u8> {
        let text = include_str!("../../ch03-shared-secret/golden.txt");
        let line = text
            .lines()
            .find(|l| l.split_whitespace().next() == Some(name))
            .unwrap_or_else(|| panic!("golden.txt has no {name}"));
        let hex = line.split_whitespace().nth(1).unwrap();
        (0..hex.len() / 2)
            .map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap())
            .collect()
    }

    fn key(name: &str) -> [u8; KEY] {
        field(name).try_into().unwrap()
    }

    #[test]
    fn sizes_on_the_wire() {
        // research/lab-probe.md 2.2: 48 and 192 bytes
        let init = init_payload(&[9; KEY]);
        assert_eq!(init.len(), 37);
        assert_eq!(packet::padding_len(init.len(), 8), 6);
        assert_eq!(4 + 1 + 37 + 6, 48);
        let reply = field("REPLY");
        assert_eq!(reply.len(), 179);
        assert_eq!(packet::padding_len(reply.len(), 8), 8);
        let r = Reply::decode(&reply).unwrap();
        assert_eq!((r.host_key.len(), r.signature.len()), (51, 83));
        let (name, k) = split_blob(&r.host_key).unwrap();
        assert_eq!((name.as_str(), k.len()), ("ssh-ed25519", 32));
        let (name, s) = split_blob(&r.signature).unwrap();
        assert_eq!((name.as_str(), s.len()), ("ssh-ed25519", 64));
    }

    #[test]
    fn mpint_trap() {
        // a top bit of 1 gets a 00 in front: 37 bytes, not 36
        let mut x = [0x11; KEY];
        assert_eq!(encode_k(&x, KAs::Mpint), encode_k(&x, KAs::String));
        x[0] = 0x80;
        let m = encode_k(&x, KAs::Mpint);
        assert_eq!(&m[..6], &[0, 0, 0, 33, 0, 0x80]);
        assert_ne!(m, encode_k(&x, KAs::String));
        // a first byte of 00 is dropped: 35 bytes
        x[0] = 0;
        assert_eq!(&encode_k(&x, KAs::Mpint)[..5], &[0, 0, 0, 31, 0x11]);
    }

    /// The golden login: conch's client against OpenSSH 10.5p1 (built
    /// with its key-exchange dumps on), saved once. Everything OpenSSH
    /// printed must come out of conch's arithmetic again.
    #[test]
    fn golden_login() {
        let private = key("PRIVATE_C");
        let q_c = x25519::public_key(&private);
        assert_eq!(q_c, key("Q_C"));
        let reply = Reply::decode(&field("REPLY")).unwrap();
        assert_eq!(reply.q_s, key("Q_S"));
        let x = x25519::shared_secret(&private, &reply.q_s).unwrap();
        let k = encode_k(&x, KAs::Mpint);
        assert_eq!(k, field("K")); // OpenSSH's "encoded shared secret"
        let (v_c, v_s) = ("SSH-2.0-conch_0.3", "SSH-2.0-OpenSSH_10.5");
        let (i_c, i_s) = (field("I_C"), field("I_S"));
        let e = Exchange {
            v_c,
            v_s,
            i_c: &i_c,
            i_s: &i_s,
            k_s: &reply.host_key,
            q_c: &q_c,
            q_s: &reply.q_s,
            k: &k,
        };
        let h = e.hash();
        assert_eq!(h.to_vec(), field("H")); // OpenSSH's "hash"
        let keys = keys(&k, &h, &h, NEED);
        for (i, (letter, _)) in LETTERS.iter().enumerate() {
            let name = (*letter as char).to_string();
            assert_eq!(keys[i], field(&name), "key {name}");
        }
    }
}
