//! Chapter 6: who is calling (RFC 4252, user authentication), and the
//! server's list of signature names (RFC 8308, ext-info).
//!
//! Every attempt is one USERAUTH_REQUEST (type 50): a user name, the
//! service wanted after the login ("ssh-connection"), a method name and
//! that method's fields. The server answers FAILURE (51) with the
//! methods that may still work, or SUCCESS (52).
//!
//!   "none"       nothing more: asks which methods the server takes
//!   "password"   boolean FALSE, string password            (RFC 4252 8)
//!   "publickey"  boolean TRUE, string algorithm, string key blob,
//!                string signature                          (RFC 4252 7)
//!
//! The publickey signature covers the session id first, so it is good
//! for this one connection only.
//!
//! Learning code: not audited, never for real secrets.

use crate::hostkey::{self, ED25519};
use crate::keyfile::UserKey;
use crate::msg::{
    EXT_INFO, USERAUTH_BANNER, USERAUTH_FAILURE, USERAUTH_REQUEST,
    USERAUTH_SUCCESS,
};
use crate::wire::{Reader, WireError, Writer};

/// RFC 4252 7 (PK_OK) and 8 (PASSWD_CHANGEREQ) share 60; the method
/// in flight says which it is.
pub const USERAUTH_60: u8 = 60;

/// RFC 4252 6: the service the client wants once it is logged in.
pub const SERVICE: &str = "ssh-connection";

/// The first fields of every request: type 50, user, service, method.
fn head(w: &mut Writer, user: &str, method: &str) {
    w.byte(USERAUTH_REQUEST)
        .string(user.as_bytes())
        .string(SERVICE.as_bytes())
        .string(method.as_bytes());
}

/// RFC 4252 5.2: method "none", to learn the methods the server takes.
pub fn none(user: &str) -> Vec<u8> {
    let mut w = Writer::new();
    head(&mut w, user, "none");
    w.finish()
}

/// RFC 4252 8: the password itself, inside the sealed packet.
pub fn password(user: &str, password: &str) -> Vec<u8> {
    let mut w = Writer::new();
    head(&mut w, user, "password");
    w.boolean(false).string(password.as_bytes());
    w.finish()
}

/// RFC 4252 7: the request without its signature. The signature is
/// made over the session id, then exactly these bytes.
fn publickey_body(user: &str, alg: &str, key_blob: &[u8]) -> Vec<u8> {
    let mut w = Writer::new();
    head(&mut w, user, "publickey");
    w.boolean(true).string(alg.as_bytes()).string(key_blob);
    w.finish()
}

/// RFC 4252 7: what the client signs. The session id goes in as a
/// string (4 bytes of length, then 32), unlike in RFC 4253 7.2.
pub fn signed_data(session_id: &[u8], user: &str, key_blob: &[u8]) -> Vec<u8> {
    signed_data_as(session_id, user, ED25519, key_blob)
}

/// Chapter 13: the same, for any algorithm name and blob (a
/// certificate goes in as "ssh-ed25519-cert-v01@openssh.com" and its
/// whole blob).
pub fn signed_data_as(
    session_id: &[u8],
    user: &str,
    alg: &str,
    blob: &[u8],
) -> Vec<u8> {
    let mut w = Writer::new();
    w.string(session_id).bytes(&publickey_body(user, alg, blob));
    w.finish()
}

/// A publickey request, signed for this session.
pub fn publickey(user: &str, key: &UserKey, session_id: &[u8]) -> Vec<u8> {
    publickey_as(user, key, ED25519, &key.public.blob(), session_id)
}

/// Chapter 13: a publickey request that shows `blob` under the name
/// `alg`. With a certificate, the blob is the certificate, and the
/// signature is still made by Kavya's own key, as "ssh-ed25519".
pub fn publickey_as(
    user: &str,
    key: &UserKey,
    alg: &str,
    blob: &[u8],
    session_id: &[u8],
) -> Vec<u8> {
    let sig = key.key.sign(&signed_data_as(session_id, user, alg, blob));
    let mut w = Writer::new();
    w.bytes(&publickey_body(user, alg, blob))
        .string(&hostkey::signature_blob(&sig));
    w.finish()
}

/// Chapter 12: the same request, with a signature made elsewhere (by
/// an agent) over `signed_data` for this session.
pub fn publickey_signed(
    user: &str,
    key_blob: &[u8],
    sig_blob: &[u8],
) -> Vec<u8> {
    publickey_signed_as(user, ED25519, key_blob, sig_blob)
}

/// Chapter 13: the same, showing `blob` under the name `alg` (a
/// certificate), with a signature made elsewhere over `signed_data_as`.
pub fn publickey_signed_as(
    user: &str,
    alg: &str,
    blob: &[u8],
    sig_blob: &[u8],
) -> Vec<u8> {
    let mut w = Writer::new();
    w.bytes(&publickey_body(user, alg, blob)).string(sig_blob);
    w.finish()
}

/// What the server can say while the client logs in.
#[derive(Debug, PartialEq, Eq)]
pub enum Reply {
    /// The methods that can continue, and "partial success".
    Failure {
        methods: Vec<String>,
        partial: bool,
    },
    Success,
    Banner(String),
    /// Type 60: PK_OK or PASSWD_CHANGEREQ, by the method in flight.
    Sixty,
    /// RFC 8308: (name, value) pairs.
    ExtInfo(Vec<(String, Vec<u8>)>),
    /// Any other type, for the caller to report.
    Other(u8),
}

impl Reply {
    pub fn decode(payload: &[u8]) -> Result<Reply, WireError> {
        let mut r = Reader::new(payload);
        let t = r.byte("message type")?;
        let reply = match t {
            USERAUTH_FAILURE => {
                let methods = r.name_list("methods that can continue")?;
                let partial = r.boolean("partial success")?;
                Reply::Failure { methods, partial }
            }
            USERAUTH_SUCCESS => Reply::Success,
            USERAUTH_BANNER => {
                let text = r.string("banner")?;
                r.string("language tag")?;
                Reply::Banner(String::from_utf8_lossy(text).into())
            }
            USERAUTH_60 => return Ok(Reply::Sixty),
            EXT_INFO => {
                // RFC 8308 2.3: uint32 count, then name and value pairs.
                let n = r.uint32("number of extensions")?;
                let mut pairs = Vec::new();
                for _ in 0..n {
                    let name = r.string("extension name")?;
                    let value = r.string("extension value")?;
                    let name = String::from_utf8_lossy(name).into_owned();
                    pairs.push((name, value.to_vec()));
                }
                Reply::ExtInfo(pairs)
            }
            other => return Ok(Reply::Other(other)),
        };
        r.end("message")?;
        Ok(reply)
    }
}

/// RFC 8308 3.1: "server-sig-algs", the signature names the server
/// accepts in a publickey request, as a name-list.
pub fn server_sig_algs(pairs: &[(String, Vec<u8>)]) -> Option<Vec<String>> {
    let (_, v) = pairs.iter().find(|(n, _)| n == "server-sig-algs")?;
    let text = std::str::from_utf8(v).ok()?;
    Some(text.split(',').map(str::to_string).collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ed25519::{self, SigningKey};
    use crate::hostkey::HostKey;

    fn kavya() -> UserKey {
        // RFC 8032 7.1 TEST 1's seed, as a test user key.
        let hex = "9d61b19deffd5a60ba844af492ec2cc4\
                   4449c5697b326919703bac031cae7f60";
        let mut seed = [0u8; 32];
        for (i, b) in seed.iter_mut().enumerate() {
            *b = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap();
        }
        let key = SigningKey::from_seed(&seed);
        let public = HostKey(key.public());
        UserKey {
            key,
            public,
            comment: "test".into(),
            checkint: 0,
            padding: 0,
        }
    }

    #[test]
    fn sizes() {
        // 1 + (4 + 6) + (4 + 14) + (4 + 4) = 37
        assert_eq!(none("lakhan").len(), 37);
        // 37 + 4 for "password" over "none", + 1 + (4 + 16) = 62
        assert_eq!(password("lakhan", "sanwer-milk-2026").len(), 62);
        let sid = [7u8; 32];
        // 1 + (4+5) + (4+14) + (4+9) + 1 + (4+11) + (4+51) + (4+83) = 199
        assert_eq!(publickey("kavya", &kavya(), &sid).len(), 199);
        // the session id as a string, then the 112-byte body
        assert_eq!(
            signed_data(&sid, "kavya", &kavya().public.blob()).len(),
            148
        );
    }

    #[test]
    fn signature_covers_the_session_id() {
        let k = kavya();
        let blob = k.public.blob();
        let req = publickey("kavya", &k, &[1u8; 32]);
        let sig = hostkey::signature_from_blob(&req[req.len() - 83..]).unwrap();
        let good = signed_data(&[1u8; 32], "kavya", &blob);
        assert!(ed25519::verify(&k.public.0, &good, &sig).is_ok());
        // The same signature in another session: refused.
        let other = signed_data(&[2u8; 32], "kavya", &blob);
        assert!(ed25519::verify(&k.public.0, &other, &sig).is_err());
    }

    #[test]
    fn replies() {
        let mut w = Writer::new();
        w.byte(USERAUTH_FAILURE)
            .name_list(&["publickey", "password"])
            .boolean(false);
        assert_eq!(
            Reply::decode(&w.finish()).unwrap(),
            Reply::Failure {
                methods: vec!["publickey".into(), "password".into()],
                partial: false
            }
        );
        let mut w = Writer::new();
        w.byte(EXT_INFO).uint32(1);
        w.string(b"server-sig-algs")
            .string(b"ssh-ed25519,rsa-sha2-512");
        let Reply::ExtInfo(p) = Reply::decode(&w.finish()).unwrap() else {
            panic!("not EXT_INFO");
        };
        assert_eq!(
            server_sig_algs(&p).unwrap(),
            vec!["ssh-ed25519".to_string(), "rsa-sha2-512".into()]
        );
        assert!(Reply::decode(&[USERAUTH_FAILURE, 0, 0]).is_err());
    }
}
