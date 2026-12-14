//! Message types: the first byte of every payload (RFC 4253, section
//! 12). conch names only the types the chapters so far have taught; the
//! rest print as their number.

/// RFC 4253 11.1: "this side is hanging up", with a reason code.
pub const DISCONNECT: u8 = 1;
/// RFC 4253 10: the client asks for a service by name.
pub const SERVICE_REQUEST: u8 = 5;
/// RFC 4253 10: the server agrees, naming the same service.
pub const SERVICE_ACCEPT: u8 = 6;

/// RFC 8308 2.3: a list of extensions (chapter 6: the server's comes
/// right after its NEWKEYS).
pub const EXT_INFO: u8 = 7;

/// RFC 4253 7.1: each side's menu of algorithms.
pub const KEXINIT: u8 = 20;

/// RFC 4253 7.3: "from my next packet on, I seal with the new keys".
pub const NEWKEYS: u8 = 21;

/// RFC 5656 7.1 (used by RFC 8731): the client's public key. RFC 4253
/// leaves 30 to 49 to each key exchange method; these two are the
/// numbers OpenSSH and the RFCs use for curve25519-sha256.
pub const KEX_ECDH_INIT: u8 = 30;
/// RFC 5656 7.1: the server's host key, public key and signature.
pub const KEX_ECDH_REPLY: u8 = 31;

/// RFC 4252 6: one login attempt: user, service, method.
pub const USERAUTH_REQUEST: u8 = 50;
/// RFC 4252 5.1: "not yet", with the methods that can continue.
pub const USERAUTH_FAILURE: u8 = 51;
/// RFC 4252 5.1: logged in.
pub const USERAUTH_SUCCESS: u8 = 52;
/// RFC 4252 5.4: text to show the user before the login.
pub const USERAUTH_BANNER: u8 = 53;

/// The name conch prints for a message type, if it knows one yet.
pub fn name(t: u8) -> Option<&'static str> {
    match t {
        DISCONNECT => Some("DISCONNECT"),
        SERVICE_REQUEST => Some("SERVICE_REQUEST"),
        SERVICE_ACCEPT => Some("SERVICE_ACCEPT"),
        KEXINIT => Some("KEXINIT"),
        NEWKEYS => Some("NEWKEYS"),
        KEX_ECDH_INIT => Some("KEX_ECDH_INIT"),
        KEX_ECDH_REPLY => Some("KEX_ECDH_REPLY"),
        EXT_INFO => Some("EXT_INFO"),
        USERAUTH_REQUEST => Some("USERAUTH_REQUEST"),
        USERAUTH_FAILURE => Some("USERAUTH_FAILURE"),
        USERAUTH_SUCCESS => Some("USERAUTH_SUCCESS"),
        USERAUTH_BANNER => Some("USERAUTH_BANNER"),
        _ => None,
    }
}

/// "type 20 (KEXINIT)", or "type 21" for a type not taught yet.
pub fn label(t: u8) -> String {
    match name(t) {
        Some(n) => format!("type {t} ({n})"),
        None => format!("type {t}"),
    }
}
