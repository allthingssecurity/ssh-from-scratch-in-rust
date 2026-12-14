//! Message types: the first byte of every payload (RFC 4253, section
//! 12). conch names only the types the chapters so far have taught; the
//! rest print as their number.

/// RFC 4253 11.1: "this side is hanging up", with a reason code.
pub const DISCONNECT: u8 = 1;
/// RFC 4253 10: the client asks for a service by name.
pub const SERVICE_REQUEST: u8 = 5;
/// RFC 4253 10: the server agrees, naming the same service.
pub const SERVICE_ACCEPT: u8 = 6;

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
