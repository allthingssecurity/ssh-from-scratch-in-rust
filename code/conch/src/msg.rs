//! Message types: the first byte of every payload (RFC 4253, section
//! 12). conch names only the types the chapters so far have taught; the
//! rest print as their number.

/// RFC 4253 7.1: each side's menu of algorithms.
pub const KEXINIT: u8 = 20;

/// The name conch prints for a message type, if it knows one yet.
pub fn name(t: u8) -> Option<&'static str> {
    match t {
        KEXINIT => Some("KEXINIT"),
        _ => None,
    }
}

/// "type 20 (KEXINIT)", or "type 30" for a type not taught yet.
pub fn label(t: u8) -> String {
    match name(t) {
        Some(n) => format!("type {t} ({n})"),
        None => format!("type {t}"),
    }
}
