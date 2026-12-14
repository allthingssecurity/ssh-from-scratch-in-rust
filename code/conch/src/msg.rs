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

/// RFC 4253 11.2: "nothing in here", for either side to drop.
pub const IGNORE: u8 = 2;
/// RFC 4253 11.3: a note for the other side's debug output.
pub const DEBUG: u8 = 4;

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

/// RFC 4254 4: a request for the whole connection, not one channel.
pub const GLOBAL_REQUEST: u8 = 80;
/// RFC 4254 4: "yes" to a global request.
pub const REQUEST_SUCCESS: u8 = 81;
/// RFC 4254 4: "no" to a global request.
pub const REQUEST_FAILURE: u8 = 82;

/// RFC 4254 5.1: "open a channel": its kind, the sender's number for
/// it, the window and the largest data packet the sender will take.
pub const CHANNEL_OPEN: u8 = 90;
/// RFC 4254 5.1: "opened": both numbers, and the other side's window.
pub const CHANNEL_OPEN_CONFIRMATION: u8 = 91;
/// RFC 4254 5.1: "not opened", with a reason code and a sentence.
pub const CHANNEL_OPEN_FAILURE: u8 = 92;
/// RFC 4254 5.2: "you may send this many more bytes".
pub const CHANNEL_WINDOW_ADJUST: u8 = 93;
/// RFC 4254 5.2: bytes for the channel (a command's standard output).
pub const CHANNEL_DATA: u8 = 94;
/// RFC 4254 5.2: bytes of another kind; type code 1 is standard error.
pub const CHANNEL_EXTENDED_DATA: u8 = 95;
/// RFC 4254 5.3: "I will send no more data on this channel".
pub const CHANNEL_EOF: u8 = 96;
/// RFC 4254 5.3: "this channel is finished"; each side sends one.
pub const CHANNEL_CLOSE: u8 = 97;
/// RFC 4254 5.4: a request on one channel ("exec", "exit-status").
pub const CHANNEL_REQUEST: u8 = 98;
/// RFC 4254 5.4: "yes" to a channel request.
pub const CHANNEL_SUCCESS: u8 = 99;
/// RFC 4254 5.4: "no" to a channel request.
pub const CHANNEL_FAILURE: u8 = 100;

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
        IGNORE => Some("IGNORE"),
        DEBUG => Some("DEBUG"),
        GLOBAL_REQUEST => Some("GLOBAL_REQUEST"),
        REQUEST_SUCCESS => Some("REQUEST_SUCCESS"),
        REQUEST_FAILURE => Some("REQUEST_FAILURE"),
        CHANNEL_OPEN => Some("CHANNEL_OPEN"),
        CHANNEL_OPEN_CONFIRMATION => Some("CHANNEL_OPEN_CONFIRMATION"),
        CHANNEL_OPEN_FAILURE => Some("CHANNEL_OPEN_FAILURE"),
        CHANNEL_WINDOW_ADJUST => Some("CHANNEL_WINDOW_ADJUST"),
        CHANNEL_DATA => Some("CHANNEL_DATA"),
        CHANNEL_EXTENDED_DATA => Some("CHANNEL_EXTENDED_DATA"),
        CHANNEL_EOF => Some("CHANNEL_EOF"),
        CHANNEL_CLOSE => Some("CHANNEL_CLOSE"),
        CHANNEL_REQUEST => Some("CHANNEL_REQUEST"),
        CHANNEL_SUCCESS => Some("CHANNEL_SUCCESS"),
        CHANNEL_FAILURE => Some("CHANNEL_FAILURE"),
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
