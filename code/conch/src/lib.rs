//! conch: an SSH client and server built from scratch, one chapter at a
//! time.
//!
//! A conch is the shell you blow to call someone across a distance: a
//! secure *shell*. Each chapter adds one module here.
//!
//! Learning code: not audited, not certified, never for real secrets.

// The terminal (chapter 8: a pseudo-terminal, raw mode, the window size)
// needs a few calls into the operating system (openpty, tcsetattr, ioctl),
// which Rust can only make in `unsafe` blocks. So unsafe code is denied
// everywhere, and only the `pty*` and `term*` modules may say
// `#[allow(unsafe_code)]`, with a `// SAFETY:` comment on every block.
// code/tools/conch-check.sh enforces both rules.
#![deny(unsafe_code)]

/// Chapter 1: a remote shell with no lock (serve, run) and Nikhil's tap,
/// all over plain TCP on 127.0.0.1.
pub mod plain;

/// Chapter 2: SSH's data types (RFC 4251, section 5).
pub mod wire;

/// Chapter 2: the binary packet (RFC 4253, section 6).
pub mod packet;

/// Chapter 2: message type numbers (RFC 4253, section 12).
pub mod msg;

/// Chapter 2: KEXINIT, the menus, and agreeing on names (RFC 4253 7.1).
pub mod kexinit;

/// Chapter 2: random bytes, from the OS or (for repeatable runs) a seed.
pub mod random;

/// Chapter 2: conch sends and reads the version lines (RFC 4253 4.2).
pub mod version;

/// Chapter 2: `conch client`, up to the agreed names.
pub mod client;

/// Chapter 2: `conch tap`, a tap that reads packets: what Nikhil sees.
pub mod tap;

/// Chapter 3: SHA-256 (FIPS 180-4), built from scratch.
pub mod sha256;

/// Chapter 3: curve25519-sha256 (RFC 8731): the exchange hash H, the
/// session id and the six keys A to F.
pub mod kex;

/// Chapter 3: X25519 key agreement (RFC 7748), copied unchanged from the
/// VPN book's pouch (conch/NOTE.md) and taught again in chapter 3.
pub mod x25519;

/// Chapter 5: ChaCha20 (RFC 8439), copied unchanged from the VPN book's
/// pouch (conch/NOTE.md). OpenSSH's chacha20-poly1305@openssh.com uses
/// it with a 64-bit nonce and a 64-bit counter, built in chapter 5.
pub mod chacha20;

/// Chapter 5: Poly1305 (RFC 8439), copied unchanged from the VPN book's
/// pouch (conch/NOTE.md).
pub mod poly1305;
