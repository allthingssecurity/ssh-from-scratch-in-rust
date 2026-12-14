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

/// Chapter 4: SHA-512 (FIPS 180-4), for Ed25519.
pub mod sha512;

/// Chapter 4: Ed25519 signatures, checking and signing (RFC 8032).
pub mod ed25519;

/// Chapter 4: SHA-1, only to find hashed names in known_hosts.
pub mod sha1;

/// Chapter 4: HMAC (RFC 2104).
pub mod hmac;

/// Chapter 4: base64 (RFC 4648), for known_hosts and fingerprints.
pub mod base64;

/// Chapter 4: the server's host key and signature (RFC 8709).
pub mod hostkey;

/// Chapter 4: known_hosts, plain and hashed lines.
pub mod known_hosts;

/// Chapter 4: `conch mitm`, Nikhil's man in the middle.
pub mod mitm;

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

/// Chapter 5: chacha20-poly1305@openssh.com, OpenSSH's seal, built on
/// the two copied files above.
pub mod chachapoly;

/// Chapter 5: one direction of the connection: its sequence number, and
/// its seal from NEWKEYS on.
pub mod transport;

/// Chapter 6: OpenSSH's private key file (openssh-key-v1), without a
/// passphrase.
pub mod keyfile;

/// Chapter 6: user authentication (RFC 4252): none, password and
/// publickey, and the server's ext-info (RFC 8308).
pub mod userauth;

/// Chapter 7: the login of chapters 1 to 6 in one call, quietly, for
/// commands that run something after it.
pub mod connect;

/// Chapter 7: channels (RFC 4254): numbered calls on one connection,
/// each with its own window.
pub mod channel;

/// Chapter 7: `conch exec`: commands on the box, one channel each.
pub mod exec;

/// Chapter 8: asking the box for a terminal (pty-req and its encoded
/// terminal modes), window-change and signal (RFC 4254 6.2, 6.7, 6.9).
pub mod pty;

/// Chapter 8: Kavya's own terminal: its settings, raw mode and the way
/// back, its window size and SIGWINCH. Allowed `unsafe` (see above).
pub mod term_unix;

/// Chapter 8: `conch exec -t`: a session with a terminal at the box.
pub mod terminal;

/// Chapter 8: a pseudo-terminal of our own, for `conch drive`. Allowed
/// `unsafe` (see above).
pub mod pty_unix;

/// Chapter 8: a small screen that applies escape sequences, so a
/// recorded session prints as a person would have seen it.
pub mod screen;

/// Chapter 8: `conch drive`: a person at a terminal, played by a
/// program, to record the book's terminal sessions.
pub mod drive;

/// Chapter 9: making a host key from the OS's random numbers, in
/// OpenSSH's file formats, and Dhruv's weak way (Debian, 2008).
pub mod keygen;

/// Chapter 9: the box's side of authorized_keys.
pub mod authorized;

/// Chapter 9: the account the server runs as, and its login shell on a
/// new pseudo-terminal (openpty, fork, execve). Allowed `unsafe`.
pub mod pty_session;

/// Chapter 9: `conch server`, the box's half of chapters 1 to 8.
pub mod server;

/// Chapter 10: the forwarding messages (RFC 4254 7): direct-tcpip,
/// tcpip-forward and forwarded-tcpip.
pub mod forward;

/// Chapter 10: a small SOCKS5 server (RFC 1928), for -D.
pub mod socks;

/// Chapter 10: Kavya's side of -L, -R, -D and the jump host.
pub mod tunnel;

/// Chapter 11: SFTP version 3 (draft-ietf-secsh-filexfer-02): its
/// packets, file attributes and status codes.
pub mod sftp;

/// Chapter 11: `conch sftp`, Kavya's side: requests with ids, many in
/// flight.
pub mod sftp_client;

/// Chapter 11: `conch sftp-server`, the box's side, confined to one
/// folder.
pub mod sftp_server;

/// Chapter 11: `conch lag`, a relay that adds a fixed delay each way.
pub mod lag;

/// Chapter 12: the agent protocol (RFC 9987): conch's client asks an
/// agent to sign, and `conch agent` is one.
pub mod agent;
/// Chapter 13: certificates (draft-ietf-sshm-cert-03): signing, reading
/// and checking them, and `ssh-keygen -L`'s way of printing one.
pub mod cert;

/// Chapter 14: mlkem768x25519-sha256 (RFC 10042), the hybrid key
/// exchange: ML-KEM-768 (the copied vendor/bedrock) beside X25519.
pub mod pqkex;

/// Chapter 15: AES-256 (FIPS 197), for aes256-gcm@openssh.com.
pub mod aes;

/// Chapter 15: GCM (NIST SP 800-38D) and aes256-gcm@openssh.com
/// (RFC 5647 7).
pub mod aesgcm;

/// Chapter 15: a connection that lasts all day: new keys (RFC 4253 9)
/// and keepalives, on both sides.
pub mod rekey;

/// Chapter 15: `conch fuzz`, a small mutation fuzzer for every parser
/// that reads the other end's bytes.
pub mod fuzz;

/// Chapter 16: strict key exchange (draft-ietf-sshm-strict-kex-03), the
/// answer to Terrapin: nothing but the key exchange before the first
/// NEWKEYS, and the sequence numbers back to 0 after each NEWKEYS.
pub mod strict;

/// Chapter 16: `conch terrapin`, Nikhil's tamperer for the handshake:
/// one IGNORE in, one sealed packet out.
pub mod terrapin;
