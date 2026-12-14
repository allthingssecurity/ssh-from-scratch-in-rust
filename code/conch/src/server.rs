//! Chapter 9: conch-server, the box's half of everything chapters 1 to 8
//! built from Kavya's side.
//!
//! One connection, in order:
//!   version lines; the two KEXINITs; the client's KEX_ECDH_INIT, and the
//!   server's reply: its host key, its own X25519 public key, and its
//!   signature over H (RFC 5656 4, RFC 8731); NEWKEYS both ways, then
//!   everything sealed; "ssh-userauth"; publickey logins checked against
//!   an authorized_keys file (RFC 4252 7); then session channels, each
//!   running one command or the account's own login shell, with a
//!   pseudo-terminal when the client asks for one (RFC 4254 6).
//!
//! Chapter 12: agent forwarding. With `--agent-dir`, a session may ask
//! for "auth-agent-req@openssh.com"; conch-server then listens on a Unix
//! socket in that folder, names it in SSH_AUTH_SOCK for the session's
//! program, and carries each call to it back to the client as an
//! "auth-agent@openssh.com" channel (RFC 9987 7).
//!
//! Chapter 16: strict KEX (strict.rs), and a time limit for the login
//! (sshd's LoginGraceTime), kept by a thread rather than a signal.
//!
//! It runs as you and logs in only you. It has none of what a server
//! for other people needs (see the chapter): it is for learning, on
//! 127.0.0.1, never for real machines or real secrets.

use crate::authorized;
use crate::cert::{self, CERT_ED25519, Cert};
use crate::channel::{self, Inbound, Outbound};
use crate::connect::{Log, Receiver, Sender};
use crate::ed25519;
use crate::forward::{self, HostPort};
use crate::hostkey::{self, ED25519, HostKey};
use crate::kex::{self, KAs};
use crate::kexinit::{self, KexInit};
use crate::keyfile::{self, UserKey};
use crate::msg;
use crate::pty::{self, WinSize};
use crate::pty_session::{self, Account, Exit};
use crate::random::Random;
use crate::rekey;
use crate::strict;
use crate::transport::Direction;
use crate::userauth::USERAUTH_60;
use crate::wire::{Reader, Writer, hex};
use crate::{pqkex, version};
use std::collections::VecDeque;
use std::fs::File;
use std::io::{BufReader, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::os::unix::net::{UnixListener, UnixStream};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};

pub struct Options {
    pub port: u16,
    /// The host key file (openssh-key-v1, no passphrase).
    pub host_key: String,
    /// The keys that may log in as this account.
    pub authorized_keys: String,
    /// Every packet, and what Nikhil saw, on standard error.
    pub log: bool,
    /// Dhruv's traps, on the server's side: K hashed as a string for
    /// curve25519-sha256 (chapter 3), or as an mpint for the hybrid
    /// (chapter 14). None: each method's own rule.
    pub k_as: Option<KAs>,
    /// Chapter 14: offer this one key exchange instead of conch's menu.
    pub kex: Option<String>,
    /// Chapter 16: offer strict KEX (on unless `--no-strict`).
    pub strict: bool,
    /// Chapter 16: seconds a client has to log in (sshd's
    /// LoginGraceTime, 120 by default); 0 for no limit.
    pub login_grace: u64,
    /// Stop after this many connections (for the book's scripted runs).
    pub calls: Option<usize>,
    /// Chapter 11: the folder the "sftp" subsystem serves (none: the
    /// box says no to it).
    pub sftp: Option<String>,
    /// Chapter 11: where `conch sftp-server` writes its packet log.
    pub sftp_log: Option<String>,
    /// Chapter 12: where forwarded agent sockets go (none: the box says
    /// no to agent forwarding).
    pub agent_dir: Option<String>,
    /// Chapter 13: the box's host certificate (sshd's HostCertificate).
    pub host_cert: Option<String>,
    /// Chapter 13: CA keys whose user certificates may log in
    /// (sshd's TrustedUserCAKeys).
    pub trusted_user_ca: Option<String>,
    /// Chapter 13: the names a user certificate may carry to log in to
    /// this account, one a line (sshd's AuthorizedPrincipalsFile).
    /// Without it, the account's own name.
    pub principals: Option<String>,
    /// Chapter 13: keys that may never log in, certificate or not
    /// (sshd's RevokedKeys, as a plain list of public keys).
    pub revoked_keys: Option<String>,
    /// Chapter 15: ciphers, new keys and keepalives (sshd's Ciphers,
    /// RekeyLimit, ClientAliveInterval and ClientAliveCountMax).
    pub long: rekey::Settings,
}

/// What every connection shares.
struct TheBox {
    opts: Options,
    host: UserKey,
    account: Account,
    /// Chapter 13: the host certificate's blob, if the box has one.
    host_cert: Option<Vec<u8>>,
}

/// RFC 4252 7 and OpenSSH's MaxAuthTries: six tries, then goodbye.
const TRIES: usize = 6;

pub fn run(opts: Options) -> Result<(), String> {
    let account = pty_session::me().map_err(|e| e.to_string())?;
    let (_, host) = keyfile::load(&opts.host_key)?;
    let host_cert = match &opts.host_cert {
        None => None,
        Some(path) => {
            let (c, blob) = cert::read_file(path)?;
            if c.key != host.public || c.role != cert::HOST {
                return Err(format!(
                    "{path} is not a host certificate for {}",
                    opts.host_key
                ));
            }
            Some((
                blob,
                format!(
                    "host certificate ID \"{}\" serial {} for {}, valid {} \
                     ({path})",
                    c.key_id,
                    c.serial,
                    c.principals.join(","),
                    cert::validity_text(c.valid_after, c.valid_before)
                ),
            ))
        }
    };
    let text = std::fs::read_to_string(&opts.authorized_keys)
        .map_err(|e| format!("{}: {e}", opts.authorized_keys))?;
    let (keys, notes) = authorized::parse(&text);
    let addr = SocketAddr::from(([127, 0, 0, 1], opts.port));
    let l = TcpListener::bind(addr).map_err(|e| format!("{addr}: {e}"))?;
    eprintln!(
        "conch-server {}: listening on {addr}, as {} \
         (uid {}, shell {})",
        env!("CARGO_PKG_VERSION"),
        account.name,
        account.uid,
        account.shell
    );
    eprintln!("host key {} ({})", host.public.fingerprint(), opts.host_key);
    let host_cert = host_cert.map(|(blob, line)| {
        eprintln!("{line}");
        blob
    });
    eprintln!(
        "authorized_keys: {} key(s) for {} ({})",
        keys.len(),
        account.name,
        opts.authorized_keys
    );
    for n in &notes {
        eprintln!("  {n}");
    }
    let calls = opts.calls;
    let b = Arc::new(TheBox {
        opts,
        host,
        account,
        host_cert,
    });
    let mut threads = Vec::new();
    for (i, stream) in l.incoming().enumerate() {
        let stream = stream.map_err(|e| e.to_string())?;
        let b = b.clone();
        threads.push(std::thread::spawn(move || {
            let peer = stream
                .peer_addr()
                .map(|a| a.to_string())
                .unwrap_or_default();
            if let Err(e) = connection(stream, &b) {
                eprintln!("conch-server: {peer}: {e}");
            }
        }));
        if calls.is_some_and(|n| i + 1 >= n) {
            break;
        }
    }
    for t in threads {
        let _ = t.join();
    }
    Ok(())
}

/// Chapter 16: sshd's LoginGraceTime, without a signal handler. A
/// thread waits on a channel for the grace time; if the login has not
/// finished by then, it writes one log line and shuts the socket. The
/// connection's own thread then finds its next read failing and ends in
/// the ordinary way, on its own stack, holding its own locks.
struct Grace {
    done: Option<mpsc::Sender<()>>,
}

impl Grace {
    fn start(
        stream: &TcpStream,
        secs: u64,
        peer: &str,
    ) -> Result<Grace, String> {
        if secs == 0 {
            return Ok(Grace { done: None });
        }
        let s = stream.try_clone().map_err(|e| e.to_string())?;
        let (tx, rx) = mpsc::channel::<()>();
        let port = port_of(peer).to_string();
        std::thread::spawn(move || {
            if rx.recv_timeout(Duration::from_secs(secs))
                == Err(mpsc::RecvTimeoutError::Timeout)
            {
                eprintln!(
                    "conch-server: no login from 127.0.0.1 port {port} \
                     within {secs} s; closing"
                );
                let _ = s.shutdown(Shutdown::Both);
            }
        });
        Ok(Grace { done: Some(tx) })
    }

    /// The login finished: the timer thread ends at once.
    fn done(&self) {
        if let Some(tx) = &self.done {
            let _ = tx.send(());
        }
    }
}

/// The port of an address, for log lines in OpenSSH's own words.
fn port_of(a: &str) -> &str {
    a.rsplit(':').next().unwrap_or("")
}

fn connection(stream: TcpStream, b: &TheBox) -> Result<(), String> {
    let e = |x: std::io::Error| x.to_string();
    let mut rng = Random::from_env().map_err(e)?;
    let log = Log {
        on: b.opts.log,
        start: Instant::now(),
        me: stream
            .local_addr()
            .map(|a| a.to_string())
            .unwrap_or_default(),
        peer: stream
            .peer_addr()
            .map(|a| a.to_string())
            .unwrap_or_default(),
        watcher: "Nikhil",
    };
    eprintln!(
        "Connection from 127.0.0.1 port {} on 127.0.0.1 port {}",
        port_of(&log.peer),
        port_of(&log.me)
    );
    if log.on {
        eprintln!("(-> the box sends, <- the box receives)");
    }
    // Chapter 16: the time limit for the login, kept by a thread.
    let grace = Grace::start(&stream, b.opts.login_grace, &log.peer)?;
    let mut out = stream.try_clone().map_err(e)?;
    let mut inp = BufReader::new(stream);

    // Chapter 1: the box speaks first.
    let n = version::send(&mut out).map_err(e)?;
    log.short(true, None, n, &format!("version line {}", version::line()));
    let (v_c, n) = version::read(&mut inp).map_err(e)?;
    log.short(false, None, n, &format!("version line {v_c}"));

    // Chapter 2: both menus; the client's order decides (RFC 4253 7.1).
    let mut cookie = [0u8; 16];
    rng.fill(&mut cookie).map_err(e)?;
    let mut menu = b.opts.long.menu(KexInit::conch(cookie));
    if b.host_cert.is_some() {
        // Chapter 13: the certificate first; a client without a CA line
        // still gets the bare key.
        menu.menus[1].insert(0, CERT_ED25519.to_string());
    }
    if let Some(name) = &b.opts.kex {
        menu = menu.kex_only(name);
    }
    if b.opts.strict {
        menu = strict::offer(menu, false);
    }
    // Chapter 16: each direction counts its packets from the first, an
    // IGNORE included (RFC 4253 6.4 and 11.2).
    let (mut up_dir, mut down_dir) = (Direction::new(0), Direction::new(0));
    let i_s = menu.encode();
    let s = up_dir.send(&mut out, &i_s, &mut rng).map_err(e)?;
    log.short(true, Some(s.seq), s.wire.len(), &msg::label(msg::KEXINIT));
    let mut passed = 0;
    let r = strict::kex_read(&mut down_dir, &mut inp, None, &mut passed, &log)?;
    log.short(
        false,
        Some(r.seq),
        r.packet.wire_len(),
        &msg::label(r.packet.msg_type()),
    );
    let i_c = r.packet.payload;
    let theirs = KexInit::decode(&i_c).map_err(|x| x.to_string())?;
    let agreed =
        kexinit::negotiate(&theirs, &menu).map_err(|x| x.to_string())?;
    let strict = strict::agreed(&theirs, &menu);
    strict::first_was_kexinit(strict, passed)?;
    if log.on {
        eprintln!(
            "  agreed: {}, {}, {}",
            agreed.kex, agreed.host_key, agreed.cipher[0]
        );
        eprintln!("  strict KEX: {}", if strict { "yes" } else { "no" });
    }

    // Chapter 3, the other half: the client's Q_C in, the box's reply out.
    // Chapter 14: the same two messages carry the hybrid's shares.
    let mut skip = 0;
    let r = strict::kex_read(
        &mut down_dir,
        &mut inp,
        Some(strict),
        &mut skip,
        &log,
    )?;
    let p = r.packet;
    log.short(false, Some(r.seq), p.wire_len(), &msg::label(p.msg_type()));
    let q_c = pqkex::init_share(&p.payload).map_err(|x| x.to_string())?;
    let (q_s, agreed_k) =
        pqkex::answer(&agreed.kex, &q_c, &mut rng, b.opts.k_as)
            .map_err(|x| format!("the client's share: {x}"))?;
    let k = agreed_k.k;
    // Chapter 13: K_S is the certificate when the client asked for one.
    let k_s = match &b.host_cert {
        Some(blob) if agreed.host_key == CERT_ED25519 => blob.clone(),
        _ => b.host.public.blob(),
    };
    let h = kex::Exchange {
        v_c: &v_c,
        v_s: &version::line(),
        i_c: &i_c,
        i_s: &i_s,
        k_s: &k_s,
        q_c: &q_c,
        q_s: &q_s,
        k: &k,
    }
    .hash();
    // Chapter 4, the other half: the box signs H with its host key.
    let sig = hostkey::sign_h(&b.host.key, &h);
    let reply = pqkex::Reply {
        host_key: k_s.clone(),
        q_s,
        signature: sig,
    };
    let sent = up_dir
        .send(&mut out, &reply.encode(), &mut rng)
        .map_err(e)?;
    if log.on {
        let rule = if agreed.kex == pqkex::NAME {
            KAs::String
        } else {
            KAs::Mpint
        };
        let how = b.opts.k_as.unwrap_or(rule);
        eprintln!(
            "  K, first byte {:02x}, hashed as {} bytes ({}{}); H {}...",
            agreed_k.secret[0],
            k.len(),
            match how {
                KAs::Mpint => "an mpint",
                KAs::String => "a string",
            },
            if how == rule { "" } else { ": Dhruv's way" },
            hex(&h[..8])
        );
        eprintln!(
            "  H signed with the host key {}",
            b.host.public.fingerprint()
        );
    }
    let t = msg::label(msg::KEX_ECDH_REPLY);
    log.short(true, Some(sent.seq), sent.wire.len(), &t);
    let keys = kex::keys(&k, &h, &h, kex::NEED);

    // Chapter 5: NEWKEYS both ways, then the box seals with key D and
    // opens with key C.
    let closer = out.try_clone().map_err(e)?;
    let mut up = Sender::new(Box::new(out), up_dir, rng);
    let mut down: Receiver =
        up.receiver(BufReader::new(Box::new(inp)), down_dir);
    let (seq, n) = up.send(&[msg::NEWKEYS])?;
    log.short(true, Some(seq), n, &msg::label(msg::NEWKEYS));
    // Chapter 16: under strict KEX, both counts start again at 0.
    strict::reset(&mut rekey::lock(&up.link).dir, strict);
    let r = strict::kex_read(
        &mut down.dir,
        &mut down.inp,
        Some(strict),
        &mut skip,
        &log,
    )
    .map_err(|x| format!("waiting for NEWKEYS: {x}"))?;
    log.short(
        false,
        Some(r.seq),
        r.packet.wire_len(),
        &msg::label(r.packet.msg_type()),
    );
    if r.packet.msg_type() != msg::NEWKEYS {
        return Err(format!(
            "expected NEWKEYS, got {}",
            msg::label(r.packet.msg_type())
        ));
    }
    strict::reset(&mut down.dir, strict);
    // Chapter 15: the agreed cipher, chacha20-poly1305 or AES-GCM.
    let (seal_up, seal_down) = crate::connect::seals(&agreed, &keys, false)?;
    up.start(seal_up);
    down.dir.start(seal_down);

    let (seq, wire, payload) = next(&mut down, &log)?;
    let mut r = Reader::new(&payload);
    let service = (r.byte("type"), r.string("service name"));
    if !matches!(service, (Ok(msg::SERVICE_REQUEST), Ok(b"ssh-userauth"))) {
        return Err(format!(
            "expected SERVICE_REQUEST, got {}",
            msg::label(payload[0])
        ));
    }
    log.short(
        false,
        Some(seq),
        wire,
        "type 5 (SERVICE_REQUEST) \"ssh-userauth\"",
    );
    let mut w = Writer::new();
    w.byte(msg::SERVICE_ACCEPT).string(b"ssh-userauth");
    let (seq, n) = up.send(&w.finish())?;
    log.short(true, Some(seq), n, &msg::label(msg::SERVICE_ACCEPT));

    // Chapter 6, the other half.
    login(&mut up, &mut down, &log, b, &h)?;
    grace.done();
    // Chapter 15: new keys and keepalives from here on.
    let ctx = rekey::Context {
        role: rekey::Role::Server {
            k_s: k_s.clone(),
            key: b.host.key.clone(),
        },
        v_c: v_c.clone(),
        v_s: version::line(),
        session_id: h.to_vec(),
        menu: menu.clone(),
        strict,
        limits: b.opts.long.limits,
        alive: b.opts.long.alive(),
        log: b.opts.long.log,
        start: log.start,
        peer: format!("client 127.0.0.1 port {}", port_of(&log.peer)),
    };
    rekey::lock(&up.link).attach(ctx, Some(closer));
    rekey::ticker(&up.link);
    sessions(up, down, &log, b)
}

/// The next packet that is not a note to pass over (RFC 4253 11.2, 11.3).
fn next(
    down: &mut Receiver,
    log: &Log,
) -> Result<(u32, usize, Vec<u8>), String> {
    loop {
        let r = down.read()?;
        let t = r.packet.msg_type();
        if t == msg::IGNORE || t == msg::DEBUG {
            log.short(false, Some(r.seq), r.packet.wire_len(), &msg::label(t));
            continue;
        }
        if t == msg::DISCONNECT {
            return Err("the client hung up".into());
        }
        return Ok((r.seq, r.packet.wire_len(), r.packet.payload));
    }
}

fn failure(up: &mut Sender, log: &Log, why: &str) -> Result<(), String> {
    let mut w = Writer::new();
    w.byte(msg::USERAUTH_FAILURE)
        .name_list(&["publickey"])
        .boolean(false);
    let (seq, n) = up.send(&w.finish())?;
    log.short(
        true,
        Some(seq),
        n,
        &format!("type 51 (USERAUTH_FAILURE): publickey ({why})"),
    );
    Ok(())
}

/// RFC 4252: the login. Only "publickey", only for the account the box
/// runs as, only with a key in authorized_keys, and only with a good
/// signature over this connection's session id.
fn login(
    up: &mut Sender,
    down: &mut Receiver,
    log: &Log,
    b: &TheBox,
    session_id: &[u8],
) -> Result<(), String> {
    for _ in 0..TRIES {
        let (seq, wire, payload) = next(down, log)?;
        let t = payload[0];
        if t != msg::USERAUTH_REQUEST {
            // RFC 4252 6: channel messages (80 and up) before the login
            // is complete are an error. A server that runs them anyway
            // runs a stranger's commands.
            let mut w = Writer::new();
            w.byte(msg::DISCONNECT)
                .uint32(2)
                .string(b"not before the login")
                .string(b"");
            let _ = up.send(&w.finish());
            return Err(format!(
                "{} before the login: refused, connection closed",
                msg::label(t)
            ));
        }
        let mut r = Reader::new(&payload[1..]);
        let user = String::from_utf8_lossy(
            r.string("user").map_err(|e| e.to_string())?,
        )
        .into_owned();
        let service = r.string("service").map_err(|e| e.to_string())?;
        let method = String::from_utf8_lossy(
            r.string("method").map_err(|e| e.to_string())?,
        )
        .into_owned();
        let what =
            format!("type 50 (USERAUTH_REQUEST): \"{user}\", \"{method}\"");
        if service != b"ssh-connection" || method != "publickey" {
            log.short(false, Some(seq), wire, &what);
            failure(up, log, "the only method here")?;
            continue;
        }
        let signed = r.boolean("has signature").map_err(|e| e.to_string())?;
        let alg = r.string("algorithm").map_err(|e| e.to_string())?.to_vec();
        let blob = r.string("public key").map_err(|e| e.to_string())?.to_vec();
        // Where the signature starts: everything before it was signed.
        let before_sig = 1 + r.pos();
        let sig = if signed {
            Some(r.string("signature").map_err(|e| e.to_string())?.to_vec())
        } else {
            None
        };
        log.short(
            false,
            Some(seq),
            wire,
            &format!(
                "{what}, {}",
                if signed {
                    "signed"
                } else {
                    "no signature: may this key log in?"
                }
            ),
        );
        if revoked(b, &blob)? {
            failure(up, log, "revoked")?;
            continue;
        }
        let line = if alg == CERT_ED25519.as_bytes() {
            // Chapter 13: a user certificate. The CA vouches for the key;
            // no authorized_keys line is needed.
            match user_cert(b, &blob, &log.peer) {
                Ok(c) if user == b.account.name => c,
                Ok(_) => {
                    failure(
                        up,
                        log,
                        &format!("this box logs in only {}", b.account.name),
                    )?;
                    continue;
                }
                Err(why) => {
                    failure(up, log, &why)?;
                    continue;
                }
            }
        } else {
            let key =
                match (alg == ED25519.as_bytes(), HostKey::from_blob(&blob)) {
                    (true, Ok(k)) => k,
                    _ => {
                        failure(
                            up,
                            log,
                            "conch-server knows only ssh-ed25519",
                        )?;
                        continue;
                    }
                };
            // Read every time, as sshd does: a key added a minute ago
            // counts.
            let text = std::fs::read_to_string(&b.opts.authorized_keys)
                .map_err(|e| format!("{}: {e}", b.opts.authorized_keys))?;
            let (keys, _) = authorized::parse(&text);
            match authorized::find(&keys, &key) {
                Some(entry) if user == b.account.name => Login {
                    key,
                    line: format!("line {} of authorized_keys", entry.line),
                    accepted: format!("ssh-ed25519 {}", key.fingerprint()),
                },
                Some(_) => {
                    failure(
                        up,
                        log,
                        &format!("this box logs in only {}", b.account.name),
                    )?;
                    continue;
                }
                None => {
                    failure(
                        up,
                        log,
                        &format!(
                            "{} is not in authorized_keys",
                            key.fingerprint()
                        ),
                    )?;
                    continue;
                }
            }
        };
        let key = line.key;
        let Some(sig) = sig else {
            // RFC 4252 7: "yes, a signature with that key would do".
            let mut w = Writer::new();
            w.byte(USERAUTH_60).string(&alg).string(&blob);
            let (seq, n) = up.send(&w.finish())?;
            log.short(
                true,
                Some(seq),
                n,
                &format!("type 60 (USERAUTH_PK_OK): yes, {}", line.line),
            );
            continue;
        };
        // RFC 4252 7: the client signed the session id (as a string),
        // then this request up to the signature. Rebuild exactly that.
        let mut data = Writer::new();
        data.string(session_id).bytes(&payload[..before_sig]);
        let ok = hostkey::signature_from_blob(&sig)
            .map_err(|e| e.to_string())
            .and_then(|s| {
                ed25519::verify(&key.0, &data.finish(), &s)
                    .map_err(|e| e.to_string())
            });
        if let Err(why) = ok {
            failure(up, log, &format!("bad signature: {why}"))?;
            continue;
        }
        eprintln!(
            "Accepted publickey for {user} from 127.0.0.1 port {} {}",
            port_of(&log.peer),
            line.accepted
        );
        let (seq, n) = up.send(&[msg::USERAUTH_SUCCESS])?;
        log.short(true, Some(seq), n, &msg::label(msg::USERAUTH_SUCCESS));
        return Ok(());
    }
    let mut w = Writer::new();
    w.byte(msg::DISCONNECT)
        .uint32(2)
        .string(b"Too many authentication failures")
        .string(b"");
    let _ = up.send(&w.finish());
    Err(format!("{TRIES} failed tries: disconnected"))
}

/// A key that may log in, why, and how the log names it.
struct Login {
    key: HostKey,
    line: String,
    accepted: String,
}

/// Chapter 13: sshd's RevokedKeys. A plain list of public keys, read on
/// every try, as sshd reads it: a line added a minute ago counts. A
/// certificate is refused when its own key is on the list.
fn revoked(b: &TheBox, blob: &[u8]) -> Result<bool, String> {
    let Some(path) = &b.opts.revoked_keys else {
        return Ok(false);
    };
    let text =
        std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
    let key = match Cert::decode(blob) {
        Ok(c) => c.key,
        Err(_) => match HostKey::from_blob(blob) {
            Ok(k) => k,
            Err(_) => return Ok(false),
        },
    };
    let hit = authorized::find(&authorized::parse(&text).0, &key).is_some();
    if hit {
        let kind = if Cert::decode(blob).is_ok() {
            "ED25519-CERT"
        } else {
            "ED25519"
        };
        eprintln!(
            "Authentication key {kind} {} revoked by file {path}",
            key.fingerprint()
        );
    }
    Ok(hit)
}

/// Chapter 13: sshd's checks of a user certificate (draft 3.1): a CA
/// from the trusted file, the user role, the dates, a name from the
/// principals file, and only critical options conch-server carries
/// out. It runs no forced command, so a certificate with force-command
/// is refused, as the draft says for an option a side does not know.
fn user_cert(b: &TheBox, blob: &[u8], peer: &str) -> Result<Login, String> {
    let c = Cert::decode(blob).map_err(|e| format!("certificate: {e}"))?;
    let Some(ca_file) = &b.opts.trusted_user_ca else {
        return Err("no --trusted-user-ca: certificates are not taken".into());
    };
    let text = std::fs::read_to_string(ca_file)
        .map_err(|e| format!("{ca_file}: {e}"))?;
    let cas: Vec<HostKey> =
        authorized::parse(&text).0.iter().map(|e| e.key).collect();
    let names: Vec<String> = match &b.opts.principals {
        None => vec![b.account.name.clone()],
        Some(path) => std::fs::read_to_string(path)
            .map_err(|e| format!("{path}: {e}"))?
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .map(str::to_string)
            .collect(),
    };
    let from = peer.parse::<SocketAddr>().ok().and_then(|a| match a.ip() {
        std::net::IpAddr::V4(v4) => Some(v4),
        _ => None,
    });
    let policy = cert::Policy {
        role: cert::USER,
        cas: &cas,
        names: &names,
        now: cert::now()?,
        from,
        obeys: &["source-address"],
    };
    match c.check(&policy) {
        Ok(name) => {
            eprintln!(
                "Accepted certificate ID \"{}\" (serial {}) for {name} signed by \
                 ED25519 CA {} via {ca_file}",
                c.key_id,
                c.serial,
                c.ca.fingerprint()
            );
            Ok(Login {
                key: c.key,
                line: format!("certificate for {name}"),
                accepted: format!(
                    "ED25519-CERT {} ID {} (serial {}) CA ED25519 {}",
                    c.key.fingerprint(),
                    c.key_id,
                    c.serial,
                    c.ca.fingerprint()
                ),
            })
        }
        Err(why) => {
            eprintln!(
                "Refusing certificate ID \"{}\" serial={} signed by ED25519 CA \
                 {}: {why}",
                c.key_id,
                c.serial,
                c.ca.fingerprint()
            );
            Err(format!("certificate refused: {why}"))
        }
    }
}

/// What the client asked for with pty-req (RFC 4254 6.2).
#[derive(Debug, Clone)]
struct PtyReq {
    term: String,
    size: WinSize,
    /// The terminal modes (RFC 4254 8), decoded as chapter 8 encoded them.
    modes: Vec<pty::Mode>,
}

/// One call on the trunk line, from the box's side.
struct Chan {
    ours: u32,
    theirs: u32,
    inbound: Inbound,
    outbound: Outbound,
    pty: Option<PtyReq>,
    started: bool,
    /// Bytes for the program's standard input (None: end of input).
    input: Option<mpsc::Sender<Option<Vec<u8>>>>,
    /// The pty, for window-change; and the program's pid, to hang up.
    term: Option<File>,
    pid: Option<i32>,
    /// Output waiting for the client's window: (0 or 1, bytes).
    pending: VecDeque<(u32, Vec<u8>)>,
    /// Output streams still open (2 with pipes, 1 with a pty).
    streams: usize,
    exit: Option<(Exit, Instant)>,
    eof_sent: bool,
    close_sent: bool,
    close_received: bool,
    /// Chapter 10: a forwarded TCP call in place of a program; chapter
    /// 12: or a call to the forwarded agent's socket.
    tcp: Option<Pipe>,
    /// Chapter 12: this session's forwarded agent socket, if it asked.
    agent: Option<Forwarded>,
    /// Chapter 10: a "forwarded-tcpip" the client has not answered yet.
    opening: bool,
    eof_received: bool,
}

enum Event {
    Packet {
        seq: u32,
        wire: usize,
        payload: Vec<u8>,
    },
    Lost(String),
    Output {
        chan: u32,
        code: u32,
        bytes: Vec<u8>,
    },
    OutputEnd {
        chan: u32,
    },
    Exited {
        chan: u32,
        exit: Exit,
    },
    /// Chapter 10: a call came in on a port the client asked for (-R).
    Accepted {
        at: HostPort,
        stream: TcpStream,
        from: HostPort,
    },
    /// Chapter 12: a program on the box called the forwarded agent.
    AgentCall {
        stream: UnixStream,
        socket: String,
    },
}

/// Chapter 10: the ports this connection listens on for the client.
type Listeners = Vec<(HostPort, Arc<AtomicBool>)>;

/// After a program on a pty has ended, how long to wait for the last of
/// its screen before closing the call anyway (a job it left running in
/// the background may hold the terminal open).
const LINGER: Duration = Duration::from_millis(200);

/// Chapter 7, the other half: session channels, until the client goes.
fn sessions(
    mut up: Sender,
    down: Receiver,
    log: &Log,
    b: &TheBox,
) -> Result<(), String> {
    let (tx, rx) = mpsc::channel();
    let net = tx.clone();
    let mut down = down;
    std::thread::spawn(move || {
        loop {
            match down.read() {
                Ok(r) => {
                    let ev = Event::Packet {
                        seq: r.seq,
                        wire: r.packet.wire_len(),
                        payload: r.packet.payload,
                    };
                    if net.send(ev).is_err() {
                        return;
                    }
                }
                Err(e) => {
                    let _ = net.send(Event::Lost(e));
                    return;
                }
            }
        }
    });
    let mut chans: Vec<Chan> = Vec::new();
    let mut next_number = 0;
    let mut listeners: Listeners = Vec::new();
    let result = loop {
        let ev = match rx.recv_timeout(Duration::from_millis(50)) {
            Ok(ev) => Some(ev),
            Err(mpsc::RecvTimeoutError::Timeout) => None,
            Err(_) => break Err("lost the reader".to_string()),
        };
        let step = match ev {
            None => Ok(true),
            Some(Event::Lost(e)) => {
                if chans.is_empty() {
                    break Ok(());
                }
                break Err(format!("the connection ended: {e}"));
            }
            Some(Event::Packet { seq, wire, payload }) => packet(
                &mut up,
                log,
                b,
                &mut chans,
                &mut next_number,
                &tx,
                &mut listeners,
                seq,
                wire,
                &payload,
            ),
            Some(Event::Accepted { at, stream, from }) => {
                let ours = next_number;
                next_number += 1;
                accepted(&mut up, log, &mut chans, ours, at, stream, from)
            }
            Some(Event::AgentCall { stream, socket }) => {
                let ours = next_number;
                next_number += 1;
                agent_call(&mut up, log, &mut chans, ours, stream, &socket)
            }
            Some(Event::Output { chan, code, bytes }) => {
                if let Some(c) = chans.iter_mut().find(|c| c.ours == chan) {
                    c.pending.push_back((code, bytes));
                }
                Ok(true)
            }
            Some(Event::OutputEnd { chan }) => {
                if let Some(c) = chans.iter_mut().find(|c| c.ours == chan) {
                    c.streams = c.streams.saturating_sub(1);
                }
                Ok(true)
            }
            Some(Event::Exited { chan, exit }) => {
                if let Some(c) = chans.iter_mut().find(|c| c.ours == chan) {
                    c.exit = Some((exit, Instant::now()));
                }
                Ok(true)
            }
        };
        match step {
            Ok(true) => {}
            Ok(false) => break Ok(()),
            Err(e) => break Err(e),
        }
        if let Some(e) =
            chans.iter_mut().find_map(|c| flush(&mut up, log, c).err())
        {
            break Err(e);
        }
        chans.retain(|c| !(c.close_sent && c.close_received));
    };
    for c in &chans {
        if let Some(pid) = c.pid {
            pty_session::hang_up(pid);
        }
    }
    for (_, stop) in &listeners {
        stop.store(true, Ordering::Relaxed);
    }
    if log.on {
        eprintln!("the box closes the connection at +{} ms", log.ms());
    }
    result
}

fn send(
    up: &mut Sender,
    log: &Log,
    payload: &[u8],
    what: &str,
) -> Result<(), String> {
    let (seq, n) = up.send(payload)?;
    log.sealed(true, seq, n, what);
    Ok(())
}

/// Output as far as the client's window allows; when the program has
/// ended and its output is all sent: EOF, its exit code, CLOSE.
fn flush(up: &mut Sender, log: &Log, c: &mut Chan) -> Result<(), String> {
    if c.opening {
        return Ok(());
    }
    if c.close_sent {
        c.pending.clear();
        return Ok(());
    }
    while let Some((code, bytes)) = c.pending.front_mut() {
        let n = c.outbound.room(bytes.len());
        if n == 0 {
            return Ok(());
        }
        let chunk: Vec<u8> = bytes.drain(..n).collect();
        let (payload, what) = if *code == 0 {
            (
                channel::data(c.theirs, &chunk),
                format!(
                    "{}: Kavya's channel {}, {n} bytes",
                    msg::label(msg::CHANNEL_DATA),
                    c.theirs
                ),
            )
        } else {
            let mut w = Writer::new();
            w.byte(msg::CHANNEL_EXTENDED_DATA)
                .uint32(c.theirs)
                .uint32(channel::STDERR)
                .string(&chunk);
            (
                w.finish(),
                format!(
                    "{}: Kavya's channel {}, type code 1, {n} bytes of standard error",
                    msg::label(msg::CHANNEL_EXTENDED_DATA),
                    c.theirs
                ),
            )
        };
        send(up, log, &payload, &what)?;
        c.outbound.sent(n);
        if bytes.is_empty() {
            c.pending.pop_front();
        }
    }
    if c.tcp.is_some() {
        return tcp_ends(up, log, c);
    }
    let Some((exit, when)) = c.exit.clone() else {
        return Ok(());
    };
    let drained =
        c.streams == 0 || (c.pty.is_some() && when.elapsed() >= LINGER);
    if !drained {
        return Ok(());
    }
    if !c.eof_sent {
        let what = format!(
            "{}: Kavya's channel {}",
            msg::label(msg::CHANNEL_EOF),
            c.theirs
        );
        send(up, log, &channel::only(msg::CHANNEL_EOF, c.theirs), &what)?;
        c.eof_sent = true;
    }
    let mut w = Writer::new();
    w.byte(msg::CHANNEL_REQUEST).uint32(c.theirs);
    let what = match &exit {
        Exit::Code(n) => {
            w.string(b"exit-status").boolean(false).uint32(*n);
            format!("\"exit-status\", want reply no, status {n}")
        }
        // RFC 4254 6.10: name, core dumped, message, language tag
        Exit::Signal(s) => {
            w.string(b"exit-signal").boolean(false).string(s.as_bytes());
            w.boolean(false).string(b"").string(b"");
            format!("\"exit-signal\", want reply no, signal {s}")
        }
    };
    let what = format!(
        "{}: Kavya's channel {}, {what}",
        msg::label(msg::CHANNEL_REQUEST),
        c.theirs
    );
    send(up, log, &w.finish(), &what)?;
    let what = format!(
        "{}: Kavya's channel {}",
        msg::label(msg::CHANNEL_CLOSE),
        c.theirs
    );
    send(up, log, &channel::only(msg::CHANNEL_CLOSE, c.theirs), &what)?;
    c.close_sent = true;
    Ok(())
}

/// One packet from the client. Ok(false): the client said goodbye.
#[allow(clippy::too_many_arguments)]
fn packet(
    up: &mut Sender,
    log: &Log,
    b: &TheBox,
    chans: &mut Vec<Chan>,
    next_number: &mut u32,
    tx: &mpsc::Sender<Event>,
    listeners: &mut Listeners,
    seq: u32,
    wire: usize,
    payload: &[u8],
) -> Result<bool, String> {
    let t = payload.first().copied().unwrap_or(0);
    let got = |what: &str| log.sealed(false, seq, wire, what);
    let mut r = Reader::new(&payload[1..]);
    let bad = |e: crate::wire::WireError| format!("{}: {e}", msg::label(t));
    match t {
        msg::IGNORE | msg::DEBUG => {
            got(&format!("{}: passed over", msg::label(t)))
        }
        msg::DISCONNECT => {
            let code = r.uint32("reason code").unwrap_or(0);
            let text = r.string("description").unwrap_or(b"");
            got(&format!(
                "{}: reason {code}, \"{}\"",
                msg::label(t),
                String::from_utf8_lossy(text)
            ));
            return Ok(false);
        }
        msg::GLOBAL_REQUEST
            if forward::decode_forward_request(payload)
                .map_err(bad)?
                .is_some() =>
        {
            let (name, want, at) = forward::decode_forward_request(payload)
                .map_err(bad)?
                .expect("checked");
            got(&format!(
                "{}: \"{name}\", want reply {}, {at}",
                msg::label(t),
                yes(want)
            ));
            let reply = if name == forward::TCPIP_FORWARD {
                listen_for_client(at, tx, listeners)
            } else {
                let found =
                    listeners.iter().position(|(a, _)| a.port == at.port);
                found.map(|i| {
                    listeners.remove(i).1.store(true, Ordering::Relaxed);
                    None
                })
            };
            if want {
                let (p, what) = match reply {
                    Some(port) => (
                        forward::request_success(port),
                        msg::label(msg::REQUEST_SUCCESS),
                    ),
                    None => (
                        channel::request_failure(),
                        msg::label(msg::REQUEST_FAILURE),
                    ),
                };
                send(up, log, &p, &what)?;
            }
        }
        msg::CHANNEL_OPEN_CONFIRMATION | msg::CHANNEL_OPEN_FAILURE => {
            let ours = r.uint32("recipient channel").map_err(bad)?;
            let Some(i) =
                chans.iter().position(|c| c.ours == ours && c.opening)
            else {
                got(&msg::label(t));
                return Err(format!("{}: no channel {ours}", msg::label(t)));
            };
            if t == msg::CHANNEL_OPEN_FAILURE {
                got(&format!("{}: the box's channel {ours}", msg::label(t)));
                chans.remove(i);
                return Ok(true);
            }
            let c = &mut chans[i];
            c.theirs = r.uint32("sender channel").map_err(bad)?;
            let window = r.uint32("initial window size").map_err(bad)?;
            let max_packet = r.uint32("maximum packet size").map_err(bad)?;
            got(&format!(
                "{}: the box's channel {ours} is Kavya's channel {}",
                msg::label(t),
                c.theirs
            ));
            c.outbound = Outbound {
                left: window,
                max_packet: max_packet.min(channel::MAX_PACKET),
            };
            c.opening = false;
            join_tcp(c, tx)?;
        }
        msg::CHANNEL_OPEN if payload.get(5..17) == Some(b"direct-tcpip") => {
            let open = forward::Open::decode(payload)
                .map_err(bad)?
                .expect("type 90");
            let ours = *next_number;
            *next_number += 1;
            direct(up, log, chans, tx, ours, open, &got)?;
        }
        msg::GLOBAL_REQUEST => {
            let name = String::from_utf8_lossy(r.string("name").map_err(bad)?)
                .into_owned();
            let want = r.boolean("want reply").map_err(bad)?;
            got(&format!(
                "{}: \"{name}\", want reply {}",
                msg::label(t),
                yes(want)
            ));
            if want {
                send(
                    up,
                    log,
                    &channel::request_failure(),
                    &msg::label(msg::REQUEST_FAILURE),
                )?;
            }
        }
        msg::CHANNEL_OPEN => {
            let kind = String::from_utf8_lossy(r.string("kind").map_err(bad)?)
                .into_owned();
            let theirs = r.uint32("sender channel").map_err(bad)?;
            let window = r.uint32("initial window size").map_err(bad)?;
            let max_packet = r.uint32("maximum packet size").map_err(bad)?;
            got(&format!(
                "{}: \"{kind}\", Kavya's channel {theirs}, window {window}, max packet {max_packet}",
                msg::label(t)
            ));
            if kind != channel::SESSION {
                // RFC 4254 5.1: reason 3, SSH_OPEN_UNKNOWN_CHANNEL_TYPE
                let mut w = Writer::new();
                w.byte(msg::CHANNEL_OPEN_FAILURE).uint32(theirs).uint32(3);
                w.string(b"conch-server opens only session channels")
                    .string(b"");
                let what = format!(
                    "{}: Kavya's channel {theirs}, reason 3",
                    msg::label(msg::CHANNEL_OPEN_FAILURE)
                );
                send(up, log, &w.finish(), &what)?;
                return Ok(true);
            }
            let ours = *next_number;
            *next_number += 1;
            // The full window at once: no WINDOW_ADJUST needed to start.
            let mut w = Writer::new();
            w.byte(msg::CHANNEL_OPEN_CONFIRMATION)
                .uint32(theirs)
                .uint32(ours);
            w.uint32(channel::WINDOW).uint32(channel::MAX_PACKET);
            let what = format!(
                "{}: Kavya's channel {theirs} is the box's channel {ours}, window {}, max packet {}",
                msg::label(msg::CHANNEL_OPEN_CONFIRMATION),
                channel::WINDOW,
                channel::MAX_PACKET
            );
            send(up, log, &w.finish(), &what)?;
            chans.push(Chan {
                ours,
                theirs,
                inbound: Inbound::new(channel::WINDOW),
                outbound: Outbound {
                    left: window,
                    max_packet: max_packet.min(channel::MAX_PACKET),
                },
                pty: None,
                started: false,
                input: None,
                term: None,
                pid: None,
                pending: VecDeque::new(),
                streams: 0,
                exit: None,
                eof_sent: false,
                close_sent: false,
                close_received: false,
                tcp: None,
                agent: None,
                opening: false,
                eof_received: false,
            });
        }
        msg::CHANNEL_WINDOW_ADJUST..=msg::CHANNEL_REQUEST => {
            let ours = r.uint32("recipient channel").map_err(bad)?;
            let Some(c) = chans.iter_mut().find(|c| c.ours == ours) else {
                got(&msg::label(t));
                return Err(format!("{}: no channel {ours}", msg::label(t)));
            };
            channel_message(up, log, b, c, tx, t, &mut r, &got)?;
        }
        _ => {
            got(&msg::label(t));
            // RFC 4253 11.4: a type we do not handle gets type 3
            let mut w = Writer::new();
            w.byte(3).uint32(seq);
            send(up, log, &w.finish(), "type 3 (UNIMPLEMENTED)")?;
        }
    }
    Ok(true)
}

fn yes(b: bool) -> &'static str {
    if b { "yes" } else { "no" }
}

#[allow(clippy::too_many_arguments)]
fn channel_message(
    up: &mut Sender,
    log: &Log,
    b: &TheBox,
    c: &mut Chan,
    tx: &mpsc::Sender<Event>,
    t: u8,
    r: &mut Reader,
    got: &dyn Fn(&str),
) -> Result<(), String> {
    let bad = |e: crate::wire::WireError| format!("{}: {e}", msg::label(t));
    let ours = c.ours;
    match t {
        msg::CHANNEL_WINDOW_ADJUST => {
            let add = r.uint32("bytes to add").map_err(bad)?;
            got(&format!(
                "{}: the box's channel {ours}, add {add}",
                msg::label(t)
            ));
            c.outbound.add(add)?;
        }
        msg::CHANNEL_DATA => {
            let bytes = r.string("data").map_err(bad)?.to_vec();
            got(&format!(
                "{}: the box's channel {ours}, {} bytes",
                msg::label(t),
                bytes.len()
            ));
            c.inbound.arrived(bytes.len())?;
            if let Some(input) = &c.input {
                let _ = input.send(Some(bytes));
            }
            if let Some(add) = c.inbound.adjust() {
                let what = format!(
                    "{}: Kavya's channel {}, add {add}",
                    msg::label(msg::CHANNEL_WINDOW_ADJUST),
                    c.theirs
                );
                send(up, log, &channel::window_adjust(c.theirs, add), &what)?;
            }
        }
        msg::CHANNEL_EOF => {
            got(&format!("{}: the box's channel {ours}", msg::label(t)));
            c.eof_received = true;
            // Without a pty: the end of the program's standard input.
            if c.pty.is_none()
                && let Some(input) = c.input.take()
            {
                let _ = input.send(None);
            }
        }
        msg::CHANNEL_CLOSE => {
            got(&format!("{}: the box's channel {ours}", msg::label(t)));
            c.close_received = true;
            c.input = None;
            if let Some(s) = &c.tcp {
                let _ = s.shutdown(Shutdown::Both);
            }
            if c.exit.is_none()
                && let Some(pid) = c.pid
            {
                pty_session::hang_up(pid);
            }
            if !c.close_sent {
                let what = format!(
                    "{}: Kavya's channel {}",
                    msg::label(msg::CHANNEL_CLOSE),
                    c.theirs
                );
                send(
                    up,
                    log,
                    &channel::only(msg::CHANNEL_CLOSE, c.theirs),
                    &what,
                )?;
                c.close_sent = true;
            }
        }
        msg::CHANNEL_REQUEST => {
            let name =
                String::from_utf8_lossy(r.string("request type").map_err(bad)?)
                    .into_owned();
            let want = r.boolean("want reply").map_err(bad)?;
            let ok = request(b, c, tx, &name, want, r, got)?;
            if want {
                let (reply, word) = if ok {
                    (msg::CHANNEL_SUCCESS, "yes")
                } else {
                    (msg::CHANNEL_FAILURE, "no")
                };
                let what = format!(
                    "{}: Kavya's channel {}: {word}",
                    msg::label(reply),
                    c.theirs
                );
                send(up, log, &channel::only(reply, c.theirs), &what)?;
            }
        }
        _ => got(&format!(
            "{}: the box's channel {ours}: passed over",
            msg::label(t)
        )),
    }
    Ok(())
}

/// One channel request (RFC 4254 6): true if the box did it.
fn request(
    b: &TheBox,
    c: &mut Chan,
    tx: &mpsc::Sender<Event>,
    name: &str,
    want: bool,
    r: &mut Reader,
    got: &dyn Fn(&str),
) -> Result<bool, String> {
    let head = format!(
        "{}: the box's channel {}, \"{name}\", want reply {}",
        msg::label(msg::CHANNEL_REQUEST),
        c.ours,
        yes(want)
    );
    let bad = |e: crate::wire::WireError| format!("\"{name}\": {e}");
    match name {
        "pty-req" => {
            let term = String::from_utf8_lossy(r.string("TERM").map_err(bad)?)
                .into_owned();
            let size = WinSize {
                cols: r.uint32("width, characters").map_err(bad)?,
                rows: r.uint32("height, rows").map_err(bad)?,
                width_px: r.uint32("width, pixels").map_err(bad)?,
                height_px: r.uint32("height, pixels").map_err(bad)?,
            };
            let encoded = r.string("terminal modes").map_err(bad)?;
            let modes = pty::decode_modes(encoded).map_err(bad)?;
            got(&format!(
                "{head}, TERM {term}, {} × {}, {} modes in {} bytes",
                size.cols,
                size.rows,
                modes.len(),
                encoded.len()
            ));
            if c.started {
                return Ok(false);
            }
            c.pty = Some(PtyReq { term, size, modes });
            Ok(true)
        }
        "window-change" => {
            let size = WinSize {
                cols: r.uint32("width, characters").map_err(bad)?,
                rows: r.uint32("height, rows").map_err(bad)?,
                width_px: r.uint32("width, pixels").map_err(bad)?,
                height_px: r.uint32("height, pixels").map_err(bad)?,
            };
            got(&format!("{head}, {} × {}", size.cols, size.rows));
            match &c.term {
                Some(f) => Ok(pty_session::resize(f, size).is_ok()),
                None => Ok(false),
            }
        }
        "subsystem" => {
            let what = String::from_utf8_lossy(
                r.string("subsystem name").map_err(bad)?,
            )
            .into_owned();
            got(&format!("{head}, \"{what}\""));
            // Chapter 11: one subsystem, "sftp", served by conch's own
            // sftp-server, a program of its own on three pipes.
            let Some(root) = b.opts.sftp.as_deref() else {
                return Ok(false);
            };
            if c.started || what != "sftp" {
                return Ok(false);
            }
            let me = std::env::current_exe().map_err(|e| e.to_string())?;
            let mut cmd = Command::new(me);
            cmd.args(["sftp-server", "--root", root]);
            if let Some(l) = &b.opts.sftp_log {
                cmd.args(["--log", l]);
            }
            cmd.env_clear().current_dir(root);
            match piped(c, tx, cmd) {
                Ok(()) => {
                    eprintln!(
                        "Starting session: subsystem sftp (conch sftp-server, \
                         one folder) for {}",
                        b.account.name
                    );
                    c.started = true;
                    Ok(true)
                }
                Err(e) => {
                    eprintln!("conch-server: could not start it: {e}");
                    Ok(false)
                }
            }
        }
        "auth-agent-req@openssh.com" | "agent-req" => {
            got(&head);
            // A decision for both ends: Kavya's -A, and this box's
            // --agent-dir. Without either, no socket and no channel.
            let Some(dir) = b.opts.agent_dir.as_deref() else {
                eprintln!("conch-server: agent forwarding is off here");
                return Ok(false);
            };
            if c.started || c.agent.is_some() {
                return Ok(false);
            }
            match Forwarded::listen(dir, tx) {
                Ok(f) => {
                    eprintln!(
                        "conch-server: forwarding {}'s agent: SSH_AUTH_SOCK={} \
                         for the box's channel {}",
                        b.account.name, f.socket, c.ours
                    );
                    c.agent = Some(f);
                    Ok(true)
                }
                Err(e) => {
                    eprintln!("conch-server: agent socket: {e}");
                    Ok(false)
                }
            }
        }
        "exec" | "shell" => {
            let command = if name == "exec" {
                Some(
                    String::from_utf8_lossy(r.string("command").map_err(bad)?)
                        .into_owned(),
                )
            } else {
                None
            };
            match &command {
                Some(cmd) => got(&format!("{head}, \"{cmd}\"")),
                None => got(&head),
            }
            // RFC 4254 6.5: "Only one of these requests can succeed per
            // channel."
            if c.started {
                return Ok(false);
            }
            match start(b, c, tx, command.as_deref()) {
                Ok(what) => {
                    eprintln!(
                        "Starting session: {what} for {}",
                        b.account.name
                    );
                    c.started = true;
                    Ok(true)
                }
                Err(e) => {
                    eprintln!("conch-server: could not start it: {e}");
                    Ok(false)
                }
            }
        }
        _ => {
            got(&format!("{head}: conch-server does not do it"));
            Ok(false)
        }
    }
}

/// The program's environment: who it runs as, and where it came from.
fn environment(a: &Account, term: Option<&str>) -> Vec<(String, String)> {
    let mut env = vec![
        ("USER".to_string(), a.name.clone()),
        ("LOGNAME".to_string(), a.name.clone()),
        ("HOME".to_string(), a.home.clone()),
        ("SHELL".to_string(), a.shell.clone()),
        // sshd's default (pathnames.h, _PATH_STDPATH)
        (
            "PATH".to_string(),
            "/usr/bin:/bin:/usr/sbin:/sbin".to_string(),
        ),
    ];
    if let Some(t) = term {
        env.push(("TERM".to_string(), t.to_string()));
    }
    env
}

/// Starts the command, or the login shell, as sshd does: the account's
/// own shell runs it (`shell -c command`); a login shell is started with
/// a `-` before its name (`-zsh`), which tells it to read its login files.
fn start(
    b: &TheBox,
    c: &mut Chan,
    tx: &mpsc::Sender<Event>,
    command: Option<&str>,
) -> Result<String, String> {
    let a = &b.account;
    let base = a.shell.rsplit('/').next().unwrap_or("sh").to_string();
    let argv: Vec<String> = match command {
        Some(cmd) => vec![base, "-c".into(), cmd.into()],
        None => vec![format!("-{base}")],
    };
    let chan = c.ours;
    let mut env = environment(a, c.pty.as_ref().map(|p| p.term.as_str()));
    // Chapter 12: the session's program finds the forwarded agent here.
    if let Some(f) = &c.agent {
        env.push(("SSH_AUTH_SOCK".to_string(), f.socket.clone()));
    }
    if let Some(p) = &c.pty {
        let env: Vec<String> =
            env.iter().map(|(k, v)| format!("{k}={v}")).collect();
        let s = pty_session::start(
            &a.shell, &argv, &env, &a.home, p.size, &p.modes,
        )
        .map_err(|e| e.to_string())?;
        let mut from = s.ours.try_clone().map_err(|e| e.to_string())?;
        let mut to = s.ours.try_clone().map_err(|e| e.to_string())?;
        reader(tx.clone(), chan, 0, move |buf| from.read(buf));
        let (input, keys) = mpsc::channel::<Option<Vec<u8>>>();
        std::thread::spawn(move || {
            while let Ok(Some(bytes)) = keys.recv() {
                if to.write_all(&bytes).is_err() {
                    break;
                }
            }
        });
        let pid = s.pid;
        let done = tx.clone();
        std::thread::spawn(move || {
            let exit = pty_session::wait(pid).unwrap_or(Exit::Code(255));
            let _ = done.send(Event::Exited { chan, exit });
        });
        c.input = Some(input);
        c.term = Some(s.ours);
        c.pid = Some(pid);
        c.streams = 1;
        let what = match command {
            Some(cmd) => format!("command \"{cmd}\" on {}", s.tty),
            None => format!("{} on {}", argv[0], s.tty),
        };
        return Ok(what);
    }
    // No pty: three pipes, standard error kept apart (chapter 7).
    let mut cmd = Command::new(&a.shell);
    cmd.arg0(&argv[0])
        .args(&argv[1..])
        .env_clear()
        .envs(env)
        .current_dir(&a.home);
    piped(c, tx, cmd)?;
    Ok(format!("command \"{}\"", command.unwrap_or("")))
}

/// A program on three pipes, its output and errors to the channel
/// (chapter 7's road; chapter 11's sftp-server takes it too).
fn piped(
    c: &mut Chan,
    tx: &mpsc::Sender<Event>,
    mut cmd: Command,
) -> Result<(), String> {
    let chan = c.ours;
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn().map_err(|e| e.to_string())?;
    let mut out = child.stdout.take().expect("piped");
    let mut err = child.stderr.take().expect("piped");
    let mut stdin = child.stdin.take().expect("piped");
    reader(tx.clone(), chan, 0, move |buf| out.read(buf));
    reader(tx.clone(), chan, 1, move |buf| err.read(buf));
    let (input, keys) = mpsc::channel::<Option<Vec<u8>>>();
    std::thread::spawn(move || {
        while let Ok(Some(bytes)) = keys.recv() {
            if stdin.write_all(&bytes).is_err() {
                break;
            }
        }
        // dropping stdin here closes the pipe: the program sees the end
    });
    let done = tx.clone();
    std::thread::spawn(move || {
        let exit = match child.wait() {
            Ok(s) => match (s.code(), s.signal()) {
                (Some(n), _) => Exit::Code(n as u32),
                (None, Some(sig)) => {
                    Exit::Signal(pty_session::signal_name(sig))
                }
                _ => Exit::Code(255),
            },
            Err(_) => Exit::Code(255),
        };
        let _ = done.send(Event::Exited { chan, exit });
    });
    c.input = Some(input);
    c.streams = 2;
    Ok(())
}

/// A thread that reads one of the program's outputs into events.
fn reader(
    tx: mpsc::Sender<Event>,
    chan: u32,
    code: u32,
    mut read: impl FnMut(&mut [u8]) -> std::io::Result<usize> + Send + 'static,
) {
    std::thread::spawn(move || {
        let mut buf = vec![0u8; channel::MAX_PACKET as usize];
        loop {
            match read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    let ev = Event::Output {
                        chan,
                        code,
                        bytes: buf[..n].to_vec(),
                    };
                    if tx.send(ev).is_err() {
                        return;
                    }
                }
            }
        }
        let _ = tx.send(Event::OutputEnd { chan });
    });
}

// Chapter 10: port forwarding, the box's half (RFC 4254 7).

/// A new channel for a forwarded call: no program, a TCP socket.
fn tcp_chan(
    ours: u32,
    theirs: u32,
    window: u32,
    max_packet: u32,
    stream: Pipe,
) -> Chan {
    Chan {
        ours,
        theirs,
        inbound: Inbound::new(channel::WINDOW),
        outbound: Outbound {
            left: window,
            max_packet: max_packet.min(channel::MAX_PACKET),
        },
        pty: None,
        started: true,
        input: None,
        term: None,
        pid: None,
        pending: VecDeque::new(),
        streams: 0,
        exit: None,
        eof_sent: false,
        close_sent: false,
        close_received: false,
        tcp: Some(stream),
        agent: None,
        opening: false,
        eof_received: false,
    }
}

/// Starts passing bytes between the channel and its socket: one thread
/// reads the socket into events, one writes the client's data to it.
fn join_tcp(c: &mut Chan, tx: &mpsc::Sender<Event>) -> Result<(), String> {
    let s = c.tcp.as_ref().ok_or("no socket")?;
    let mut from = s.try_clone().map_err(|e| e.to_string())?;
    let mut to = s.try_clone().map_err(|e| e.to_string())?;
    reader(tx.clone(), c.ours, 0, move |buf| from.read(buf));
    let (input, bytes) = mpsc::channel::<Option<Vec<u8>>>();
    std::thread::spawn(move || {
        while let Ok(Some(b)) = bytes.recv() {
            if to.write_all(&b).is_err() {
                break;
            }
        }
        // the client's EOF: the program at the other end reads its end
        let _ = to.shutdown(Shutdown::Write);
    });
    c.input = Some(input);
    c.streams = 1;
    Ok(())
}

/// A forwarded call's end: EOF when the socket has nothing more, CLOSE
/// once both sides have sent EOF.
fn tcp_ends(up: &mut Sender, log: &Log, c: &mut Chan) -> Result<(), String> {
    if c.streams == 0 && c.pending.is_empty() && !c.eof_sent {
        let what = format!(
            "{}: Kavya's channel {}",
            msg::label(msg::CHANNEL_EOF),
            c.theirs
        );
        send(up, log, &channel::only(msg::CHANNEL_EOF, c.theirs), &what)?;
        c.eof_sent = true;
    }
    if c.eof_sent && c.eof_received && !c.close_sent {
        let what = format!(
            "{}: Kavya's channel {}",
            msg::label(msg::CHANNEL_CLOSE),
            c.theirs
        );
        send(up, log, &channel::only(msg::CHANNEL_CLOSE, c.theirs), &what)?;
        c.close_sent = true;
    }
    Ok(())
}

/// Where conch-server will connect for a client: its own machine only.
/// OpenSSH's sshd connects anywhere unless PermitOpen says otherwise.
fn loopback(host: &str) -> bool {
    host == "127.0.0.1" || host == "localhost"
}

/// RFC 4254 7.2: "direct-tcpip": connect, then confirm or refuse.
fn direct(
    up: &mut Sender,
    log: &Log,
    chans: &mut Vec<Chan>,
    tx: &mpsc::Sender<Event>,
    ours: u32,
    open: forward::Open,
    got: &dyn Fn(&str),
) -> Result<(), String> {
    let (to, from) = open.ends.clone().ok_or("direct-tcpip without ends")?;
    got(&format!(
        "{}: \"direct-tcpip\", Kavya's channel {}, to {to}, from {from}",
        msg::label(msg::CHANNEL_OPEN),
        open.theirs
    ));
    let refuse = |up: &mut Sender, reason: u32, text: &str| {
        eprintln!("conch-server: direct-tcpip to {to} refused: {text}");
        let what = format!(
            "{}: Kavya's channel {}, reason {reason}",
            msg::label(msg::CHANNEL_OPEN_FAILURE),
            open.theirs
        );
        let p = forward::open_failure(open.theirs, reason, text);
        send(up, log, &p, &what)
    };
    if !loopback(&to.host) {
        let text = "conch-server connects only to its own machine";
        return refuse(up, forward::PROHIBITED, text);
    }
    let addr = SocketAddr::from(([127, 0, 0, 1], to.port as u16));
    let stream = match TcpStream::connect_timeout(&addr, Duration::from_secs(5))
    {
        Ok(s) => s,
        Err(e) => {
            return refuse(up, forward::CONNECT_FAILED, &e.to_string());
        }
    };
    eprintln!("conch-server: direct-tcpip from {from} to {to}");
    let what = format!(
        "{}: Kavya's channel {} is the box's channel {ours}",
        msg::label(msg::CHANNEL_OPEN_CONFIRMATION),
        open.theirs
    );
    let p = forward::open_confirmation(
        open.theirs,
        ours,
        channel::WINDOW,
        channel::MAX_PACKET,
    );
    send(up, log, &p, &what)?;
    let mut c = tcp_chan(
        ours,
        open.theirs,
        open.window,
        open.max_packet,
        Pipe::Tcp(stream),
    );
    join_tcp(&mut c, tx)?;
    chans.push(c);
    Ok(())
}

/// RFC 4254 7.1: "tcpip-forward". conch-server listens on 127.0.0.1
/// whatever address the client names, as OpenSSH's sshd does with its
/// default GatewayPorts no. Returns the answer: Some(port to report) or
/// None for "no".
fn listen_for_client(
    at: HostPort,
    tx: &mpsc::Sender<Event>,
    listeners: &mut Listeners,
) -> Option<Option<u32>> {
    let l = TcpListener::bind(("127.0.0.1", at.port as u16));
    let l = match l {
        Ok(l) => l,
        Err(e) => {
            eprintln!("conch-server: tcpip-forward {at}: {e}");
            return None;
        }
    };
    let port = l.local_addr().ok()?.port();
    eprintln!(
        "conch-server: tcpip-forward: the client asked for {}; listening \
         on 127.0.0.1:{port} only",
        at
    );
    l.set_nonblocking(true).ok()?;
    let stop = Arc::new(AtomicBool::new(false));
    let (tx, flag) = (tx.clone(), stop.clone());
    let asked = HostPort {
        host: at.host.clone(),
        port: port as u32,
    };
    listeners.push((asked.clone(), stop));
    std::thread::spawn(move || {
        while !flag.load(Ordering::Relaxed) {
            match l.accept() {
                Ok((stream, peer)) => {
                    let _ = stream.set_nonblocking(false);
                    let from =
                        HostPort::new(&peer.ip().to_string(), peer.port());
                    let at = asked.clone();
                    if tx.send(Event::Accepted { at, stream, from }).is_err() {
                        return;
                    }
                }
                Err(_) => std::thread::sleep(Duration::from_millis(50)),
            }
        }
    });
    // RFC 4254 7.1: the port goes back only when the client asked for 0
    Some((at.port == 0).then_some(port as u32))
}

/// A call came in on a client's port: "forwarded-tcpip" to the client.
fn accepted(
    up: &mut Sender,
    log: &Log,
    chans: &mut Vec<Chan>,
    ours: u32,
    at: HostPort,
    stream: TcpStream,
    from: HostPort,
) -> Result<bool, String> {
    eprintln!("conch-server: a call on {at} from {from}, for the client");
    let p = forward::forwarded_tcpip(
        ours,
        channel::WINDOW,
        channel::MAX_PACKET,
        &at,
        &from,
    );
    let what = format!(
        "{}: \"forwarded-tcpip\", the box's channel {ours}, {at}, from {from}",
        msg::label(msg::CHANNEL_OPEN)
    );
    send(up, log, &p, &what)?;
    let mut c = tcp_chan(ours, 0, 0, 0, Pipe::Tcp(stream));
    c.opening = true;
    chans.push(c);
    Ok(true)
}

/// Chapter 12: a channel's far end: a TCP connection (chapter 10) or a
/// program's call to the forwarded agent socket.
enum Pipe {
    Tcp(TcpStream),
    Unix(UnixStream),
}

impl Pipe {
    fn try_clone(&self) -> std::io::Result<Pipe> {
        Ok(match self {
            Pipe::Tcp(s) => Pipe::Tcp(s.try_clone()?),
            Pipe::Unix(s) => Pipe::Unix(s.try_clone()?),
        })
    }

    fn shutdown(&self, how: Shutdown) -> std::io::Result<()> {
        match self {
            Pipe::Tcp(s) => s.shutdown(how),
            Pipe::Unix(s) => s.shutdown(how),
        }
    }
}

impl Read for Pipe {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Pipe::Tcp(s) => s.read(buf),
            Pipe::Unix(s) => s.read(buf),
        }
    }
}

impl Write for Pipe {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self {
            Pipe::Tcp(s) => s.write(buf),
            Pipe::Unix(s) => s.write(buf),
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Numbers the forwarded sockets of one conch-server: agent.1, agent.2.
static AGENT_SOCKETS: AtomicUsize = AtomicUsize::new(0);

/// Chapter 12: one session's forwarded agent: a Unix socket on the box
/// that any program allowed to open it can call while the session
/// lasts. Dropped with its channel: the listener stops, the file goes.
struct Forwarded {
    socket: String,
    stop: Arc<AtomicBool>,
}

impl Forwarded {
    fn listen(
        dir: &str,
        tx: &mpsc::Sender<Event>,
    ) -> Result<Forwarded, String> {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
            .map_err(|e| format!("{dir}: {e}"))?;
        let n = AGENT_SOCKETS.fetch_add(1, Ordering::Relaxed) + 1;
        let socket = format!("{dir}/agent.{n}");
        let _ = std::fs::remove_file(&socket);
        let l = UnixListener::bind(&socket)
            .map_err(|e| format!("{socket}: {e}"))?;
        let mode = std::fs::Permissions::from_mode(0o600);
        std::fs::set_permissions(&socket, mode)
            .map_err(|e| format!("{socket}: {e}"))?;
        l.set_nonblocking(true).map_err(|e| e.to_string())?;
        let stop = Arc::new(AtomicBool::new(false));
        let (flag, tx, path) = (stop.clone(), tx.clone(), socket.clone());
        std::thread::spawn(move || {
            while !flag.load(Ordering::Relaxed) {
                match l.accept() {
                    Ok((stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let socket = path.clone();
                        let ev = Event::AgentCall { stream, socket };
                        if tx.send(ev).is_err() {
                            return;
                        }
                    }
                    Err(_) => std::thread::sleep(Duration::from_millis(50)),
                }
            }
        });
        Ok(Forwarded { socket, stop })
    }
}

impl Drop for Forwarded {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        let _ = std::fs::remove_file(&self.socket);
        eprintln!("conch-server: the session ended; {} is gone", self.socket);
    }
}

/// RFC 9987 7.3: a program on the box called the forwarded socket. The
/// call goes back to the client as a channel of its own, which the
/// client connects to its agent. The open names nothing else: 39 bytes.
fn agent_call(
    up: &mut Sender,
    log: &Log,
    chans: &mut Vec<Chan>,
    ours: u32,
    stream: UnixStream,
    socket: &str,
) -> Result<bool, String> {
    eprintln!("conch-server: a call on {socket}, for the client's agent");
    let mut w = Writer::new();
    w.byte(msg::CHANNEL_OPEN).string(b"auth-agent@openssh.com");
    w.uint32(ours)
        .uint32(channel::WINDOW)
        .uint32(channel::MAX_PACKET);
    let what = format!(
        "{}: \"auth-agent@openssh.com\", the box's channel {ours}",
        msg::label(msg::CHANNEL_OPEN)
    );
    send(up, log, &w.finish(), &what)?;
    let mut c = tcp_chan(ours, 0, 0, 0, Pipe::Unix(stream));
    c.opening = true;
    chans.push(c);
    Ok(true)
}
