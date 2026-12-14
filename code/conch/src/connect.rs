//! Chapter 7: the whole login of chapters 1 to 6 in one call, for a
//! command that has work to do after it (`conch exec`, and git through
//! it). It sends the same packets as `conch client` but prints nothing
//! on standard output, which belongs to the remote command; with `log`
//! on, it prints one line a packet on standard error.
//!
//! Learning code: not audited, never for real secrets.

use crate::agent;
use crate::cert::{self, CERT_ED25519, Cert};
use crate::hostkey::HostKey;
use crate::kex;
use crate::kexinit::{self, KexInit};
use crate::keyfile::{self, KeyFile, KeyFileError, UserKey};
use crate::known_hosts::{self, Verdict};
use crate::msg;
use crate::random::Random;
use crate::rekey::{self, Link};
use crate::strict;
use crate::transport::{Direction, Received, Seal};
use crate::userauth::{self, Reply};
use crate::wire::Writer;
use crate::{hostkey, pqkex, version};
use std::io::{BufReader, Read, Write};
use std::net::TcpStream;
use std::sync::{Arc, Mutex};
use std::time::Instant;

#[derive(Clone)]
pub struct Options {
    pub host: String,
    pub port: u16,
    pub user: String,
    /// An OpenSSH private key file with no passphrase (chapter 6), or,
    /// from chapter 12, a locked one whose key an agent holds.
    pub identity: String,
    /// The known_hosts file to check the box's key against (chapter 4).
    pub known_hosts: String,
    /// The name to look the key up under, instead of `[host]:port`.
    pub host_key_alias: Option<String>,
    /// Chapter 13: a certificate for the identity's key, shown in place
    /// of the bare key (OpenSSH's CertificateFile).
    pub cert: Option<String>,
    /// Chapter 14: offer this one key exchange instead of conch's menu.
    pub kex: Option<String>,
    /// Chapter 16: ask for strict KEX (`Ask` unless `--no-strict`).
    pub strict: strict::Offer,
    /// One line a packet on standard error, with what Nikhil saw.
    pub log: bool,
    /// Chapter 10: who sees these packets on the wire: "Nikhil", or,
    /// for a login inside a jump host's channel, "head office".
    pub watcher: &'static str,
    /// Chapter 15: the cipher menu, new keys, keepalives.
    pub long: rekey::Settings,
}

/// Where each packet is printed: standard error, so that standard
/// output carries only the remote command's bytes.
pub struct Log {
    pub on: bool,
    pub start: Instant,
    pub me: String,
    pub peer: String,
    /// Who sees the packets pass (chapter 10): "Nikhil" for a TCP
    /// connection, "head office" inside a jump host's channel.
    pub watcher: &'static str,
}

impl Log {
    pub fn ms(&self) -> u128 {
        self.start.elapsed().as_millis()
    }

    /// One line for a packet of the login: its number, direction, size
    /// on the wire and type.
    pub fn short(&self, sent: bool, seq: Option<u32>, n: usize, what: &str) {
        if self.on {
            let arrow = if sent { "->" } else { "<-" };
            let seq = seq.map(|s| format!("#{s}")).unwrap_or_default();
            eprintln!("  {arrow} {seq:<3} {n:>4} bytes  {what}");
        }
    }

    /// A channel packet: what it held, then what Nikhil saw of it.
    pub fn sealed(&self, sent: bool, seq: u32, bytes: usize, what: &str) {
        if !self.on {
            return;
        }
        let (arrow, from, to) = if sent {
            ("->", &self.me, &self.peer)
        } else {
            ("<-", &self.peer, &self.me)
        };
        eprintln!("{arrow} {what}");
        eprintln!(
            "   {} saw: {from} to {to}, {bytes} bytes, sealed, \
             packet {seq}, at +{} ms",
            self.watcher,
            self.ms()
        );
    }
}

/// The sealed connection after the login: Kavya's half (sending) and
/// the box's half (receiving), which can go to different threads.
pub struct Connection {
    pub log: Log,
    pub up: Sender,
    pub down: Receiver,
    pub user: String,
}

/// Chapter 10: the two halves are any byte streams, not only a TCP
/// connection, so that a whole login can run inside a channel (a jump
/// host, `tunnel.rs`).
///
/// Chapter 15: the sending half is shared with the reading thread, which
/// must answer a key change and send NEWKEYS (rekey.rs).
pub struct Sender {
    pub link: Arc<Mutex<Link>>,
}

pub struct Receiver {
    pub inp: BufReader<Box<dyn Read + Send>>,
    pub dir: Direction,
    pub link: Arc<Mutex<Link>>,
}

impl Sender {
    pub fn new(
        out: Box<dyn Write + Send>,
        dir: Direction,
        rng: Random,
    ) -> Self {
        Sender {
            link: Arc::new(Mutex::new(Link::new(out, dir, rng))),
        }
    }

    /// The reading half that goes with this sending half.
    pub fn receiver(
        &self,
        inp: BufReader<Box<dyn Read + Send>>,
        dir: Direction,
    ) -> Receiver {
        Receiver {
            inp,
            dir,
            link: self.link.clone(),
        }
    }

    /// Seals and sends one payload; returns its sequence number and
    /// its size on the wire.
    pub fn send(&mut self, payload: &[u8]) -> Result<(u32, usize), String> {
        rekey::lock(&self.link).send(payload)
    }

    /// NEWKEYS has gone: seal from here on.
    pub fn start(&self, seal: Seal) {
        rekey::lock(&self.link).dir.start(seal);
    }
}

impl Receiver {
    /// The next packet for the program. Chapter 15: packets of a key
    /// change and keepalives are handled here and not passed on.
    pub fn read(&mut self) -> Result<Received, String> {
        loop {
            let r = match self.dir.read(&mut self.inp) {
                Ok(r) => r,
                Err(e) => {
                    let mut link = rekey::lock(&self.link);
                    link.close();
                    return Err(link
                        .timed_out
                        .clone()
                        .unwrap_or(e.to_string()));
                }
            };
            if !rekey::lock(&self.link).take(&r, &mut self.dir)? {
                return Ok(r);
            }
        }
    }
}

/// Chapter 15: the seals for both directions after a key exchange, for
/// the agreed ciphers: Kavya seals with A and C and opens with B and D;
/// the box the other way round.
pub fn seals(
    agreed: &kexinit::Agreed,
    keys: &[Vec<u8>; 6],
    client: bool,
) -> Result<(Seal, Seal), String> {
    let c2s = Seal::new(&agreed.cipher[0], &keys[0], &keys[2])?;
    let s2c = Seal::new(&agreed.cipher[1], &keys[1], &keys[3])?;
    Ok(if client { (c2s, s2c) } else { (s2c, c2s) })
}

/// Chapters 1 to 6, without the printing: the version lines, the
/// KEXINITs, curve25519-sha256, the host key checked against
/// known_hosts, NEWKEYS, "ssh-userauth", and Kavya's key.
pub fn login(opts: &Options) -> Result<Connection, String> {
    let addr = format!("{}:{}", opts.host, opts.port);
    let stream = TcpStream::connect(&addr)
        .map_err(|x| format!("connect to {addr}: {x}"))?;
    let name = |a: std::io::Result<std::net::SocketAddr>| {
        a.map(|a| a.to_string()).unwrap_or_default()
    };
    let (me, peer) = (name(stream.local_addr()), name(stream.peer_addr()));
    let out = stream.try_clone().map_err(|x| x.to_string())?;
    let closer = stream.try_clone().map_err(|x| x.to_string())?;
    login_with(
        opts,
        Box::new(stream),
        Box::new(out),
        me,
        peer,
        Some(closer),
    )
}

/// Chapter 10: the same login over any two byte streams: `inp` from the
/// box, `out` to it. `me` and `peer` name the two ends for the log.
pub fn login_over(
    opts: &Options,
    inp: Box<dyn Read + Send>,
    out: Box<dyn Write + Send>,
    me: String,
    peer: String,
) -> Result<Connection, String> {
    login_with(opts, inp, out, me, peer, None)
}

fn login_with(
    opts: &Options,
    inp: Box<dyn Read + Send>,
    mut out: Box<dyn Write + Send>,
    me: String,
    peer: String,
    closer: Option<TcpStream>,
) -> Result<Connection, String> {
    let e = |x: std::io::Error| x.to_string();
    let id = identity(&opts.identity)?;
    let public = match &id {
        Identity::File(key) => key.public,
        Identity::Agent { public, .. } => *public,
    };
    // Chapter 13: a certificate must be for the very key we sign with.
    let user_cert = match &opts.cert {
        None => None,
        Some(path) => {
            let (c, blob) = cert::read_file(path)?;
            if c.key != public {
                return Err(format!(
                    "{path} is for {}, and {} is {}",
                    c.key.fingerprint(),
                    opts.identity,
                    public.fingerprint()
                ));
            }
            Some(blob)
        }
    };
    // Chapter 4: the name the box goes by in known_hosts. Chapter 13:
    // the name a host certificate must carry (without the port).
    let name = match &opts.host_key_alias {
        Some(a) => a.clone(),
        None => known_hosts::host_name(&opts.host, opts.port),
    };
    let principal = match &opts.host_key_alias {
        Some(a) => a.clone(),
        None => opts.host.to_ascii_lowercase(),
    };
    let path = &opts.known_hosts;
    let known =
        std::fs::read_to_string(path).map_err(|x| format!("{path}: {x}"))?;
    let cas = known_hosts::authorities(&known, &name);
    let mut rng = Random::from_env().map_err(e)?;
    let log = Log {
        on: opts.log,
        start: Instant::now(),
        me,
        peer,
        watcher: opts.watcher,
    };
    let mut inp = BufReader::new(inp);
    if log.on {
        let source = if rng.is_seeded() {
            "CONCH_SEED"
        } else {
            "the OS"
        };
        eprintln!(
            "conch {} exec: {} to {} (random bytes from {source})",
            env!("CARGO_PKG_VERSION"),
            log.me,
            log.peer
        );
        eprintln!("The login (chapters 1 to 6), one line a packet:");
    }

    // Chapter 1: the version lines.
    let n = version::send(&mut out).map_err(e)?;
    log.short(true, None, n, "version line");
    let (theirs, n) = version::read(&mut inp).map_err(e)?;
    log.short(false, None, n, "version line");

    // Chapter 2: the two KEXINITs and the names both pick. Chapter 16:
    // each direction counts its packets from the first, an IGNORE
    // included (RFC 4253 6.4 and 11.2), in `down` and `up`.
    let (mut down, mut up) = (Direction::new(0), Direction::new(0));
    let mut passed = 0;
    let r = strict::kex_read(&mut down, &mut inp, None, &mut passed, &log)?;
    log.short(false, Some(r.seq), r.packet.wire_len(), &label(&r));
    let p = r.packet;
    let server = KexInit::decode(&p.payload).map_err(|x| x.to_string())?;
    let mut cookie = [0u8; 16];
    rng.fill(&mut cookie).map_err(e)?;
    let mut ours = opts.long.menu(KexInit::conch_client(cookie));
    if !cas.is_empty() {
        // Chapter 13: a CA line for this box, so ask for a certificate
        // first, and take a bare key if that is all the box has.
        ours.menus[1].insert(0, CERT_ED25519.to_string());
    }
    if let Some(name) = &opts.kex {
        ours = ours.kex_only(name);
    }
    if opts.strict == strict::Offer::Ask {
        ours = strict::offer(ours, true);
    }
    let i_c = ours.encode();
    let s = up.send(&mut out, &i_c, &mut rng).map_err(e)?;
    log.short(true, Some(s.seq), s.wire.len(), &msg::label(msg::KEXINIT));
    let agreed =
        kexinit::negotiate(&ours, &server).map_err(|x| x.to_string())?;
    // Chapter 16: strict KEX, when both first KEXINITs ask for it.
    let strict = strict::agreed(&ours, &server);
    strict::first_was_kexinit(strict, passed)?;
    if log.on {
        eprintln!("  strict KEX: {}", strict_text(strict, opts.strict));
    }
    // Chapter 3: curve25519-sha256; chapter 14: or the hybrid.
    let kavya = pqkex::Kavya::new(&agreed.kex, &mut rng)?;
    let q_c = kavya.share();
    let s = up
        .send(&mut out, &pqkex::init_payload(&q_c), &mut rng)
        .map_err(e)?;
    let t = msg::label(msg::KEX_ECDH_INIT);
    log.short(true, Some(s.seq), s.wire.len(), &t);
    let mut skip = 0;
    let r =
        strict::kex_read(&mut down, &mut inp, Some(strict), &mut skip, &log)?;
    log.short(false, Some(r.seq), r.packet.wire_len(), &label(&r));
    let reply = pqkex::Reply::decode(&r.packet.payload, kavya.reply_len())
        .map_err(|x| x.to_string())?;
    let k = kavya.finish(&reply.q_s, None)?.k;
    if log.on {
        eprintln!("  key exchange {}: K {} bytes into H", agreed.kex, k.len());
    }
    let v_c = version::line();
    let h = kex::Exchange {
        v_c: &v_c,
        v_s: &theirs,
        i_c: &i_c,
        i_s: &p.payload,
        k_s: &reply.host_key,
        q_c: &q_c,
        q_s: &reply.q_s,
        k: &k,
    }
    .hash();

    // Chapter 4: the box's voice, before any key is made. Chapter 13:
    // or a certificate, whose key made the signature and whose CA
    // known_hosts names.
    let signer = if agreed.host_key == CERT_ED25519 {
        let c = Cert::decode(&reply.host_key).map_err(|x| x.to_string())?;
        let sig = hostkey::signature_from_blob(&reply.signature)
            .map_err(|x| format!("the box's signature over H: {x}"))?;
        crate::ed25519::verify(&c.key.0, &h, &sig)
            .map_err(|x| format!("the box's signature over H: {x}"))?;
        let keys: Vec<_> = cas.iter().map(|(_, k)| *k).collect();
        let policy = cert::Policy {
            role: cert::HOST,
            cas: &keys,
            names: std::slice::from_ref(&principal),
            now: cert::now()?,
            from: None,
            obeys: &[],
        };
        c.check(&policy).map_err(|why| {
            format!("the host certificate of {principal}: {why}")
        })?;
        if log.on {
            let line = cas.iter().find(|(_, k)| *k == c.ca).map(|(n, _)| *n);
            eprintln!(
                "  host certificate: ID \"{}\" serial {}, for {principal}, \
                 valid {}",
                c.key_id,
                c.serial,
                cert::validity_text(c.valid_after, c.valid_before)
            );
            eprintln!(
                "  signed by CA {} (line {} of {path}): good",
                c.ca.fingerprint(),
                line.unwrap_or(0)
            );
        }
        c.key
    } else {
        let key = hostkey::verify_h(&reply.host_key, &h, &reply.signature)
            .map_err(|x| format!("the box's signature over H: {x}"))?;
        match known_hosts::check(&known_hosts::parse(&known).0, &name, &key) {
            Verdict::Known { .. } => {}
            Verdict::Changed { line, .. } => {
                return Err(format!(
                    "the host key for {name} is not the one on line {line} \
                     of {path}: someone may be in the middle, and conch \
                     hangs up"
                ));
            }
            Verdict::Unknown => {
                return Err(format!(
                    "no key for {name} in {path}; this box is {}",
                    key.fingerprint()
                ));
            }
        }
        key
    };
    let keys = kex::keys(&k, &h, &h, kex::NEED);

    // Chapter 5: NEWKEYS, then every packet sealed. Each direction has
    // counted its packets so far: 2, or more if IGNOREs came.
    let mut up = Sender::new(out, up, rng);
    let mut down = up.receiver(inp, down);
    let (seq, n) = up.send(&[msg::NEWKEYS])?;
    log.short(true, Some(seq), n, &msg::label(msg::NEWKEYS));
    // Chapter 16: under strict KEX, both counts start again at 0.
    let alone = opts.strict == strict::Offer::Alone;
    strict::reset(&mut rekey::lock(&up.link).dir, strict || alone);
    let r = strict::kex_read(
        &mut down.dir,
        &mut down.inp,
        Some(strict),
        &mut skip,
        &log,
    )?;
    log.short(false, Some(r.seq), r.packet.wire_len(), &label(&r));
    if r.packet.msg_type() != msg::NEWKEYS {
        return Err(format!("expected NEWKEYS, got {}", label(&r)));
    }
    strict::reset(&mut down.dir, strict || alone);
    // Chapter 15: the agreed cipher, chacha20-poly1305 or AES-GCM.
    let (seal_up, seal_down) = seals(&agreed, &keys, true)?;
    up.start(seal_up);
    down.dir.start(seal_down);
    let mut w = Writer::new();
    w.byte(msg::SERVICE_REQUEST).string(b"ssh-userauth");
    let (seq, n) = up.send(&w.finish())?;
    log.short(true, Some(seq), n, &msg::label(msg::SERVICE_REQUEST));
    // The box's EXT_INFO (chapter 6) comes first, then SERVICE_ACCEPT.
    loop {
        let r = down.read()?;
        log.short(false, Some(r.seq), r.packet.wire_len(), &label(&r));
        match r.packet.msg_type() {
            msg::EXT_INFO => {}
            msg::SERVICE_ACCEPT => break,
            _ => {
                return Err(format!(
                    "expected SERVICE_ACCEPT, got {}",
                    label(&r)
                ));
            }
        }
    }

    // Chapter 6: Kavya's key, signed over the session id. Chapter 12:
    // when her key file is locked, the agent that holds it signs.
    // Chapter 13: with a certificate, the request shows it in place of
    // the bare key, under the certificate's name; the signature is still
    // made by Kavya's own key.
    let shown = user_cert.as_deref().map(|blob| (CERT_ED25519, blob));
    let request = match (&id, shown) {
        (Identity::File(key), None) => userauth::publickey(&opts.user, key, &h),
        (Identity::File(key), Some((alg, blob))) => {
            userauth::publickey_as(&opts.user, key, alg, blob, &h)
        }
        (Identity::Agent { socket, public }, shown) => {
            by_agent(socket, public, shown, &opts.user, &h, &log)?
        }
    };
    let (seq, n) = up.send(&request)?;
    log.short(true, Some(seq), n, &msg::label(msg::USERAUTH_REQUEST));
    loop {
        let r = down.read()?;
        log.short(false, Some(r.seq), r.packet.wire_len(), &label(&r));
        match Reply::decode(&r.packet.payload).map_err(|x| x.to_string())? {
            Reply::Success => break,
            Reply::Banner(_) | Reply::ExtInfo(_) => {}
            Reply::Failure { methods, .. } => {
                return Err(format!(
                    "the box said no to {}'s key (type 51); methods that can \
                     continue: {}",
                    opts.user,
                    methods.join(", ")
                ));
            }
            other => return Err(format!("unexpected answer: {other:?}")),
        }
    }
    if log.on {
        eprintln!("Logged in as \"{}\" at +{} ms.", opts.user, log.ms());
    }
    // Chapter 15: from here on, new keys when the limits say so, and
    // keepalives when the line is quiet.
    let ctx = rekey::Context {
        role: rekey::Role::Client {
            k_s: reply.host_key.clone(),
            signer,
        },
        v_c,
        v_s: theirs.clone(),
        session_id: h.to_vec(),
        menu: ours.clone(),
        strict,
        limits: opts.long.limits,
        alive: opts.long.alive(),
        log: opts.long.log,
        start: log.start,
        peer: format!("the box {}", log.peer),
    };
    rekey::lock(&up.link).attach(ctx, closer);
    rekey::ticker(&up.link);
    Ok(Connection {
        log,
        up,
        down,
        user: opts.user.clone(),
    })
}

fn label(r: &Received) -> String {
    msg::label(r.packet.msg_type())
}

/// Chapter 16: the log's line for strict KEX.
fn strict_text(strict: bool, asked: strict::Offer) -> &'static str {
    match (strict, asked) {
        (true, _) => {
            "yes (both KEXINITs ask); the counts start again at 0 \
                      after NEWKEYS"
        }
        (false, strict::Offer::Ask) => "no (the box's KEXINIT does not ask)",
        (false, strict::Offer::No) => {
            "no (conch's KEXINIT does not ask: --no-strict)"
        }
        (false, strict::Offer::Alone) => {
            "no (conch's KEXINIT does not ask), but conch's counts start \
             again at 0 after NEWKEYS anyway: Dhruv's way"
        }
    }
}

/// Chapter 12: who signs Kavya's login. The key file itself, or, when a
/// passphrase locks it, the agent named by SSH_AUTH_SOCK.
enum Identity {
    File(UserKey),
    Agent { socket: String, public: HostKey },
}

fn identity(path: &str) -> Result<Identity, String> {
    let text =
        std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
    let at = |e: KeyFileError| format!("{path}: {e}");
    let file =
        KeyFile::decode(&keyfile::unarmor(&text).map_err(at)?).map_err(at)?;
    let locked = match file.open() {
        Ok(key) => return Ok(Identity::File(key)),
        Err(e @ KeyFileError::Passphrase { .. }) => e,
        Err(e) => return Err(at(e)),
    };
    // PROTOCOL.key: the public key is outside the locked part, so conch
    // can name the key to the agent without the passphrase.
    let public =
        HostKey::from_blob(&file.public).map_err(|e| format!("{path}: {e}"))?;
    match std::env::var("SSH_AUTH_SOCK") {
        Ok(socket) if !socket.is_empty() => {
            Ok(Identity::Agent { socket, public })
        }
        _ => Err(format!(
            "{path}: {locked}, or through an agent: SSH_AUTH_SOCK is not set"
        )),
    }
}

/// Chapter 12: the agent signs. conch sends it the public key's blob
/// and the bytes to sign; the private key never leaves the agent.
fn by_agent(
    socket: &str,
    public: &HostKey,
    shown: Option<(&str, &[u8])>,
    user: &str,
    session_id: &[u8],
    log: &Log,
) -> Result<Vec<u8>, String> {
    let blob = public.blob();
    let mut agent = agent::Client::connect(socket)?;
    let held = agent.identities()?;
    if !held.iter().any(|i| i.blob == blob) {
        return Err(format!(
            "the agent at SSH_AUTH_SOCK holds {} key(s), not {}: \
             ssh-add the key file first",
            held.len(),
            public.fingerprint()
        ));
    }
    // Chapter 13: with a certificate, the signed bytes name it and hold
    // it whole; the agent still signs with Kavya's own key.
    let (alg, shown) = shown.unwrap_or((hostkey::ED25519, &blob));
    let data = userauth::signed_data_as(session_id, user, alg, shown);
    let sig = agent.sign(&blob, &data)?;
    if log.on {
        eprintln!(
            "   at +{} ms the key file is locked; the agent at SSH_AUTH_SOCK \
             signed {} bytes with {}:",
            log.ms(),
            data.len(),
            public.fingerprint()
        );
        for (sent, t, n) in &agent.seen {
            let arrow = if *sent { "->" } else { "<-" };
            eprintln!("   agent {arrow} {}, {n} bytes", agent::label(*t));
        }
        eprintln!(
            "   Nikhil saw: none of these; the socket is on this machine"
        );
    }
    Ok(userauth::publickey_signed_as(user, alg, shown, &sig))
}
