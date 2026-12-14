//! Chapter 15: a connection that stays up all day. Its sending half
//! (the `Link`), shared by the program that sends and the thread that
//! reads, so that either can start a new key exchange or answer one,
//! and so that keepalives can go out when the line is quiet.
//!
//! ```text
//! new keys   after `Limits` (bytes either way, or time), either side
//!            sends KEXINIT again, sealed under the old keys. Until its
//!            own NEWKEYS, a side sends only key exchange messages
//!            (RFC 4253 7.1); conch holds every other packet and sends
//!            it after. H is new; the session id is the first H (RFC
//!            4253 9). Sequence numbers keep counting (RFC 4253 6.4).
//! keepalive  after `Alive::interval` with nothing heard, a
//!            GLOBAL_REQUEST "keepalive@openssh.com" with want reply;
//!            any packet that arrives counts as an answer. More than
//!            `count_max` unanswered in a row: hang up.
//! ```
//!
//! Learning code: not audited, never for real secrets.

use crate::ed25519::{self, SigningKey};
use crate::hostkey::{self, HostKey};
use crate::kex;
use crate::kexinit::{self, Agreed, EXT_INFO_C, KexInit};
use crate::msg;
use crate::pqkex;
use crate::random::Random;
use crate::transport::{Direction, Received, Seal, Sent};
use crate::wire::{Reader, Writer, hex};
use std::collections::VecDeque;
use std::io::Write;
use std::net::{Shutdown, TcpStream};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

/// OpenSSH's name for its keepalive request (clientloop.c and
/// serverloop.c; not in its PROTOCOL file).
pub const KEEPALIVE: &str = "keepalive@openssh.com";

/// When to change keys. RFC 4253 9 recommends "after each gigabyte of
/// transmitted data or after each hour of connection time, whichever
/// comes sooner"; conch's default is that. (OpenSSH's default counts
/// data only, by the cipher's block: 1 GiB for chacha20-poly1305.)
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// Bytes on the wire in either direction since the last NEWKEYS.
    pub bytes: u64,
    pub time: Option<Duration>,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            bytes: 1 << 30,
            time: Some(Duration::from_secs(3600)),
        }
    }
}

/// OpenSSH's ServerAliveInterval and ServerAliveCountMax (on the
/// client), ClientAliveInterval and ClientAliveCountMax (on sshd).
#[derive(Clone, Copy, Debug)]
pub struct Alive {
    pub interval: Duration,
    pub count_max: u32,
}

/// Which end of the call this is, with what that end needs for a new
/// key exchange.
pub enum Role {
    /// Kavya's side: the box's K_S from the first exchange (it must not
    /// change), and the key in it that signs H.
    Client { k_s: Vec<u8>, signer: HostKey },
    /// The box: the K_S it sent at the first exchange, and its key.
    Server { k_s: Vec<u8>, key: SigningKey },
}

/// What a new key exchange needs from the first one.
pub struct Context {
    pub role: Role,
    pub v_c: String,
    pub v_s: String,
    /// The first H. RFC 4253 9: it "will remain unchanged".
    pub session_id: Vec<u8>,
    /// This side's menu, offered again with a fresh cookie.
    pub menu: KexInit,
    /// Chapter 16: strict KEX was agreed in the first exchange, so the
    /// sequence numbers start again at 0 after every NEWKEYS, each
    /// direction on its own (draft-ietf-sshm-strict-kex-03, 3.3).
    pub strict: bool,
    pub limits: Limits,
    pub alive: Option<Alive>,
    /// Print each key change and each keepalive on standard error.
    pub log: bool,
    pub start: Instant,
    /// For the timeout line: who is at the other end, and where.
    pub peer: String,
}

/// A key exchange under way.
struct Kex {
    n: u32,
    ours: Vec<u8>,
    theirs: Option<Vec<u8>>,
    agreed: Option<Agreed>,
    /// Kavya's half of the exchange and her share (Q_C), once sent.
    private: Option<(pqkex::Kavya, Vec<u8>)>,
    newkeys_sent: bool,
    /// The seal for packets that arrive after the other side's NEWKEYS.
    next_in: Option<Seal>,
    started: Instant,
    held: usize,
}

/// The sending half of one connection, and the state both halves share.
pub struct Link {
    out: Box<dyn Write + Send>,
    pub dir: Direction,
    rng: Random,
    ctx: Option<Context>,
    kex: Option<Kex>,
    /// Packets that waited for NEWKEYS; `true` marks a keepalive.
    held: VecDeque<(Vec<u8>, bool)>,
    out_bytes: u64,
    in_bytes: u64,
    since: Instant,
    /// Key changes finished so far.
    pub rekeys: u32,
    /// One entry per GLOBAL_REQUEST with want reply still unanswered,
    /// in order (RFC 4254 4); `true` marks a keepalive.
    replies: VecDeque<bool>,
    unanswered: u32,
    last_heard: Instant,
    last_probe: Instant,
    pub timed_out: Option<String>,
    closer: Option<TcpStream>,
    closed: bool,
}

/// The lock, even if a thread that held it panicked.
pub fn lock(link: &Mutex<Link>) -> MutexGuard<'_, Link> {
    link.lock().unwrap_or_else(|p| p.into_inner())
}

fn say(ctx: &Context, line: &str) {
    if ctx.log {
        eprintln!("{line}");
    }
}

impl Link {
    pub fn new(
        out: Box<dyn Write + Send>,
        dir: Direction,
        rng: Random,
    ) -> Link {
        let now = Instant::now();
        Link {
            out,
            dir,
            rng,
            ctx: None,
            kex: None,
            held: VecDeque::new(),
            out_bytes: 0,
            in_bytes: 0,
            since: now,
            rekeys: 0,
            replies: VecDeque::new(),
            unanswered: 0,
            last_heard: now,
            last_probe: now,
            timed_out: None,
            closer: None,
            closed: false,
        }
    }

    /// After the login: from now on this link changes keys and sends
    /// keepalives. `closer` is the TCP connection, to hang up on.
    pub fn attach(&mut self, ctx: Context, closer: Option<TcpStream>) {
        let now = Instant::now();
        (self.out_bytes, self.in_bytes, self.since) = (0, 0, now);
        (self.last_heard, self.last_probe) = (now, now);
        self.ctx = Some(ctx);
        self.closer = closer;
    }

    pub fn rng(&mut self) -> &mut Random {
        &mut self.rng
    }

    fn ms(&self) -> u128 {
        self.ctx
            .as_ref()
            .map_or(0, |c| c.start.elapsed().as_millis())
    }

    /// Sends one packet now, whatever is under way.
    fn transmit(
        &mut self,
        payload: &[u8],
        alive: bool,
    ) -> Result<Sent, String> {
        let s = self
            .dir
            .send(&mut self.out, payload, &mut self.rng)
            .map_err(|e| format!("sending: {e}"))?;
        self.out_bytes += s.wire.len() as u64;
        if payload.first() == Some(&msg::GLOBAL_REQUEST) && wants_reply(payload)
        {
            self.replies.push_back(alive);
        }
        Ok(s)
    }

    /// The program's packets. During a key change, RFC 4253 7.1 lets
    /// only transport messages through; the rest wait for NEWKEYS.
    /// Returns the sequence number and the size the packet has (or will
    /// have) on the wire.
    pub fn send(&mut self, payload: &[u8]) -> Result<(u32, usize), String> {
        self.send_as(payload, false)
    }

    fn send_as(
        &mut self,
        payload: &[u8],
        alive: bool,
    ) -> Result<(u32, usize), String> {
        let t = payload.first().copied().unwrap_or(0);
        let generic = (1..=19).contains(&t)
            && t != msg::SERVICE_REQUEST
            && t != msg::SERVICE_ACCEPT;
        if let Some(k) = &mut self.kex
            && !k.newkeys_sent
            && !generic
        {
            // still to come from this side: Q_C (Kavya, if not sent
            // yet) or the reply (the box), and NEWKEYS
            let ahead = match (&self.ctx, &k.private) {
                (
                    Some(Context {
                        role: Role::Client { .. },
                        ..
                    }),
                    Some(_),
                ) => 1,
                _ => 2,
            };
            let strict = self.ctx.as_ref().is_some_and(|c| c.strict);
            // Chapter 16: under strict KEX the count is 0 after NEWKEYS
            let seq = if strict {
                self.held.len() as u32
            } else {
                self.dir.seq + ahead + self.held.len() as u32
            };
            self.held.push_back((payload.to_vec(), alive));
            k.held += 1;
            return Ok((seq, self.dir.sealed_size(payload.len())));
        }
        let s = self.transmit(payload, alive)?;
        self.check_limits()?;
        Ok((s.seq, s.wire.len()))
    }

    /// A packet arrived. Returns true when it was for this layer (a key
    /// change, a keepalive or its answer) and the program never sees it.
    pub fn take(
        &mut self,
        r: &Received,
        down: &mut Direction,
    ) -> Result<bool, String> {
        self.in_bytes += r.packet.wire_len() as u64;
        self.last_heard = Instant::now();
        self.unanswered = 0;
        if self.ctx.is_none() {
            return Ok(false);
        }
        let p = &r.packet.payload;
        match p[0] {
            msg::KEXINIT => {
                self.their_kexinit(r)?;
                Ok(true)
            }
            msg::KEX_ECDH_INIT | msg::KEX_ECDH_REPLY if self.kex.is_some() => {
                self.kex_message(r)?;
                Ok(true)
            }
            msg::NEWKEYS => {
                let k = self.kex.as_mut().ok_or("NEWKEYS out of turn")?;
                let seal = k.next_in.take().ok_or("NEWKEYS too early")?;
                down.start(seal);
                if self.ctx.as_ref().is_some_and(|c| c.strict) {
                    down.seq = 0;
                }
                self.in_bytes = 0;
                let line = format!(
                    "   <- #{:<6} NEWKEYS {} bytes; packets from here are \
                     opened with the new keys",
                    r.seq,
                    r.packet.wire_len()
                );
                self.note(&line);
                self.finish();
                Ok(true)
            }
            msg::REQUEST_SUCCESS | msg::REQUEST_FAILURE => {
                // the answer to the oldest request; a keepalive's is ours
                let alive = self.replies.pop_front() == Some(true);
                if alive {
                    let line = format!(
                        "   <- #{:<6} {} {} bytes: the answer to a keepalive",
                        r.seq,
                        msg::name(p[0]).unwrap_or("?"),
                        r.packet.wire_len()
                    );
                    self.note(&line);
                }
                Ok(alive)
            }
            msg::GLOBAL_REQUEST if request_name(p) == Some(KEEPALIVE) => {
                // OpenSSH's clientloop.c answers it with a failure
                if wants_reply(p) {
                    self.send(&[msg::REQUEST_FAILURE])?;
                }
                Ok(true)
            }
            _ => {
                self.check_limits()?;
                Ok(false)
            }
        }
    }

    fn note(&self, line: &str) {
        if let Some(ctx) = &self.ctx {
            say(ctx, line);
        }
    }

    /// Starts a key change when either count or the clock says so.
    fn check_limits(&mut self) -> Result<(), String> {
        let Some(ctx) = &self.ctx else { return Ok(()) };
        if self.kex.is_some() {
            return Ok(());
        }
        let l = ctx.limits;
        let why = if self.out_bytes >= l.bytes {
            format!("{} bytes sent", self.out_bytes)
        } else if self.in_bytes >= l.bytes {
            format!("{} bytes received", self.in_bytes)
        } else if l.time.is_some_and(|t| self.since.elapsed() >= t) {
            format!("{} s since the last keys", self.since.elapsed().as_secs())
        } else {
            return Ok(());
        };
        let head = self.header(&format!("conch sends KEXINIT ({why})"));
        self.start_kex(Some(head))
    }

    fn header(&self, what: &str) -> String {
        format!(
            "-- new keys {}, at +{} ms: {what}; {} bytes out and {} in \
             since the last keys",
            self.rekeys + 1,
            self.ms(),
            self.out_bytes,
            self.in_bytes
        )
    }

    /// Sends this side's KEXINIT: the menu again, a new cookie, and no
    /// ext-info sign (RFC 8308 2.1 puts it in the first KEXINIT).
    fn start_kex(&mut self, head: Option<String>) -> Result<(), String> {
        let ctx = self.ctx.as_ref().ok_or("no login yet")?;
        let mut menu = ctx.menu.clone();
        // Chapter 16: the strict KEX markers too; they count only in the
        // first KEXINIT (draft 3.1)
        menu.menus[0].retain(|n| {
            n != EXT_INFO_C
                && n != "ext-info-s"
                && !n.starts_with("kex-strict-")
        });
        self.rng.fill(&mut menu.cookie).map_err(|e| e.to_string())?;
        let ours = menu.encode();
        if let Some(head) = head {
            self.note(&head);
        }
        let s = self.transmit(&ours, false)?;
        let line = format!(
            "   -> #{:<6} KEXINIT {} bytes, sealed with the old keys",
            s.seq,
            s.wire.len()
        );
        self.note(&line);
        self.kex = Some(Kex {
            n: self.rekeys + 1,
            ours,
            theirs: None,
            agreed: None,
            private: None,
            newkeys_sent: false,
            next_in: None,
            started: Instant::now(),
            held: 0,
        });
        Ok(())
    }

    fn their_kexinit(&mut self, r: &Received) -> Result<(), String> {
        let ctx = self.ctx.as_ref().ok_or("no login yet")?;
        let client = matches!(ctx.role, Role::Client { .. });
        let line = format!(
            "   <- #{:<6} KEXINIT {} bytes",
            r.seq,
            r.packet.wire_len()
        );
        if self.kex.is_none() {
            let who = if client { "the box" } else { "the client" };
            let head = self.header(&format!("{who} sent KEXINIT"));
            self.note(&head);
            self.note(&line);
            self.start_kex(None)?;
        } else {
            self.note(&line);
        }
        let mut k = self.kex.take().ok_or("no key change")?;
        if k.theirs.is_some() {
            return Err("a second KEXINIT during one key change".into());
        }
        let ours = KexInit::decode(&k.ours).map_err(|e| e.to_string())?;
        let theirs =
            KexInit::decode(&r.packet.payload).map_err(|e| e.to_string())?;
        let agreed = if client {
            kexinit::negotiate(&ours, &theirs)
        } else {
            kexinit::negotiate(&theirs, &ours)
        }
        .map_err(|e| e.to_string())?;
        if !kexinit::CONCH_KEX.contains(&agreed.kex.as_str()) {
            return Err(format!("the new key exchange is {}", agreed.kex));
        }
        let line = format!(
            "   agreed again: {}, {}, {}",
            agreed.kex, agreed.host_key, agreed.cipher[0]
        );
        self.note(&line);
        k.theirs = Some(r.packet.payload.clone());
        k.agreed = Some(agreed);
        if client {
            // Kavya's half of a new exchange: chapter 3's X25519, or
            // chapter 14's hybrid, whichever the menus picked again
            let name = k.agreed.as_ref().map(|a| a.kex.clone());
            let kavya =
                pqkex::Kavya::new(&name.unwrap_or_default(), &mut self.rng)?;
            let q_c = kavya.share();
            let s = self.transmit(&pqkex::init_payload(&q_c), false)?;
            let line = format!(
                "   -> #{:<6} KEX_ECDH_INIT {} bytes",
                s.seq,
                s.wire.len()
            );
            self.note(&line);
            k.private = Some((kavya, q_c));
        }
        self.kex = Some(k);
        Ok(())
    }

    fn kex_message(&mut self, r: &Received) -> Result<(), String> {
        let ctx = self.ctx.as_ref().ok_or("no login yet")?;
        let mut k = self.kex.take().ok_or("no key change")?;
        let agreed = k.agreed.clone().ok_or("key exchange before KEXINIT")?;
        let theirs = k.theirs.clone().ok_or("key exchange before KEXINIT")?;
        let p = &r.packet.payload;
        let name = msg::name(p[0]).unwrap_or("?");
        let line =
            format!("   <- #{:<6} {name} {} bytes", r.seq, r.packet.wire_len());
        say(ctx, &line);
        let e = |x: crate::wire::WireError| x.to_string();
        // the keys, both ways: (iv, key) to send with, and to open with
        let (h, keys, send_ix, open_ix) = match &ctx.role {
            Role::Client { k_s, signer } => {
                let (kavya, q_c) = k.private.take().ok_or("no Q_C sent")?;
                let reply =
                    pqkex::Reply::decode(p, kavya.reply_len()).map_err(e)?;
                if &reply.host_key != k_s {
                    return Err(
                        "the box's host key changed during the key change"
                            .into(),
                    );
                }
                let kk = kavya.finish(&reply.q_s, None)?.k;
                let h = kex::Exchange {
                    v_c: &ctx.v_c,
                    v_s: &ctx.v_s,
                    i_c: &k.ours,
                    i_s: &theirs,
                    k_s,
                    q_c: &q_c,
                    q_s: &reply.q_s,
                    k: &kk,
                }
                .hash();
                // chapter 4: the same host key signs the new H
                let sig = hostkey::signature_from_blob(&reply.signature)
                    .map_err(e)?;
                ed25519::verify(&signer.0, &h, &sig)
                    .map_err(|x| format!("the box's signature over H: {x}"))?;
                let keys = kex::keys(&kk, &h, &ctx.session_id, kex::NEED);
                (h, keys, (0, 2), (1, 3))
            }
            Role::Server { k_s, key } => {
                let q_c = pqkex::init_share(p).map_err(e)?;
                let (q_s, done) =
                    pqkex::answer(&agreed.kex, &q_c, &mut self.rng, None)?;
                let kk = done.k;
                let h = kex::Exchange {
                    v_c: &ctx.v_c,
                    v_s: &ctx.v_s,
                    i_c: &theirs,
                    i_s: &k.ours,
                    k_s,
                    q_c: &q_c,
                    q_s: &q_s,
                    k: &kk,
                }
                .hash();
                let mut w = Writer::new();
                w.byte(msg::KEX_ECDH_REPLY)
                    .string(k_s)
                    .string(&q_s)
                    .string(&hostkey::sign_h(key, &h));
                let reply = w.finish();
                let keys = kex::keys(&kk, &h, &ctx.session_id, kex::NEED);
                let s = self.transmit(&reply, false)?;
                let line = format!(
                    "   -> #{:<6} KEX_ECDH_REPLY {} bytes",
                    s.seq,
                    s.wire.len()
                );
                self.note(&line);
                (h, keys, (1, 3), (0, 2))
            }
        };
        let ctx = self.ctx.as_ref().ok_or("no login yet")?;
        let line = format!(
            "   new H {}...; session id {}... (the first H, unchanged)",
            short(&h),
            short(&ctx.session_id)
        );
        say(ctx, &line);
        let (c_up, c_down) = match ctx.role {
            Role::Client { .. } => (&agreed.cipher[0], &agreed.cipher[1]),
            Role::Server { .. } => (&agreed.cipher[1], &agreed.cipher[0]),
        };
        let up = Seal::new(c_up, &keys[send_ix.0], &keys[send_ix.1])?;
        let down = Seal::new(c_down, &keys[open_ix.0], &keys[open_ix.1])?;
        // NEWKEYS goes under the old keys; everything after, the new
        let s = self.transmit(&[msg::NEWKEYS], false)?;
        self.dir.start(up);
        if self.ctx.as_ref().is_some_and(|c| c.strict) {
            self.dir.seq = 0;
        }
        // the new key C (or D) has sealed nothing yet
        self.out_bytes = 0;
        let letter = |i: usize| (b'A' + i as u8) as char;
        let line = format!(
            "   -> #{:<6} NEWKEYS {} bytes; packets from here are sealed \
             with the new keys {} and {}",
            s.seq,
            s.wire.len(),
            letter(send_ix.0),
            letter(send_ix.1)
        );
        self.note(&line);
        k.newkeys_sent = true;
        k.next_in = Some(down);
        let held = k.held;
        self.kex = Some(k);
        if held > 0 {
            let first = self.dir.seq;
            while let Some((p, alive)) = self.held.pop_front() {
                self.transmit(&p, alive)?;
            }
            let last = self.dir.seq - 1;
            let line = if held == 1 {
                format!("   1 packet waited for NEWKEYS, sent now as #{first}")
            } else {
                format!(
                    "   {held} packets waited for NEWKEYS, sent now as \
                     #{first} to #{last}"
                )
            };
            self.note(&line);
        }
        Ok(())
    }

    /// Both NEWKEYS have passed: the counts start again.
    fn finish(&mut self) {
        let Some(k) = &self.kex else { return };
        if !k.newkeys_sent || k.next_in.is_some() {
            return;
        }
        let line = format!(
            "   new keys {} in place after {} ms",
            k.n,
            k.started.elapsed().as_millis()
        );
        self.note(&line);
        self.kex = None;
        self.rekeys += 1;
        self.since = Instant::now();
    }

    /// Called every 100 ms by the ticker: the clock's limit, and the
    /// keepalives. Returns false once the connection is over.
    pub fn tick(&mut self) -> bool {
        if self.closed {
            return false;
        }
        if self.check_limits().is_err() {
            return false;
        }
        let Some(alive) = self.ctx.as_ref().and_then(|c| c.alive) else {
            return true;
        };
        let quiet = self.last_heard.elapsed();
        if quiet < alive.interval || self.last_probe.elapsed() < alive.interval
        {
            return true;
        }
        self.unanswered += 1;
        self.last_probe = Instant::now();
        if self.unanswered > alive.count_max {
            self.hang_up(quiet, alive);
            return false;
        }
        let mut w = Writer::new();
        w.byte(msg::GLOBAL_REQUEST)
            .string(KEEPALIVE.as_bytes())
            .boolean(true);
        match self.send_as(&w.finish(), true) {
            Ok((seq, n)) => {
                let line = format!(
                    "   -> #{seq:<6} GLOBAL_REQUEST \"{KEEPALIVE}\" {n} bytes \
                     at +{} ms: {:.1} s quiet, keepalive {} of {}",
                    self.ms(),
                    quiet.as_secs_f64(),
                    self.unanswered,
                    alive.count_max
                );
                self.note(&line);
                true
            }
            Err(_) => false,
        }
    }

    fn hang_up(&mut self, quiet: Duration, alive: Alive) {
        let peer = self
            .ctx
            .as_ref()
            .map(|c| c.peer.clone())
            .unwrap_or_default();
        let why = format!(
            "Timeout, {peer} not responding: nothing heard for {:.1} s, \
             {} keepalives unanswered",
            quiet.as_secs_f64(),
            alive.count_max
        );
        self.timed_out = Some(why);
        self.closed = true;
        if let Some(c) = &self.closer {
            let _ = c.shutdown(Shutdown::Both);
        }
    }

    pub fn close(&mut self) {
        self.closed = true;
    }
}

/// The settings a long session runs with, from flags in OpenSSH's own
/// words (`-c`, `-o Ciphers=`, `-o RekeyLimit=`, `-o ServerAliveInterval=`,
/// `-o ServerAliveCountMax=`) or conch-server's.
#[derive(Clone, Debug, Default)]
pub struct Settings {
    /// The cipher menu, in order; none: conch's (chacha20-poly1305).
    pub ciphers: Option<Vec<String>>,
    pub limits: Limits,
    /// The interval alone turns keepalives on; the count is 3 unless set.
    pub alive_interval: Option<Duration>,
    pub alive_count_max: Option<u32>,
    /// Print each key change and keepalive on standard error.
    pub log: bool,
}

impl Settings {
    pub fn alive(&self) -> Option<Alive> {
        self.alive_interval.map(|interval| Alive {
            interval,
            count_max: self.alive_count_max.unwrap_or(3),
        })
    }

    /// One `-o Name=value`. Returns false for a name conch does not
    /// know, which the caller passes over, as chapter 7 did.
    pub fn option(&mut self, o: &str) -> Result<bool, String> {
        let (name, value) = o
            .split_once('=')
            .or_else(|| o.split_once(' '))
            .ok_or(format!("-o {o}: Name=value"))?;
        let value = value.trim();
        match name.to_ascii_lowercase().as_str() {
            "ciphers" => self.cipher(value)?,
            "rekeylimit" => {
                let mut words = value.split_whitespace();
                let data = words.next().ok_or("RekeyLimit needs a value")?;
                if data != "default" {
                    self.limits.bytes = parse_bytes(data)?;
                }
                if let Some(t) = words.next() {
                    self.limits.time = match t {
                        "none" => None,
                        t => Some(parse_time(t)?),
                    };
                }
            }
            "serveraliveinterval" | "clientaliveinterval" => {
                let t = parse_time(value)?;
                self.alive_interval = (!t.is_zero()).then_some(t);
            }
            "serveralivecountmax" | "clientalivecountmax" => {
                let n = value.parse().map_err(|_| format!("{o}: a count"))?;
                self.alive_count_max = Some(n);
            }
            _ => return Ok(false),
        }
        Ok(true)
    }

    /// `-c NAME[,NAME...]`: the ciphers to offer, in order.
    pub fn cipher(&mut self, list: &str) -> Result<(), String> {
        let names: Vec<String> = list.split(',').map(str::to_string).collect();
        for n in &names {
            if n != crate::transport::CHACHA
                && n != crate::transport::AES256_GCM
            {
                return Err(format!("conch has no cipher {n}"));
            }
        }
        self.ciphers = Some(names);
        Ok(())
    }

    /// The menu with these ciphers in place of conch's one.
    pub fn menu(&self, mut menu: KexInit) -> KexInit {
        if let Some(c) = &self.ciphers {
            menu.menus[2] = c.clone();
            menu.menus[3] = c.clone();
        }
        menu
    }
}

/// "30", "30s", "5m", "1h": seconds unless a unit follows.
pub fn parse_time(s: &str) -> Result<Duration, String> {
    let bad = || format!("{s}: a time such as 30, 30s, 5m or 1h");
    let (n, scale) = match s.char_indices().last() {
        Some((i, 's' | 'S')) => (&s[..i], 1),
        Some((i, 'm' | 'M')) => (&s[..i], 60),
        Some((i, 'h' | 'H')) => (&s[..i], 3600),
        _ => (s, 1),
    };
    let n: u64 = n.parse().map_err(|_| bad())?;
    Ok(Duration::from_secs(n * scale))
}

/// The first 4 bytes in hex, as the book prints long values.
fn short(b: &[u8]) -> String {
    hex(&b[..4]).replace(' ', "")
}

/// A GLOBAL_REQUEST's name: byte 80, string name, boolean want reply.
pub fn request_name(p: &[u8]) -> Option<&str> {
    let mut r = Reader::new(p);
    r.byte("type").ok()?;
    std::str::from_utf8(r.string("request name").ok()?).ok()
}

pub fn wants_reply(p: &[u8]) -> bool {
    let mut r = Reader::new(p);
    let _ = r.byte("type");
    if r.string("request name").is_err() {
        return false;
    }
    r.boolean("want reply").unwrap_or(false)
}

/// The ticker: a thread that wakes every 100 ms for the clock's limit
/// and the keepalives, until the link is closed or dropped.
pub fn ticker(link: &Arc<Mutex<Link>>) {
    let weak = Arc::downgrade(link);
    std::thread::spawn(move || {
        loop {
            std::thread::sleep(Duration::from_millis(100));
            let Some(link) = weak.upgrade() else { return };
            if !lock(&link).tick() {
                return;
            }
        }
    });
}

/// "1M", "512K", "1G" or a plain byte count, as RekeyLimit reads it
/// (OpenSSH: K, M and G are powers of 1,024).
pub fn parse_bytes(s: &str) -> Result<u64, String> {
    let bad = || format!("{s}: a byte count such as 1M, 512K or 1G");
    let (n, scale) = match s.char_indices().last() {
        Some((i, 'K' | 'k')) => (&s[..i], 1u64 << 10),
        Some((i, 'M' | 'm')) => (&s[..i], 1 << 20),
        Some((i, 'G' | 'g')) => (&s[..i], 1 << 30),
        _ => (s, 1),
    };
    let n: u64 = n.parse().map_err(|_| bad())?;
    n.checked_mul(scale).filter(|&b| b > 0).ok_or_else(bad)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rekey_limit_words() {
        assert_eq!(parse_bytes("1M").unwrap(), 1_048_576);
        assert_eq!(parse_bytes("512K").unwrap(), 524_288);
        assert_eq!(parse_bytes("1G").unwrap(), 1 << 30);
        assert_eq!(parse_bytes("4096").unwrap(), 4096);
        assert!(parse_bytes("0").is_err());
        assert!(parse_bytes("M").is_err());
        assert!(parse_bytes("").is_err());
        assert_eq!(parse_time("1h").unwrap().as_secs(), 3600);
        let mut o = Settings::default();
        assert!(o.option("RekeyLimit=1M 60").unwrap());
        assert_eq!(o.limits.bytes, 1 << 20);
        assert_eq!(o.limits.time, Some(Duration::from_secs(60)));
        assert!(o.option("ServerAliveInterval=5").unwrap());
        assert_eq!(o.alive().unwrap().count_max, 3);
        assert!(!o.option("SendEnv=GIT_PROTOCOL").unwrap());
        assert!(o.option("Ciphers=rc4").is_err());
    }

    #[test]
    fn keepalive_request_bytes() {
        let mut w = Writer::new();
        w.byte(msg::GLOBAL_REQUEST)
            .string(KEEPALIVE.as_bytes())
            .boolean(true);
        let p = w.finish();
        // 1 + 4 + 21 + 1 = 27 bytes of payload
        assert_eq!(p.len(), 27);
        assert_eq!(request_name(&p), Some(KEEPALIVE));
        assert!(wants_reply(&p));
    }
}
