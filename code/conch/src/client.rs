//! `conch client`: Kavya's side. In chapter 2 it trades version lines,
//! reads the server's KEXINIT and prints its menus, sends conch's own,
//! and prints the names both sides agree on. Chapter 3 adds the key
//! exchange: conch sends its public key, reads the server's reply, and
//! works out the shared secret, the exchange hash H, the session id and
//! the six keys. Chapter 4 checks the server's signature over H and
//! looks its key up in known_hosts; conch refuses a key it was not told
//! about, before it works out a single key. Chapter 5 sends NEWKEYS,
//! seals every packet after it (chacha20-poly1305@openssh.com), asks
//! for the "ssh-userauth" service and opens the box's sealed answer.
//! Chapter 6 asks for the server's EXT_INFO (RFC 8308) and logs in
//! (RFC 4252): "none", then a key signed over the session id, or a
//! password.

use crate::hostkey::{self, HostKey};
use crate::kex::{self, KAs};
use crate::kexinit::{self, KexInit};
use crate::keyfile::{self, UserKey};
use crate::packet::{self, PacketError};
use crate::random::Random;
use crate::transport::{Direction, Received};
use crate::userauth::{self, Reply};
use crate::wire::{Reader, Writer, hex};
use crate::{known_hosts, msg, pqkex, version, x25519};
use std::io::{BufReader, Write};
use std::net::TcpStream;
use std::time::{Duration, Instant};

pub struct Options {
    pub addr: String,
    /// Print every packet, and what Nikhil saw of it.
    pub log: bool,
    /// How long to listen after our KEXINIT.
    pub wait: Duration,
    /// Dhruv's idea: send our KEXINIT with no padding at all.
    pub no_padding: bool,
    /// How K goes into the hashes. None: the method's rule, an mpint
    /// for curve25519-sha256 (RFC 8731), a string for the hybrid (RFC
    /// 10042); Some: Dhruv's way, the other one.
    pub k_as: Option<KAs>,
    /// Chapter 14: offer this one key exchange instead of conch's menu.
    pub kex: Option<String>,
    /// Print the secrets in full: conch's private key, K and the keys.
    /// Test sessions only.
    pub show_secrets: bool,
    /// Write every value of the exchange, as hex, to this file.
    pub transcript: Option<String>,
    /// The known_hosts file to check the server's key against.
    pub known_hosts: Option<String>,
    /// The name to look the key up under, instead of `[host]:port`
    /// (like OpenSSH's HostKeyAlias).
    pub host_key_alias: Option<String>,
    /// Dhruv's idea (chapter 5): count the sealed packets from 0.
    pub seq_from_zero: bool,
    /// Chapter 6: the account to log in to.
    pub user: Option<String>,
    /// Chapter 6: an OpenSSH private key file with no passphrase.
    pub identity: Option<String>,
    /// Chapter 6: log in with a password, read from standard input.
    pub password: bool,
    /// Chapter 6: write the login request's payload (hex) to this file.
    pub save_request: Option<String>,
    /// Chapter 6: send this saved payload instead of a new request.
    pub replay_request: Option<String>,
}

struct Log {
    on: bool,
    start: Instant,
    me: String,
    peer: String,
}

impl Log {
    fn ms(&self) -> u128 {
        self.start.elapsed().as_millis()
    }

    fn ends(&self, sent: bool) -> (&str, &str, &str) {
        if sent {
            ("->", &self.me, &self.peer)
        } else {
            ("<-", &self.peer, &self.me)
        }
    }

    /// Chapter 5: a packet in clear, with its sequence number.
    fn packet(&self, sent: bool, plain: &[u8], bytes: usize, seq: u32) {
        let what = msg::label(plain[5]);
        let detail = format!(
            " (length {}, padding {}, payload {}, MAC 0), sequence number {seq}",
            bytes - 4,
            plain[4],
            bytes - 5 - plain[4] as usize
        );
        self.line(sent, &what, bytes, &detail);
    }

    /// Chapter 5: a sealed packet: what it held, what crossed the wire,
    /// and what Nikhil saw of it (its size and its time, nothing more).
    fn sealed(&self, sent: bool, plain: &[u8], wire: &[u8], seq: u32) {
        let (arrow, from, to) = self.ends(sent);
        let len = plain.len() - 4;
        let pad = plain[4] as usize;
        let payload = len - 1 - pad;
        let tag = wire.len() - plain.len();
        println!("{arrow} {}, sequence number {seq}", msg::label(plain[5]));
        println!(
            "   before the seal  {} bytes: length {len}, padding {pad}, \
             payload {payload}",
            plain.len()
        );
        print_hex("                    ", plain);
        println!(
            "   on the wire      {} bytes: {} sealed + {tag} of tag{}",
            wire.len(),
            plain.len(),
            if sent { "" } else { "; tag good, opened" }
        );
        print_hex("                    ", wire);
        if self.on {
            println!(
                "   Nikhil saw: {from} to {to}, {} bytes, sealed, at +{} ms",
                wire.len(),
                self.ms()
            );
        }
    }

    /// One packet (or version line), and what Nikhil saw of it.
    fn line(&self, sent: bool, what: &str, bytes: usize, detail: &str) {
        if !self.on {
            return;
        }
        let (arrow, from, to) = if sent {
            ("->", &self.me, &self.peer)
        } else {
            ("<-", &self.peer, &self.me)
        };
        println!("{arrow} {what}, {bytes} bytes{detail}");
        println!(
            "   Nikhil saw: {from} to {to}, {bytes} bytes, {what}, at +{} ms",
            self.ms()
        );
    }
}

pub fn run(opts: &Options) -> Result<(), String> {
    let mut rng = Random::from_env().map_err(|e| e.to_string())?;
    // Chapter 6: Kavya's key file is read before any byte is sent, so a
    // key conch cannot open stops it here.
    let user_key = match &opts.identity {
        Some(path) => Some(read_key_file(path)?),
        None => None,
    };
    let stream = TcpStream::connect(&opts.addr)
        .map_err(|e| format!("connect to {}: {e}", opts.addr))?;
    let log = Log {
        on: opts.log,
        start: Instant::now(),
        me: addr(stream.local_addr()),
        peer: addr(stream.peer_addr()),
    };
    let mut out = stream.try_clone().map_err(|e| e.to_string())?;
    let mut inp = BufReader::new(stream);
    let source = if rng.is_seeded() {
        "CONCH_SEED"
    } else {
        "the OS"
    };
    println!(
        "conch {} client: {} to {} (random bytes from {source})",
        env!("CARGO_PKG_VERSION"),
        log.me,
        log.peer
    );

    // The version lines (chapter 1).
    let n = version::send(&mut out).map_err(|e| e.to_string())?;
    log.line(true, &format!("version line {}", version::line()), n, "");
    let (theirs, n) = version::read(&mut inp).map_err(|e| e.to_string())?;
    log.line(false, &format!("version line {theirs}"), n, "");

    // Chapter 5: every packet each way is counted from 0, the KEXINIT
    // (RFC 4253 6.4): the sequence numbers. Version lines are not
    // packets, and are not counted.
    let (mut sent, mut received): (u32, u32) = (0, 0);

    // The server's KEXINIT: the first packet. No MAC yet (0 bytes).
    let p = packet::read(&mut inp, 0).map_err(|e| e.to_string())?;
    received += 1;
    log.line(false, &msg::label(p.msg_type()), p.wire_len(), &sizes(&p));
    let server = KexInit::decode(&p.payload).map_err(|e| e.to_string())?;
    // I_S in the exchange hash: the server's payload as it arrived.
    let server_payload = p.payload.clone();
    println!();
    println!(
        "The server's KEXINIT: {} bytes on the wire, payload {}",
        p.wire_len(),
        p.payload.len()
    );
    print_menus(&server);

    // Our KEXINIT.
    let mut cookie = [0u8; 16];
    rng.fill(&mut cookie).map_err(|e| e.to_string())?;
    let mut ours = KexInit::conch_client(cookie);
    if let Some(name) = &opts.kex {
        ours = ours.kex_only(name);
    }
    let payload = ours.encode();
    let wire = if opts.no_padding {
        packet::frame(&payload, &[])
    } else {
        packet::build(&payload, &mut rng).map_err(|e| e.to_string())?
    };
    println!();
    println!(
        "conch's KEXINIT: {} bytes on the wire, payload {}",
        wire.len(),
        payload.len()
    );
    print_menus(&ours);
    out.write_all(&wire).map_err(|e| e.to_string())?;
    sent += 1;
    if log.on {
        println!();
    }
    let detail = format!(
        " (length {}, padding {}, payload {}, MAC 0)",
        wire.len() - 4,
        wire[4],
        payload.len()
    );
    log.line(true, &msg::label(msg::KEXINIT), wire.len(), &detail);

    // What both sides can now work out, each on its own.
    println!();
    let agreed = kexinit::negotiate(&ours, &server);
    match &agreed {
        Ok(a) => {
            println!(
                "Agreed (the first name on conch's list that the server has):"
            );
            println!("  key exchange   {}", a.kex);
            println!("  host key       {}", a.host_key);
            println!("  cipher         {}, both ways", both(&a.cipher));
            match &a.mac {
                [None, None] => println!(
                    "  MAC            none chosen: the cipher checks its own packets"
                ),
                [c, s] => println!(
                    "  MAC            {}, {}",
                    c.as_deref().unwrap_or("-"),
                    s.as_deref().unwrap_or("-")
                ),
            }
            println!("  compression    {}, both ways", both(&a.compression));
        }
        Err(e) => println!("No agreement: {e}"),
    }
    let kex_name = match &agreed {
        Ok(a) if kexinit::CONCH_KEX.contains(&a.kex.as_str()) => a.kex.clone(),
        _ => return listen(opts, &log, &mut inp),
    };
    if opts.no_padding {
        return listen(opts, &log, &mut inp);
    }
    let hybrid = kex_name == pqkex::NAME;

    // Chapter 3: the key exchange. conch's private key for this one
    // exchange: 32 random bytes (from CONCH_SEED in the book's runs).
    // Chapter 14: for the hybrid, an ML-KEM key pair as well.
    let kavya = pqkex::Kavya::new(&kex_name, &mut rng)?;
    let q_c = kavya.share();
    let init = pqkex::init_payload(&q_c);
    let wire = packet::build(&init, &mut rng).map_err(|e| e.to_string())?;
    out.write_all(&wire).map_err(|e| e.to_string())?;
    sent += 1;
    println!();
    let detail = format!(
        " (length {}, padding {}, payload {}, MAC 0)",
        wire.len() - 4,
        wire[4],
        init.len()
    );
    log.line(true, &msg::label(msg::KEX_ECDH_INIT), wire.len(), &detail);
    let private = match &kavya {
        pqkex::Kavya::Curve(p) => *p,
        pqkex::Kavya::Hybrid(c) => *c.private(),
    };
    if opts.show_secrets {
        print_hex("   conch's X25519 private key (TEST) ", &private);
    }
    if hybrid {
        println!(
            "   C_INIT, {} bytes = ML-KEM-768 public key {} + X25519 {}",
            q_c.len(),
            pqkex::EK,
            x25519::LEN
        );
        print_short("   ML-KEM public key  ", &q_c[..pqkex::EK]);
        print_hex("   X25519 public key  ", &q_c[pqkex::EK..]);
    } else {
        print_hex("   Q_C, conch's public key    ", &q_c);
    }

    let p = packet::read(&mut inp, 0).map_err(|e| e.to_string())?;
    received += 1;
    log.line(false, &msg::label(p.msg_type()), p.wire_len(), &sizes(&p));
    let reply = pqkex::Reply::decode(&p.payload, kavya.reply_len())
        .map_err(|e| e.to_string())?;
    let (key_name, host_key) =
        kex::split_blob(&reply.host_key).map_err(|e| e.to_string())?;
    let (sig_name, sig) =
        kex::split_blob(&reply.signature).map_err(|e| e.to_string())?;
    println!();
    println!(
        "The server's reply, payload {} = 1 + (4 + {}) + (4 + {}) + (4 + {})",
        p.payload.len(),
        reply.host_key.len(),
        reply.q_s.len(),
        reply.signature.len()
    );
    let n = (reply.host_key.len(), host_key.len());
    println!("  K_S, host key   {} bytes: {key_name}, then {}", n.0, n.1);
    print_hex("                  ", &host_key);
    if hybrid {
        println!(
            "  S_REPLY         {} bytes = ML-KEM-768 ciphertext {} + X25519 {}",
            reply.q_s.len(),
            pqkex::CT,
            x25519::LEN
        );
        print_short("    ciphertext     ", &reply.q_s[..pqkex::CT]);
        print_hex("    X25519 key     ", &reply.q_s[pqkex::CT..]);
    } else {
        println!("  Q_S, public key {} bytes", reply.q_s.len());
        print_hex("                  ", &reply.q_s);
    }
    let n = (reply.signature.len(), sig.len());
    println!("  signature       {} bytes: {sig_name}, then {}", n.0, n.1);
    print_hex("                  ", &sig);
    println!("  (checked below, once H is known)");

    // The shared secret, and how it goes into the hashes.
    let agreed_k = kavya.finish(&reply.q_s, opts.k_as)?;
    let k = agreed_k.k.clone();
    let rule = if hybrid { KAs::String } else { KAs::Mpint };
    let how = match (opts.k_as.unwrap_or(rule), hybrid) {
        (KAs::Mpint, false) => "an mpint (RFC 8731)",
        (KAs::String, false) => "a string (Dhruv's way)",
        (KAs::String, true) => "a string (RFC 10042)",
        (KAs::Mpint, true) => "an mpint (Dhruv's way)",
    };
    println!();
    println!("The shared secret, worked out on Kavya's side alone:");
    let x = agreed_k.secret;
    if let Some(parts) = &agreed_k.parts {
        let first = |b: &[u8; 32]| format!("first byte {:02x}", b[0]);
        if opts.show_secrets {
            print_hex("  ML-KEM decaps, K_PQ (TEST)  ", &parts.k_pq);
            print_hex("  X25519, K_CL (TEST)         ", &parts.k_cl);
            print_hex("  SHA-256(K_PQ || K_CL) (TEST) ", &x);
        } else {
            println!(
                "  ML-KEM decaps(ciphertext)  K_PQ 32 bytes, {}",
                first(&parts.k_pq)
            );
            println!(
                "  X25519(private key, key)   K_CL 32 bytes, {}",
                first(&parts.k_cl)
            );
            println!("  SHA-256(K_PQ || K_CL)      32 bytes, {}", first(&x));
        }
    } else if opts.show_secrets {
        print_hex("  X25519(private key, Q_S) (TEST) ", &x);
    } else {
        println!(
            "  X25519(private key, Q_S)  32 bytes, first byte {:02x}",
            x[0]
        );
    }
    if opts.show_secrets {
        println!("  K as {how}, {} bytes:", k.len());
        print_hex("    ", &k);
    } else {
        println!("  K as {how}: {} bytes on its way into H", k.len());
    }

    // The exchange hash: everything both sides said, in one SHA-256.
    let v_c = version::line();
    let e = kex::Exchange {
        v_c: &v_c,
        v_s: &theirs,
        i_c: &payload,
        i_s: &server_payload,
        k_s: &reply.host_key,
        q_c: &q_c,
        q_s: &reply.q_s,
        k: &k,
    };
    let hashed = e.hashed();
    let h = e.hash();
    let session_id = h; // the first exchange of this connection
    println!();
    println!(
        "The exchange hash H: SHA-256 of {} bytes \
         (4 + {}) + (4 + {}) + (4 + {}) + (4 + {}) + (4 + {}) + (4 + {}) \
         + (4 + {}) + {}",
        hashed.len(),
        v_c.len(),
        theirs.len(),
        e.i_c.len(),
        e.i_s.len(),
        reply.host_key.len(),
        q_c.len(),
        reply.q_s.len(),
        k.len()
    );
    print_hex("  H           ", &h);
    println!("  session id  = H, kept for the whole connection");

    // Chapter 4: whose voice? The signature over H, then known_hosts.
    // A key conch was not told about ends the call here, before any
    // of the six keys is made.
    println!();
    check_voice(opts, &reply.host_key, &reply.signature, &h, &log.peer)?;

    let keys = kex::keys(&k, &h, &session_id, kex::NEED);
    println!();
    println!("The six keys (RFC 4253 7.2), {} bytes each:", kex::NEED);
    for (i, (letter, job)) in kex::LETTERS.iter().enumerate() {
        if opts.show_secrets {
            println!("  {}  {job} (TEST)", *letter as char);
            print_hex("     ", &keys[i]);
        } else {
            let shown = hex(&keys[i][..8]);
            println!("  {}  {job:<29} {shown} ...", *letter as char);
        }
    }

    if let Some(path) = &opts.transcript {
        let mut t = String::new();
        let mut put = |name: &str, b: &[u8]| {
            let h: String = b.iter().map(|x| format!("{x:02x}")).collect();
            t.push_str(&format!("{name} {h}\n"));
        };
        put("KEX", kex_name.as_bytes());
        put("V_C", v_c.as_bytes());
        put("V_S", theirs.as_bytes());
        put("I_C", e.i_c);
        put("I_S", e.i_s);
        put("PRIVATE_C", &private);
        put("Q_C", &q_c);
        put("REPLY", &p.payload);
        put("Q_S", &reply.q_s);
        if let pqkex::Kavya::Hybrid(c) = &kavya {
            put("MLKEM_D", &c.seeds().0);
            put("MLKEM_Z", &c.seeds().1);
        }
        if let Some(parts) = &agreed_k.parts {
            put("EK", &q_c[..pqkex::EK]);
            put("XPUB_C", &q_c[pqkex::EK..]);
            put("CT", &reply.q_s[..pqkex::CT]);
            put("XPUB_S", &reply.q_s[pqkex::CT..]);
            put("K_PQ", &parts.k_pq);
            put("K_CL", &parts.k_cl);
            let mut both = parts.k_pq.to_vec();
            both.extend_from_slice(&parts.k_cl);
            put("K_PQ_K_CL", &both);
        }
        put("X", &x);
        put("K", &k);
        put("HASHED", &hashed);
        put("H", &h);
        for (i, (letter, _)) in kex::LETTERS.iter().enumerate() {
            put(&(*letter as char).to_string(), &keys[i]);
        }
        std::fs::write(path, t).map_err(|e| format!("{path}: {e}"))?;
    }

    // Chapter 5: NEWKEYS, then every packet sealed.
    let mut up = Direction::new(sent);
    let mut down = Direction::new(received);
    let mut io = (&mut inp, &mut out);
    let secrets = Secrets {
        keys: &keys,
        session_id: &session_id,
        user_key: user_key.as_ref(),
    };
    sealed_part(opts, &log, &mut io, &mut rng, &secrets, &mut up, &mut down)
}

/// What the sealed part needs from the key exchange, and Kavya's key.
struct Secrets<'a> {
    keys: &'a [Vec<u8>; 6],
    session_id: &'a [u8],
    user_key: Option<&'a UserKey>,
}

/// Chapter 5: NEWKEYS each way, then conch's first sealed packet, a
/// SERVICE_REQUEST for "ssh-userauth", and the box's sealed answer.
fn sealed_part(
    opts: &Options,
    log: &Log,
    (inp, out): &mut (&mut BufReader<TcpStream>, &mut TcpStream),
    rng: &mut Random,
    secrets: &Secrets,
    up: &mut Direction,
    down: &mut Direction,
) -> Result<(), String> {
    let keys = secrets.keys;
    let e = |e: PacketError| e.to_string();
    println!();
    println!("NEWKEYS: after this packet, each side seals with the new keys");
    let s = up
        .send(out, &[msg::NEWKEYS], rng)
        .map_err(|e| e.to_string())?;
    log.packet(true, &s.plain, s.wire.len(), s.seq);
    let newkeys_seq = s.seq;
    let r = down.read(inp).map_err(e)?;
    log.packet(false, &r.plain(), r.wire_len(), r.seq);
    if r.packet.msg_type() != msg::NEWKEYS {
        return Err(format!("expected NEWKEYS, got {}", r.label()));
    }

    // RFC 4253 7.2: key C seals what the client sends, key D what the
    // server sends.
    let key = |i: usize| -> [u8; 64] { keys[i][..].try_into().expect("64") };
    up.start_sealing(&key(2));
    down.start_sealing(&key(3));
    if opts.seq_from_zero {
        // Dhruv's idea: "the sealed packets are a new start".
        up.seq = 0;
        down.seq = 0;
    }
    println!();
    println!("The seal from here on: chacha20-poly1305@openssh.com");
    println!("  client to server  key C: first half seals the packet,");
    println!("                    second half seals the 4-byte length");
    println!("  server to client  key D, the same way");
    println!(
        "  next sequence numbers: {} out, {} in{}",
        up.seq,
        down.seq,
        if opts.seq_from_zero {
            " (Dhruv's way: counted again from 0)"
        } else {
            " (counted from each side's KEXINIT)"
        }
    );

    // RFC 4253 10: the first thing a client asks for after the keys.
    let mut w = Writer::new();
    w.byte(msg::SERVICE_REQUEST).string(b"ssh-userauth");
    let s = up.send(out, &w.finish(), rng).map_err(|e| e.to_string())?;
    println!();
    log.sealed(true, &s.plain, &s.wire, s.seq);
    if opts.seq_from_zero {
        let head: [u8; 4] = s.wire[..4].try_into().expect("4");
        let box_seq = newkeys_seq + 1; // the packet after NEWKEYS
        let len = up.length_as(box_seq, head).expect("sealing");
        println!(
            "   the box counts this packet as number {box_seq}; opened with \
             {box_seq}, its first 4 bytes read as a length of {len}"
        );
    }

    // Its answer, sealed with key D. Nothing more comes for a while, so
    // conch does not wait for ever.
    inp.get_ref()
        .set_read_timeout(Some(Duration::from_secs(10)))
        .map_err(|e| e.to_string())?;
    // Chapter 6: conch's KEXINIT said ext-info-c, so the box may send
    // its EXT_INFO first, as the packet right after its NEWKEYS.
    let mut r = receive(down, inp, log)?;
    log.sealed(false, &r.plain(), &r.wire, r.seq);
    let mut ext = Vec::new();
    if r.packet.msg_type() == msg::EXT_INFO {
        ext = ext_info(&r.packet.payload)?;
        r = receive(down, inp, log)?;
        log.sealed(false, &r.plain(), &r.wire, r.seq);
    }
    let mut rd = Reader::new(&r.packet.payload);
    let t = rd.byte("message type").map_err(|e| e.to_string())?;
    if t != msg::SERVICE_ACCEPT {
        return Err(format!("expected SERVICE_ACCEPT, got {}", r.label()));
    }
    let name = rd.string("service name").map_err(|e| e.to_string())?;
    println!(
        "   opened: {}, service \"{}\"",
        r.label(),
        String::from_utf8_lossy(name)
    );

    // Chapter 6: who is calling.
    if let Some(user) = &opts.user {
        let mut link = Link {
            log,
            inp,
            out,
            rng,
            up,
            down,
        };
        return login(opts, &mut link, user, secrets, &ext);
    }

    // The box now waits to be told who is calling.
    println!();
    let waited = Instant::now();
    inp.get_ref()
        .set_read_timeout(Some(opts.wait))
        .map_err(|e| e.to_string())?;
    match down.read(inp) {
        Ok(r) => println!("The server sent {}.", r.label()),
        Err(PacketError::Io(x))
            if matches!(
                x.kind(),
                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
            ) =>
        {
            println!(
                "In {} ms the server sent nothing more: it waits to be told \
                 who is calling.",
                waited.elapsed().as_millis()
            )
        }
        Err(x) => return Err(x.to_string()),
    }

    // RFC 4253 11.1: hang up politely, reason 11, "by application".
    let mut w = Writer::new();
    w.byte(msg::DISCONNECT).uint32(11);
    w.string(b"conch has no name to give yet").string(b"");
    let s = up.send(out, &w.finish(), rng).map_err(|e| e.to_string())?;
    println!();
    log.sealed(true, &s.plain, &s.wire, s.seq);
    println!();
    println!(
        "conch hangs up at +{} ms: the box knows its keys, not who called.",
        log.ms()
    );
    Ok(())
}

/// RFC 4253 8, step 3: the signature over H must be good, and the key
/// that made it must be the key known for this host.
fn check_voice(
    opts: &Options,
    host_key: &[u8],
    signature: &[u8],
    h: &[u8],
    peer: &str,
) -> Result<HostKey, String> {
    println!("The server's signature over H (RFC 8709, RFC 8032 5.1.7):");
    let key = hostkey::verify_h(host_key, h, signature)
        .map_err(|e| format!("the server's signature over H: {e}"))?;
    println!("  host key   {} {}", hostkey::ED25519, key.fingerprint());
    println!("  signature  good: [S]B = R + [k]A for this key and this H");
    let name = match &opts.host_key_alias {
        Some(alias) => alias.clone(),
        None => {
            let (host, port) = peer.rsplit_once(':').unwrap_or((peer, "22"));
            known_hosts::host_name(host, port.parse().unwrap_or(22))
        }
    };
    println!();
    let Some(path) = &opts.known_hosts else {
        println!("  this server  {}", key.fingerprint());
        return Err("no --known-hosts file: conch cannot tell whose key \
                    this is, and hangs up"
            .into());
    };
    known_hosts::judge(path, &name, &key)?;
    Ok(key)
}

/// Chapter 14: a long value as its size, its first 16 bytes and its
/// last 4: 1,184 bytes in full would fill a page.
fn print_short(first: &str, b: &[u8]) {
    let tail = &b[b.len() - 4..];
    println!(
        "{first}{} ... {} ({} bytes)",
        hex(&b[..16]),
        hex(tail),
        b.len()
    );
}

/// Bytes as hex, 16 to a line, every line after the first indented.
fn print_hex(first: &str, b: &[u8]) {
    let pad = " ".repeat(first.len());
    for (i, chunk) in b.chunks(16).enumerate() {
        let lead = if i == 0 { first } else { &pad };
        println!("{lead}{}", hex(chunk));
    }
}

/// Chapter 2's ending: listen a while, to see what the server sends.
fn listen(
    opts: &Options,
    log: &Log,
    inp: &mut BufReader<TcpStream>,
) -> Result<(), String> {
    println!();
    let waited = Instant::now();
    inp.get_ref()
        .set_read_timeout(Some(opts.wait))
        .map_err(|e| e.to_string())?;
    match packet::read(inp, 0) {
        Ok(p) => {
            log.line(
                false,
                &msg::label(p.msg_type()),
                p.wire_len(),
                &sizes(&p),
            );
            println!("The server sent {}.", msg::label(p.msg_type()));
            Ok(())
        }
        Err(PacketError::Io(e))
            if matches!(
                e.kind(),
                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
            ) =>
        {
            println!(
                "In {} ms the server sent nothing more. conch hangs up.",
                waited.elapsed().as_millis()
            );
            Ok(())
        }
        Err(PacketError::Closed { got }) => Err(format!(
            "the server closed the connection {} ms after our KEXINIT, \
             sending {got} bytes",
            waited.elapsed().as_millis()
        )),
        Err(e) => Err(e.to_string()),
    }
}

fn addr(a: std::io::Result<std::net::SocketAddr>) -> String {
    a.map(|a| a.to_string()).unwrap_or_else(|_| "?".into())
}

fn sizes(p: &packet::Packet) -> String {
    format!(
        " (length {}, padding {}, payload {}, MAC {})",
        p.packet_length,
        p.padding_length,
        p.payload.len(),
        p.mac.len()
    )
}

fn both(v: &[String; 2]) -> String {
    if v[0] == v[1] {
        v[0].clone()
    } else {
        format!("{} / {}", v[0], v[1])
    }
}

/// The ten menus, each list wrapped to fit 80 columns.
fn print_menus(k: &KexInit) {
    println!("  cookie         {}", crate::wire::hex(&k.cookie));
    for (i, list) in k.menus.iter().enumerate() {
        let label = kexinit::MENUS[i];
        if list.is_empty() {
            println!("  {label}: (empty)");
            continue;
        }
        let s = if list.len() == 1 { "" } else { "s" };
        println!("  {label}: {} name{s}", list.len());
        let mut line = String::from("   ");
        for (j, name) in list.iter().enumerate() {
            let piece = if j + 1 < list.len() {
                format!(" {name},")
            } else {
                format!(" {name}")
            };
            if line.len() + piece.len() > 78 {
                println!("{line}");
                line = String::from("   ");
            }
            line.push_str(&piece);
        }
        println!("{line}");
    }
    println!(
        "  first_kex_packet_follows {}, reserved {}",
        k.first_kex_packet_follows as u8, k.reserved
    );
}

impl Received {
    /// The packet as it was before the seal: length, padding_length,
    /// payload, padding.
    fn plain(&self) -> Vec<u8> {
        let p = &self.packet;
        let mut v = p.packet_length.to_be_bytes().to_vec();
        v.push(p.padding_length);
        v.extend_from_slice(&p.payload);
        v.extend_from_slice(&p.padding);
        v
    }

    fn wire_len(&self) -> usize {
        self.packet.wire_len()
    }

    fn label(&self) -> String {
        msg::label(self.packet.msg_type())
    }
}

/// Chapter 6: one sealed packet from the box, waiting at most 10 s.
fn receive(
    down: &mut Direction,
    inp: &mut BufReader<TcpStream>,
    log: &Log,
) -> Result<Received, String> {
    inp.get_ref()
        .set_read_timeout(Some(Duration::from_secs(10)))
        .map_err(|e| e.to_string())?;
    match down.read(inp) {
        Ok(r) => Ok(r),
        Err(PacketError::Closed { got }) => Err(format!(
            "the server closed the connection at +{} ms, after {got} \
             more bytes",
            log.ms()
        )),
        Err(x) => Err(x.to_string()),
    }
}

/// Chapter 6: the server's EXT_INFO (RFC 8308), printed.
fn ext_info(payload: &[u8]) -> Result<Vec<(String, Vec<u8>)>, String> {
    let Reply::ExtInfo(pairs) =
        Reply::decode(payload).map_err(|e| e.to_string())?
    else {
        return Err("expected EXT_INFO".into());
    };
    println!("   opened: type 7 (EXT_INFO), {} extensions", pairs.len());
    for (name, value) in &pairs {
        let text = String::from_utf8_lossy(value);
        if name == "server-sig-algs" {
            let n = text.split(',').count();
            println!("     {name}, {n} names:");
            for chunk in text.split(',').collect::<Vec<_>>().chunks(3) {
                println!("       {}", chunk.join(", "));
            }
        } else {
            println!("     {name} = {text}");
        }
    }
    Ok(pairs)
}

/// Chapter 6: reads Kavya's key file and prints its fields.
fn read_key_file(path: &str) -> Result<UserKey, String> {
    let text =
        std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
    let bytes = keyfile::unarmor(&text).map_err(|e| format!("{path}: {e}"))?;
    let f =
        keyfile::KeyFile::decode(&bytes).map_err(|e| format!("{path}: {e}"))?;
    println!("Kavya's key file {path} (openssh-key-v1):");
    println!(
        "  {} bytes of text, {} bytes inside the base64",
        text.len(),
        f.len
    );
    println!("  magic        \"openssh-key-v1\" and a NUL: 15 bytes");
    println!(
        "  cipher       {}, kdf {}, kdfoptions {} bytes",
        f.cipher,
        f.kdf,
        f.kdf_options.len()
    );
    let k = f.open().map_err(|e| format!("{path}: {e}"))?;
    println!(
        "  public key   {} bytes: {} {}",
        f.public.len(),
        hostkey::ED25519,
        k.public.fingerprint()
    );
    let pad: Vec<String> = (1..=k.padding).map(|i| i.to_string()).collect();
    println!(
        "  private part {} bytes: checkint {:08x} twice, {}, 32 + 64, \
         comment \"{}\", padding {}",
        f.private.len(),
        k.checkint,
        hostkey::ED25519,
        k.comment,
        if pad.is_empty() {
            "none".to_string()
        } else {
            pad.join(" ")
        }
    );
    println!();
    Ok(k)
}

/// Chapter 6: the sealed connection after SERVICE_ACCEPT, in one place.
struct Link<'a> {
    log: &'a Log,
    inp: &'a mut BufReader<TcpStream>,
    out: &'a mut TcpStream,
    rng: &'a mut Random,
    up: &'a mut Direction,
    down: &'a mut Direction,
}

impl Link<'_> {
    fn send(&mut self, payload: &[u8]) -> Result<(), String> {
        let s = self
            .up
            .send(self.out, payload, self.rng)
            .map_err(|e| e.to_string())?;
        self.log.sealed(true, &s.plain, &s.wire, s.seq);
        Ok(())
    }

    /// The box's answer to a login request; banners and EXT_INFO are
    /// printed and passed over.
    fn answer(&mut self) -> Result<Reply, String> {
        loop {
            let r = receive(self.down, self.inp, self.log)?;
            self.log.sealed(false, &r.plain(), &r.wire, r.seq);
            let reply =
                Reply::decode(&r.packet.payload).map_err(|e| e.to_string())?;
            match reply {
                Reply::Banner(text) => println!("   opened: banner {text:?}"),
                Reply::ExtInfo(_) => {
                    ext_info(&r.packet.payload)?;
                }
                other => return Ok(other),
            }
        }
    }
}

/// Chapter 6: RFC 4252. "none" first, to learn the methods; then the
/// key (signed over the session id) or the password.
fn login(
    opts: &Options,
    link: &mut Link,
    user: &str,
    secrets: &Secrets,
    ext: &[(String, Vec<u8>)],
) -> Result<(), String> {
    println!();
    println!(
        "Logging in as \"{user}\", for the service \"{}\" (RFC 4252):",
        userauth::SERVICE
    );
    let none = userauth::none(user);
    println!();
    println!(
        "Method \"none\": payload {} = 1 + (4 + {}) + (4 + 14) + (4 + 4)",
        none.len(),
        user.len()
    );
    link.send(&none)?;
    match link.answer()? {
        Reply::Failure { methods, partial } => println!(
            "   opened: the box takes {}; partial success {}",
            methods.join(", "),
            if partial { "yes" } else { "no" }
        ),
        Reply::Success => println!("   opened: logged in with no proof at all"),
        other => {
            return Err(format!("unexpected answer to \"none\": {other:?}"));
        }
    }

    let request = match (&opts.replay_request, secrets.user_key) {
        (Some(path), _) => {
            let text = std::fs::read_to_string(path)
                .map_err(|e| format!("{path}: {e}"))?;
            let bytes =
                unhex(text.trim()).map_err(|e| format!("{path}: {e}"))?;
            println!();
            println!(
                "Replaying {path}: a {}-byte request saved from another \
                 connection, sent unchanged",
                bytes.len()
            );
            bytes
        }
        (None, Some(key)) => publickey_request(user, key, secrets, ext),
        (None, None) if opts.password => password_request(user, link)?,
        (None, None) => {
            return Err("no --identity and no --password: nothing to \
                        prove who is calling"
                .into());
        }
    };
    if let Some(path) = &opts.save_request {
        let h: String = request.iter().map(|b| format!("{b:02x}")).collect();
        std::fs::write(path, h + "\n").map_err(|e| format!("{path}: {e}"))?;
    }
    link.send(&request)?;
    match link.answer()? {
        Reply::Success => {
            println!("   opened: type 52 (USERAUTH_SUCCESS)");
            println!();
            println!("Logged in as \"{user}\" at +{} ms.", link.log.ms());
        }
        Reply::Failure { methods, .. } => {
            return Err(format!(
                "the box said no (type 51); methods that can continue: {}",
                methods.join(", ")
            ));
        }
        other => return Err(format!("unexpected answer: {other:?}")),
    }

    // RFC 4253 11.1: hang up politely, reason 11, "by application".
    let mut w = Writer::new();
    w.byte(msg::DISCONNECT).uint32(11);
    w.string(b"logged in; conch has nothing to run yet")
        .string(b"");
    println!();
    link.send(&w.finish())?;
    println!();
    println!(
        "conch hangs up at +{} ms: the box knows who called, and conch \
         has no way yet to ask it for anything.",
        link.log.ms()
    );
    Ok(())
}

/// RFC 4252 7, with RFC 8308 3.1's list checked first.
fn publickey_request(
    user: &str,
    key: &UserKey,
    secrets: &Secrets,
    ext: &[(String, Vec<u8>)],
) -> Vec<u8> {
    println!();
    match userauth::server_sig_algs(ext) {
        Some(algs) if algs.iter().any(|a| a == hostkey::ED25519) => println!(
            "server-sig-algs names {}: the box can check Kavya's \
             signature",
            hostkey::ED25519
        ),
        Some(_) => println!(
            "server-sig-algs does not name {}; conch tries anyway \
             (RFC 8308 3.1 allows it)",
            hostkey::ED25519
        ),
        None => println!("no server-sig-algs from the box; conch tries anyway"),
    }
    let blob = key.public.blob();
    let signed = userauth::signed_data(secrets.session_id, user, &blob);
    println!(
        "What Kavya's key signs (RFC 4252 7): {} bytes = (4 + {}) \
         session id + {} of request",
        signed.len(),
        secrets.session_id.len(),
        signed.len() - 4 - secrets.session_id.len()
    );
    print_hex("  ", &signed[..36]);
    println!("  ...");
    let request = userauth::publickey(user, key, secrets.session_id);
    println!(
        "Method \"publickey\": payload {} = 1 + (4 + {}) + (4 + 14) + \
         (4 + 9) + 1 + (4 + 11) + (4 + 51) + (4 + 83)",
        request.len(),
        user.len()
    );
    request
}

/// RFC 4252 8: the password, read from standard input.
fn password_request(user: &str, link: &Link) -> Result<Vec<u8>, String> {
    eprint!(
        "{user}@{}'s password (the letters show as you type: a lab \
         password only): ",
        link.log.peer
    );
    let mut line = String::new();
    std::io::stdin()
        .read_line(&mut line)
        .map_err(|e| e.to_string())?;
    let password = line.trim_end_matches(['\n', '\r']);
    eprintln!();
    let request = userauth::password(user, password);
    println!();
    println!(
        "Method \"password\": payload {} = 1 + (4 + {}) + (4 + 14) + \
         (4 + 8) + 1 + (4 + {})",
        request.len(),
        user.len(),
        password.len()
    );
    println!(
        "   inside the seal, for the box to read: \"{password}\", {} bytes",
        password.len()
    );
    Ok(request)
}

fn unhex(s: &str) -> Result<Vec<u8>, String> {
    if !s.len().is_multiple_of(2) {
        return Err("an odd number of hex digits".into());
    }
    (0..s.len())
        .step_by(2)
        .map(|i| {
            u8::from_str_radix(&s[i..i + 2], 16).map_err(|e| e.to_string())
        })
        .collect()
}
