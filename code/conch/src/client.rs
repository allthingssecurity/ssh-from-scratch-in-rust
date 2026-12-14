//! `conch client`: Kavya's side. In chapter 2 it trades version lines,
//! reads the server's KEXINIT and prints its menus, sends conch's own,
//! and prints the names both sides agree on. Chapter 3 adds the key
//! exchange: conch sends its public key, reads the server's reply, and
//! works out the shared secret, the exchange hash H, the session id and
//! the six keys. Chapter 4 checks the server's signature over H and
//! looks its key up in known_hosts; conch refuses a key it was not told
//! about, before it works out a single key.

use crate::hostkey::{self, HostKey};
use crate::kex::{self, KAs};
use crate::kexinit::{self, KexInit};
use crate::packet::{self, PacketError};
use crate::random::Random;
use crate::wire::hex;
use crate::{known_hosts, msg, version, x25519};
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
    /// How K goes into the hashes: an mpint (RFC 8731), or Dhruv's
    /// plain string.
    pub k_as: KAs,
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

    // The server's KEXINIT: the first packet. No MAC yet (0 bytes).
    let p = packet::read(&mut inp, 0).map_err(|e| e.to_string())?;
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
    let ours = KexInit::conch(cookie);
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
    let agreed_kex = matches!(&agreed, Ok(a) if a.kex == kexinit::CONCH_KEX);
    if opts.no_padding || !agreed_kex {
        return listen(opts, &log, &mut inp);
    }

    // Chapter 3: the key exchange. conch's private key for this one
    // exchange: 32 random bytes (from CONCH_SEED in the book's runs).
    let mut private = [0u8; x25519::LEN];
    rng.fill(&mut private).map_err(|e| e.to_string())?;
    let q_c = x25519::public_key(&private);
    let init = kex::init_payload(&q_c);
    let wire = packet::build(&init, &mut rng).map_err(|e| e.to_string())?;
    out.write_all(&wire).map_err(|e| e.to_string())?;
    println!();
    let detail = format!(
        " (length {}, padding {}, payload {}, MAC 0)",
        wire.len() - 4,
        wire[4],
        init.len()
    );
    log.line(true, &msg::label(msg::KEX_ECDH_INIT), wire.len(), &detail);
    if opts.show_secrets {
        print_hex("   conch's private key (TEST) ", &private);
    }
    print_hex("   Q_C, conch's public key    ", &q_c);

    let p = packet::read(&mut inp, 0).map_err(|e| e.to_string())?;
    log.line(false, &msg::label(p.msg_type()), p.wire_len(), &sizes(&p));
    let reply = kex::Reply::decode(&p.payload).map_err(|e| e.to_string())?;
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
    println!("  Q_S, public key {} bytes", reply.q_s.len());
    print_hex("                  ", &reply.q_s);
    let n = (reply.signature.len(), sig.len());
    println!("  signature       {} bytes: {sig_name}, then {}", n.0, n.1);
    print_hex("                  ", &sig);
    println!("  (checked below, once H is known)");

    // The shared secret, and how it goes into the hashes.
    let x = x25519::shared_secret(&private, &reply.q_s)
        .map_err(|e| e.to_string())?;
    let k = kex::encode_k(&x, opts.k_as);
    let how = match opts.k_as {
        KAs::Mpint => "an mpint (RFC 8731)",
        KAs::String => "a string (Dhruv's way)",
    };
    println!();
    println!("The shared secret, worked out on Kavya's side alone:");
    if opts.show_secrets {
        print_hex("  X25519(private key, Q_S) (TEST) ", &x);
        println!("  K as {how}, {} bytes:", k.len());
        print_hex("    ", &k);
    } else {
        println!(
            "  X25519(private key, Q_S)  32 bytes, first byte {:02x}",
            x[0]
        );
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
         (4 + {}) + (4 + {}) + (4 + {}) + (4 + {}) + (4 + {}) + (4 + 32) \
         + (4 + 32) + {}",
        hashed.len(),
        v_c.len(),
        theirs.len(),
        e.i_c.len(),
        e.i_s.len(),
        reply.host_key.len(),
        k.len()
    );
    print_hex("  H           ", &h);
    println!("  session id  = H, kept for the whole connection");

    // Chapter 4: whose voice? The signature over H, then known_hosts.
    // A key conch was not told about ends the call here, before any
    // of the six keys is made.
    println!();
    check_voice(opts, &reply, &h, &log.peer)?;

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
        put("V_C", v_c.as_bytes());
        put("V_S", theirs.as_bytes());
        put("I_C", e.i_c);
        put("I_S", e.i_s);
        put("PRIVATE_C", &private);
        put("Q_C", &q_c);
        put("REPLY", &p.payload);
        put("Q_S", &reply.q_s);
        put("X", &x);
        put("K", &k);
        put("HASHED", &hashed);
        put("H", &h);
        for (i, (letter, _)) in kex::LETTERS.iter().enumerate() {
            put(&(*letter as char).to_string(), &keys[i]);
        }
        std::fs::write(path, t).map_err(|e| format!("{path}: {e}"))?;
    }

    println!();
    println!(
        "conch hangs up at +{} ms: the box is the one Kavya checked, \
         and nothing is sealed yet.",
        log.ms()
    );
    Ok(())
}

/// RFC 4253 8, step 3: the signature over H must be good, and the key
/// that made it must be the key known for this host.
fn check_voice(
    opts: &Options,
    reply: &kex::Reply,
    h: &[u8],
    peer: &str,
) -> Result<HostKey, String> {
    println!("The server's signature over H (RFC 8709, RFC 8032 5.1.7):");
    let key = hostkey::verify_h(&reply.host_key, h, &reply.signature)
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
