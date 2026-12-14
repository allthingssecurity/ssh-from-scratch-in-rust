//! `conch mitm`: Nikhil's man in the middle (chapter 4). It sits where
//! the tap sat, but passes nothing on unchanged after the version lines.
//! It runs two key exchanges of its own:
//!
//!   with the box,     Nikhil plays Kavya's laptop (conch's client side);
//!   with the laptop,  Nikhil plays the box, and signs H with his OWN
//!                     host key, the only one he has.
//!
//! Each side gets a correct key exchange and a correct signature. What
//! differs is whose key signed: only a client that knows the box's key
//! in advance can tell. Nikhil's program stops after the laptop's type
//! 21: this chapter's conch can do nothing with the bytes that follow.
//! A lab tool: it listens on 127.0.0.1 only, for one connection.

use crate::ed25519::SigningKey;
use crate::hostkey::{self, HostKey};
use crate::kex::{self, KAs};
use crate::kexinit::{self, KexInit};
use crate::packet::{self, Packet};
use crate::random::Random;
use crate::wire::{Reader, Writer, hex};
use crate::{msg, version, x25519};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::time::{Duration, Instant};

/// RFC 4253 7.3: the packet each side sends when it has accepted the
/// exchange; after it, that side seals everything with the new keys.
const TYPE_21: u8 = 21;

struct Side {
    inp: BufReader<TcpStream>,
    out: TcpStream,
    /// "K" or "L": who is at the other end.
    who: &'static str,
}

impl Side {
    fn new(s: TcpStream, who: &'static str) -> Result<Side, String> {
        let out = s.try_clone().map_err(|e| e.to_string())?;
        Ok(Side {
            inp: BufReader::new(s),
            out,
            who,
        })
    }

    fn send(&mut self, payload: &[u8], rng: &mut Random) -> Result<(), String> {
        let wire = packet::build(payload, rng).map_err(|e| e.to_string())?;
        self.out.write_all(&wire).map_err(|e| e.to_string())?;
        let t = msg::label(payload[0]);
        println!("  N -> {}  {t}, {} bytes", self.who, wire.len());
        Ok(())
    }

    fn recv(&mut self) -> Result<Packet, String> {
        let p = packet::read(&mut self.inp, 0)
            .map_err(|e| format!("from {}: {e}", self.who))?;
        let t = msg::label(p.msg_type());
        println!("  {} -> N  {t}, {} bytes", self.who, p.wire_len());
        Ok(p)
    }
}

/// What Nikhil holds after one key exchange.
struct Held {
    h: [u8; 32],
    keys: [Vec<u8>; 6],
}

pub fn run(listen_port: u16, target_port: u16) -> Result<(), String> {
    let mut rng = Random::from_env().map_err(|e| e.to_string())?;
    let mut seed = [0u8; 32];
    rng.fill(&mut seed).map_err(|e| e.to_string())?;
    let nikhil = SigningKey::from_seed(&seed);
    let nikhil_key = HostKey(nikhil.public());
    let local = |p: u16| SocketAddr::from(([127, 0, 0, 1], p));
    let l = TcpListener::bind(local(listen_port))
        .map_err(|e| format!("{}: {e}", local(listen_port)))?;
    let source = if rng.is_seeded() {
        "CONCH_SEED"
    } else {
        "the OS"
    };
    println!(
        "mitm: Nikhil's shop on {}, calling {} for each caller",
        local(listen_port),
        local(target_port)
    );
    println!(
        "mitm: Nikhil's own host key {} (from {source})",
        nikhil_key.fingerprint()
    );
    let (k_stream, k_addr) = l.accept().map_err(|e| e.to_string())?;
    let start = Instant::now();
    let l_stream = TcpStream::connect(local(target_port))
        .map_err(|e| format!("connect to {}: {e}", local(target_port)))?;
    println!("mitm: {k_addr} called; Nikhil calls the box himself");
    let mut k = Side::new(k_stream, "K")?;
    let mut lk = Side::new(l_stream, "L")?;

    // The version lines go through as they are, so each side sees the
    // other's.
    let (v_k, _) = version::read(&mut k.inp).map_err(|e| e.to_string())?;
    lk.out
        .write_all(format!("{v_k}\r\n").as_bytes())
        .map_err(|e| e.to_string())?;
    let (v_l, _) = version::read(&mut lk.inp).map_err(|e| e.to_string())?;
    k.out
        .write_all(format!("{v_l}\r\n").as_bytes())
        .map_err(|e| e.to_string())?;
    println!("  K -> N -> L  version line {v_k}");
    println!("  L -> N -> K  version line {v_l}");

    println!();
    println!("With the box, Nikhil plays Kavya's laptop:");
    let box_side = as_client(&mut lk, &v_k, &v_l, &mut rng)?;

    println!();
    println!("With Kavya's laptop, Nikhil plays the box:");
    let k_side = as_server(&mut k, &v_k, &v_l, &nikhil, &mut rng)?;

    println!();
    println!("Nikhil holds two key exchanges, one with each side:");
    println!("  H with the box     {} ...", hex(&box_side.h[..8]));
    println!("  H with the laptop  {} ...", hex(&k_side.h[..8]));
    for (i, (letter, job)) in kex::LETTERS.iter().enumerate().skip(2).take(2) {
        let (a, b) = (&box_side.keys[i][..8], &k_side.keys[i][..8]);
        println!("  key {} ({job})", *letter as char);
        println!("    with the box     {} ...", hex(a));
        println!("    with the laptop  {} ...", hex(b));
    }

    // Does the laptop go on? Its type 21 says it accepted the exchange,
    // Nikhil's key and signature included.
    println!();
    k.inp
        .get_ref()
        .set_read_timeout(Some(Duration::from_millis(3000)))
        .map_err(|e| e.to_string())?;
    match packet::read(&mut k.inp, 0) {
        Ok(p) if p.msg_type() == TYPE_21 => {
            println!(
                "  K -> N  type 21, {} bytes, at +{} ms: the laptop \
                 accepted Nikhil's key",
                p.wire_len(),
                start.elapsed().as_millis()
            );
            k.send(&[TYPE_21], &mut rng)?;
            let sealed = count_for(&mut k.inp, Duration::from_millis(1000));
            println!(
                "  K -> N  {sealed} more bytes, sealed with keys Nikhil \
                 made with the laptop"
            );
        }
        Ok(p) => {
            println!("  K -> N  {}: not type 21", msg::label(p.msg_type()))
        }
        Err(e) => println!(
            "  K hung up after Nikhil's reply, at +{} ms ({e}): \
             the laptop did not accept Nikhil's key",
            start.elapsed().as_millis()
        ),
    }
    println!("mitm: Nikhil hangs up both calls");
    Ok(())
}

/// Bytes that arrive within `wait`, counted, not read.
fn count_for(r: &mut BufReader<TcpStream>, wait: Duration) -> usize {
    let end = Instant::now() + wait;
    let mut n = r.buffer().len();
    r.consume(n);
    let mut buf = [0u8; 4096];
    while Instant::now() < end {
        match r.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(m) => n += m,
        }
    }
    n
}

/// The box's side: the client half of chapter 3's key exchange. Nikhil
/// checks the box's signature too; he has no reason to fool himself.
fn as_client(
    s: &mut Side,
    v_c: &str,
    v_s: &str,
    rng: &mut Random,
) -> Result<Held, String> {
    let p = s.recv()?;
    let i_s = p.payload;
    let theirs = KexInit::decode(&i_s).map_err(|e| e.to_string())?;
    let mut cookie = [0u8; 16];
    rng.fill(&mut cookie).map_err(|e| e.to_string())?;
    let ours = KexInit::conch(cookie).kex_only(kex::NAME);
    let i_c = ours.encode();
    s.send(&i_c, rng)?;
    kexinit::negotiate(&ours, &theirs).map_err(|e| e.to_string())?;
    let mut private = [0u8; x25519::LEN];
    rng.fill(&mut private).map_err(|e| e.to_string())?;
    let q_c = x25519::public_key(&private);
    s.send(&kex::init_payload(&q_c), rng)?;
    let reply =
        kex::Reply::decode(&s.recv()?.payload).map_err(|e| e.to_string())?;
    let x = x25519::shared_secret(&private, &reply.q_s)
        .map_err(|e| e.to_string())?;
    let k = kex::encode_k(&x, KAs::Mpint);
    let e = kex::Exchange {
        v_c,
        v_s,
        i_c: &i_c,
        i_s: &i_s,
        k_s: &reply.host_key,
        q_c: &q_c,
        q_s: &reply.q_s,
        k: &k,
    };
    let h = e.hash();
    let key = hostkey::verify_h(&reply.host_key, &h, &reply.signature)
        .map_err(|e| format!("the box's signature: {e}"))?;
    println!(
        "  the box's host key {}, its signature over H: good",
        key.fingerprint()
    );
    Ok(Held {
        h,
        keys: kex::keys(&k, &h, &h, kex::NEED),
    })
}

/// The laptop's side: the server half. The same exchange, the same
/// hash, and a signature over H made with Nikhil's key.
fn as_server(
    s: &mut Side,
    v_c: &str,
    v_s: &str,
    nikhil: &SigningKey,
    rng: &mut Random,
) -> Result<Held, String> {
    let mut cookie = [0u8; 16];
    rng.fill(&mut cookie).map_err(|e| e.to_string())?;
    let ours = KexInit::conch(cookie).kex_only(kex::NAME);
    let i_s = ours.encode();
    s.send(&i_s, rng)?;
    let i_c = s.recv()?.payload;
    let theirs = KexInit::decode(&i_c).map_err(|e| e.to_string())?;
    // The client's order decides (RFC 4253 7.1): the laptop's menu first.
    kexinit::negotiate(&theirs, &ours).map_err(|e| e.to_string())?;
    let p = s.recv()?;
    let q_c = init_from(&p.payload)?;
    let mut private = [0u8; x25519::LEN];
    rng.fill(&mut private).map_err(|e| e.to_string())?;
    let q_s = x25519::public_key(&private);
    let x = x25519::shared_secret(&private, &q_c).map_err(|e| e.to_string())?;
    let k = kex::encode_k(&x, KAs::Mpint);
    let k_s = HostKey(nikhil.public()).blob();
    let e = kex::Exchange {
        v_c,
        v_s,
        i_c: &i_c,
        i_s: &i_s,
        k_s: &k_s,
        q_c: &q_c,
        q_s: &q_s,
        k: &k,
    };
    let h = e.hash();
    let sig = hostkey::sign_h(nikhil, &h);
    let mut w = Writer::new();
    w.byte(msg::KEX_ECDH_REPLY)
        .string(&k_s)
        .string(&q_s)
        .string(&sig);
    s.send(&w.finish(), rng)?;
    println!("  (in that reply: Nikhil's host key, and his signature over H)");
    Ok(Held {
        h,
        keys: kex::keys(&k, &h, &h, kex::NEED),
    })
}

/// RFC 5656 4: byte 30, string Q_C (32 bytes for curve25519-sha256).
fn init_from(payload: &[u8]) -> Result<[u8; 32], String> {
    let mut r = Reader::new(payload);
    let t = r.byte("message type").map_err(|e| e.to_string())?;
    if t != msg::KEX_ECDH_INIT {
        return Err(format!("expected type 30, got {}", msg::label(t)));
    }
    let q = r.string("Q_C").map_err(|e| e.to_string())?;
    r.end("KEX_ECDH_INIT").map_err(|e| e.to_string())?;
    q.try_into().map_err(|_| "Q_C is not 32 bytes".to_string())
}
