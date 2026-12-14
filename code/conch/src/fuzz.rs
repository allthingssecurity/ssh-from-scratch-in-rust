//! Chapter 15: `conch fuzz`, a small mutation fuzzer for every function
//! in conch that reads bytes from the other end of the connection.
//!
//! ```text
//! seeds      well-formed packets and messages, made by conch's own
//!            encoders (a KEXINIT, a reply, channel messages, SFTP
//!            packets, agent requests, a certificate, a key file, ...)
//! a case     one seed, changed 1 to 4 times (a bit flipped, a byte or a
//!            uint32 set to an edge value, bytes cut, added or copied),
//!            then handed to its parser
//! a crash    a panic; parsers must return an error instead (WRITERS:
//!            "Never panic on input"). Each is counted by its message.
//! ```
//!
//! Deterministic: the same seed and count give the same cases, on any
//! machine. No fuzzing crate: the changes come from a 64-bit counter
//! (splitmix64), and std::panic::catch_unwind catches the crashes.
//!
//! Learning code: not audited, never for real secrets.

use crate::aesgcm::AesGcm;
use crate::cert::{self, Cert};
use crate::chachapoly::ChaChaPoly;
use crate::ed25519::SigningKey;
use crate::hostkey::HostKey;
use crate::kexinit::KexInit;
use crate::msg;
use crate::transport::{Direction, Seal};
use crate::wire::Writer;
use crate::{agent, channel, forward, keyfile, packet, pty, sftp};
use crate::{authorized, base64, known_hosts, rekey, socks, version};
use std::collections::BTreeMap;
use std::panic;

/// splitmix64: a counter turned into well-mixed 64-bit numbers.
pub struct Mix(u64);

impl Mix {
    pub fn new(seed: u64) -> Mix {
        Mix(seed)
    }

    pub fn number(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    /// A number from 0 to n - 1.
    pub fn below(&mut self, n: usize) -> usize {
        (self.number() % n.max(1) as u64) as usize
    }
}

/// The values parsers most often get wrong: zero, one, the edges of a
/// byte and of a uint32.
const EDGE8: [u8; 6] = [0, 1, 0x7f, 0x80, 0xfe, 0xff];
const EDGE32: [u32; 8] = [
    0,
    1,
    4,
    0x7fff_ffff,
    0x8000_0000,
    0xffff_fffe,
    0xffff_ffff,
    35000,
];

/// One change to the bytes.
pub fn mutate(b: &mut Vec<u8>, m: &mut Mix) {
    let at = |m: &mut Mix, b: &Vec<u8>| m.below(b.len().max(1));
    match m.below(7) {
        0 if !b.is_empty() => {
            let i = at(m, b);
            b[i] ^= 1 << m.below(8);
        }
        1 if !b.is_empty() => {
            let i = at(m, b);
            b[i] = EDGE8[m.below(EDGE8.len())];
        }
        2 if b.len() >= 4 => {
            // a length or a count: a uint32 at any place
            let i = m.below(b.len() - 3);
            let v = EDGE32[m.below(EDGE32.len())];
            b[i..i + 4].copy_from_slice(&v.to_be_bytes());
        }
        3 => {
            let n = m.below(b.len() + 1);
            b.truncate(n);
        }
        4 => {
            let i = m.below(b.len() + 1);
            let n = 1 + m.below(16);
            let fill: Vec<u8> = (0..n).map(|_| m.number() as u8).collect();
            b.splice(i..i, fill);
        }
        5 if !b.is_empty() => {
            let i = at(m, b);
            let n = (1 + m.below(16)).min(b.len() - i);
            b.drain(i..i + n);
        }
        _ if !b.is_empty() => {
            // copy a piece of itself somewhere else
            let i = at(m, b);
            let n = (1 + m.below(32)).min(b.len() - i);
            let piece = b[i..i + n].to_vec();
            let j = m.below(b.len() + 1);
            b.splice(j..j, piece);
        }
        _ => b.push(m.number() as u8),
    }
}

/// A parser under test: its name, its seeds, and how to feed it.
pub struct Target {
    pub name: &'static str,
    pub seeds: Vec<Vec<u8>>,
    pub run: fn(&[u8]),
}

fn s(w: &mut Writer, b: &[u8]) {
    w.string(b);
}

/// conch's own encoders make the seeds; every parser that reads the
/// other end's bytes is a target.
pub fn targets() -> Vec<Target> {
    let key = SigningKey::from_seed(&[7; 32]);
    let host = HostKey(key.public());
    let blob = host.blob();
    let sig = crate::hostkey::sign_h(&key, b"H");
    let kexinit = KexInit::conch_client([3; 16]).encode();
    let mut w = Writer::new();
    w.byte(msg::KEX_ECDH_REPLY);
    s(&mut w, &blob);
    s(&mut w, &[9; 32]);
    s(&mut w, &sig);
    let reply = w.finish();
    let mut cert = Cert::new(host, cert::USER, "kavya", vec![1; 32]);
    cert.principals = vec!["kavya".into(), "lakhan".into()];
    cert.critical = vec![("force-command".into(), cert::wrap_string("ls"))];
    cert.extensions = vec![("permit-pty".into(), Vec::new())];
    let cert = cert.sign(&key).blob();
    let mut w = Writer::new();
    w.byte(msg::USERAUTH_FAILURE)
        .name_list(&["publickey", "password"]);
    w.boolean(false);
    let failure = w.finish();
    let mut w = Writer::new();
    w.byte(msg::EXT_INFO).uint32(1);
    s(&mut w, b"server-sig-algs");
    s(&mut w, b"ssh-ed25519,rsa-sha2-512");
    let ext = w.finish();
    let mut w = Writer::new();
    w.byte(60);
    s(&mut w, b"ssh-ed25519");
    s(&mut w, &blob);
    let pk_ok = w.finish();
    let mut w = Writer::new();
    w.byte(msg::CHANNEL_REQUEST).uint32(0);
    s(&mut w, b"exit-status");
    w.boolean(false).uint32(1);
    let exit = w.finish();
    let mut w = Writer::new();
    w.byte(msg::CHANNEL_REQUEST).uint32(0);
    s(&mut w, b"exit-signal");
    w.boolean(false);
    s(&mut w, b"INT");
    w.boolean(false);
    s(&mut w, b"");
    s(&mut w, b"");
    let signal = w.finish();
    let modes = pty::encode_modes(&[(53, 1), (128, 38400)]);
    let mut attrs = Writer::new();
    sftp::Attrs {
        size: Some(1832),
        uid_gid: Some((501, 20)),
        permissions: Some(0o100644),
        atime_mtime: Some((1, 2)),
    }
    .encode(&mut attrs);
    let attrs = attrs.finish();
    let name_entry = sftp::Entry {
        name: "ledger.csv".into(),
        long: "-rw-r--r-- 1 lakhan ledger.csv".into(),
        attrs: sftp::Attrs {
            size: Some(1832),
            ..Default::default()
        },
    };
    let mut sftp_attrs = vec![105, 0, 0, 0, 7];
    sftp_attrs.extend_from_slice(&attrs);
    let file = keyfile::encode(&[7; 32], "kavya@head-office", 0x1234_5678);
    let file = keyfile::unarmor(&file).expect("conch's own key file");

    vec![
        Target {
            name: "binary packet (packet.rs)",
            seeds: vec![
                packet::frame(&kexinit, &[0; 9]),
                packet::frame(&[msg::NEWKEYS], &[0; 10]),
                packet::frame(&reply, &[0; 4]),
            ],
            run: |b| {
                let _ = packet::parse(b, 0);
                let _ = packet::read(&mut &b[..], 0);
            },
        },
        Target {
            name: "sealed packet, chacha20-poly1305 (transport.rs)",
            seeds: vec![
                packet::frame(&[msg::NEWKEYS], &[0; 10]),
                packet::frame(&channel::data(0, b"Ramkali,387.63"), &[0; 9]),
            ],
            // the seal is made after the change: the tag is good, so the
            // checks after it are what is tested
            run: |b| {
                let c = ChaChaPoly::new(&[5; 64]);
                let sealed = if b.len() >= 4 {
                    c.seal(9, b)
                } else {
                    b.to_vec()
                };
                let mut d = Direction::new(9);
                d.start(Seal::ChaCha(ChaChaPoly::new(&[5; 64])));
                let _ = d.read(&mut &sealed[..]);
            },
        },
        Target {
            name: "sealed packet, aes256-gcm (transport.rs)",
            seeds: vec![
                packet::frame(&[msg::NEWKEYS], &[0; 10]),
                packet::frame(&channel::data(0, b"Ramkali,387.63"), &[0; 9]),
            ],
            run: |b| {
                let mut g = AesGcm::new(&[5; 32], &[6; 12]);
                let sealed = if b.len() >= 4 { g.seal(b) } else { b.to_vec() };
                let mut d = Direction::new(9);
                d.start(Seal::Gcm(Box::new(AesGcm::new(&[5; 32], &[6; 12]))));
                let _ = d.read(&mut &sealed[..]);
            },
        },
        Target {
            name: "KEXINIT (kexinit.rs)",
            seeds: vec![kexinit],
            run: |b| {
                let _ = KexInit::decode(b);
            },
        },
        Target {
            name: "KEX_ECDH_REPLY (kex.rs)",
            seeds: vec![reply],
            run: |b| {
                let _ = crate::kex::Reply::decode(b);
            },
        },
        Target {
            name: "host key and signature (hostkey.rs)",
            seeds: vec![blob.clone(), sig.clone()],
            run: |b| {
                let _ = HostKey::from_blob(b);
                let _ = crate::hostkey::signature_from_blob(b);
                let _ = crate::hostkey::verify_h(b, b"H", b);
            },
        },
        Target {
            name: "login replies (userauth.rs)",
            seeds: vec![failure, ext, pk_ok, vec![msg::USERAUTH_SUCCESS]],
            run: |b| {
                let _ = crate::userauth::Reply::decode(b);
            },
        },
        Target {
            name: "channel messages (channel.rs, forward.rs)",
            seeds: vec![
                channel::open("session", 0, 2097152, 32768),
                channel::data(0, b"Ramkali,387.63\n"),
                channel::window_adjust(0, 65536),
                channel::exec(0, "cat ledger.csv"),
                exit,
                signal,
                forward::direct_tcpip(
                    0,
                    2097152,
                    32768,
                    &forward::HostPort::new("127.0.0.1", 8080),
                    &forward::HostPort::new("127.0.0.1", 50000),
                ),
                forward::tcpip_forward(
                    "tcpip-forward",
                    &forward::HostPort::new("127.0.0.1", 2290),
                ),
            ],
            run: |b| {
                if let Ok(Some(m)) = channel::Message::decode(b) {
                    let _ = m.ours();
                    if let channel::Message::Request { rest, .. } = &m {
                        let _ = channel::exit_status(rest);
                        let _ = channel::exit_signal(rest);
                    }
                }
                let _ = forward::Open::decode(b);
                let _ = forward::decode_forward_request(b);
            },
        },
        Target {
            name: "terminal modes (pty.rs)",
            seeds: vec![modes],
            run: |b| {
                let _ = pty::decode_modes(b);
            },
        },
        Target {
            name: "SFTP packets (sftp.rs)",
            seeds: vec![
                sftp::frame(2, &[0, 0, 0, 3]),
                sftp::Status::encode(7, 2, "No such file"),
                sftp::encode_names(8, &[name_entry]),
                sftp::frame(105, &sftp_attrs[1..]),
                sftp::request(103, 9, |w| {
                    w.string(b"ledger-of-the-day");
                }),
            ],
            run: |b| {
                let mut st = sftp::Stream::new();
                st.push(b);
                while let Ok(Some(p)) = st.packet() {
                    let _ = p.id();
                    let _ = sftp::Status::decode(&p);
                    let _ = sftp::decode_names(&p);
                    let _ = sftp::describe(&p);
                }
            },
        },
        Target {
            name: "agent messages (agent.rs)",
            seeds: vec![
                vec![11],
                agent::sign_request(&blob, b"session id and request", 0),
                agent::add_ed25519(&[7; 32], "kavya"),
            ],
            run: |b| {
                let _ = agent::Request::decode(b);
            },
        },
        Target {
            name: "SFTP requests at the box (sftp_server.rs)",
            seeds: vec![
                sftp::frame(1, &[0, 0, 0, 3]),
                sftp::request(16, 1, |w| {
                    w.string(b"/");
                }),
                sftp::request(3, 2, |w| {
                    w.string(b"/ledger.csv").uint32(1);
                    w.bytes(&[0, 0, 0, 0]);
                }),
                sftp::request(5, 3, |w| {
                    w.string(&[0, 0, 0, 0]).uint64(0).uint32(32768);
                }),
                sftp::request(11, 4, |w| {
                    w.string(b"/");
                }),
                sftp::request(17, 5, |w| {
                    w.string(b"/ledger.csv");
                }),
            ],
            run: |b| {
                // one folder of its own, with the day's ledger in it
                let root = std::env::temp_dir()
                    .join(format!("conch-fuzz-{}", std::process::id()));
                let _ = std::fs::create_dir_all(&root);
                let _ = std::fs::write(
                    root.join("ledger.csv"),
                    b"Ramkali,387.63\n",
                );
                let Ok(mut srv) = crate::sftp_server::Server::new(
                    root.to_str().unwrap_or(""),
                ) else {
                    return;
                };
                let mut st = sftp::Stream::new();
                st.push(b);
                while let Ok(Some(p)) = st.packet() {
                    let _ = srv.answer(&p);
                }
            },
        },
        Target {
            name: "global requests (rekey.rs)",
            seeds: vec![{
                let mut w = Writer::new();
                w.byte(msg::GLOBAL_REQUEST);
                s(&mut w, rekey::KEEPALIVE.as_bytes());
                w.boolean(true);
                w.finish()
            }],
            run: |b| {
                let _ = rekey::request_name(b);
                let _ = rekey::wants_reply(b);
            },
        },
        Target {
            name: "version lines (version.rs)",
            seeds: vec![
                b"SSH-2.0-OpenSSH_10.5\r\n".to_vec(),
                b"SSH-2.0-OpenSSH_10.2p1 Ubuntu-2ubuntu3.5\r\n".to_vec(),
            ],
            run: |b| {
                let _ = version::read(&mut &b[..]);
            },
        },
        Target {
            name: "SOCKS5 greeting and request (socks.rs)",
            seeds: vec![
                vec![5, 1, 0],
                vec![
                    5, 1, 0, 3, 9, b'l', b'o', b'c', b'a', b'l', b'h', b'o',
                    b's', b't', 0x1f, 0x90,
                ],
            ],
            run: |b| {
                let _ = socks::pick_method(b);
                let _ = socks::parse_request(b);
            },
        },
        Target {
            name: "known_hosts, authorized_keys, base64, key file text",
            seeds: vec![
                format!(
                    "[127.0.0.1]:2222 {}\n@cert-authority *.coop.example {}\n",
                    known_hosts::line_for("x", &host)
                        .split_once(' ')
                        .map_or("", |p| p.1),
                    known_hosts::line_for("x", &host)
                        .split_once(' ')
                        .map_or("", |p| p.1),
                )
                .into_bytes(),
                format!(
                    "restrict,port-forwarding,permitopen=\"127.0.0.1:80\" {}\n",
                    known_hosts::line_for("x", &host)
                        .split_once(' ')
                        .map_or("", |p| p.1),
                )
                .into_bytes(),
                keyfile::encode(&[7; 32], "kavya", 1).into_bytes(),
            ],
            run: |b| {
                let t = String::from_utf8_lossy(b);
                let (lines, _) = known_hosts::parse(&t);
                let _ = known_hosts::authorities(&t, "sanwer.coop.example");
                let _ = known_hosts::check(
                    &lines,
                    "[127.0.0.1]:2222",
                    &HostKey([1; 32]),
                );
                let _ = authorized::parse(&t);
                let _ = base64::decode(&t);
                let _ = keyfile::unarmor(&t);
            },
        },
        Target {
            name: "certificates (cert.rs)",
            seeds: vec![cert],
            run: |b| {
                if let Ok(c) = Cert::decode(b) {
                    let _ = c.verify();
                    let _ = cert::show("fuzz", &c);
                }
            },
        },
        Target {
            name: "key files (keyfile.rs)",
            seeds: vec![file],
            run: |b| {
                if let Ok(f) = keyfile::KeyFile::decode(b) {
                    let _ = f.open();
                }
            },
        },
    ]
}

/// Dhruv's parser: "it just reads the length and takes that many
/// bytes". It trusts packet_length and padding_length, as chapter 2's
/// rules say never to.
pub fn dhruv_payload(b: &[u8]) -> Vec<u8> {
    let len = u32::from_be_bytes([b[0], b[1], b[2], b[3]]) as usize;
    let pad = b[4] as usize;
    b[5..4 + len - pad].to_vec()
}

/// Dhruv's parser as a target, for `conch fuzz --dhruv`.
pub fn dhruv() -> Target {
    Target {
        name: "Dhruv's parser (fuzz.rs)",
        seeds: vec![
            packet::frame(&KexInit::conch_client([3; 16]).encode(), &[0; 9]),
            packet::frame(&[msg::NEWKEYS], &[0; 10]),
        ],
        run: |b| {
            let _ = dhruv_payload(b);
        },
    }
}

/// One place that crashed: how often, the first message, the first
/// input that did it.
pub struct Crash {
    pub count: u64,
    pub first: String,
    pub input: Vec<u8>,
}

/// The result of a run: cases per target, and crashes by the target and
/// the line of code that panicked.
pub struct Report {
    pub cases: BTreeMap<&'static str, u64>,
    pub crashes: BTreeMap<String, Crash>,
}

/// Runs `n` cases, round robin over the targets, from `seed`.
pub fn run(n: u64, seed: u64) -> Report {
    run_on(&targets(), n, seed)
}

/// The same, on any list of targets.
pub fn run_on(targets: &[Target], n: u64, seed: u64) -> Report {
    let mut m = Mix::new(seed);
    let mut rep = Report {
        cases: BTreeMap::new(),
        crashes: BTreeMap::new(),
    };
    // a crash is counted, not printed: keep the panic hook quiet
    let hook = panic::take_hook();
    let last = std::sync::Arc::new(std::sync::Mutex::new((
        String::new(),
        String::new(),
    )));
    let seen = last.clone();
    panic::set_hook(Box::new(move |info| {
        let at = info
            .location()
            .map(|l| format!("{}:{}", l.file(), l.line()))
            .unwrap_or_default();
        let what = match info.payload().downcast_ref::<&str>() {
            Some(s) => s.to_string(),
            None => info
                .payload()
                .downcast_ref::<String>()
                .cloned()
                .unwrap_or_default(),
        };
        *seen.lock().unwrap_or_else(|p| p.into_inner()) = (at, what);
    }));
    for i in 0..n {
        let t = &targets[i as usize % targets.len()];
        let mut b = t.seeds[m.below(t.seeds.len())].clone();
        for _ in 0..1 + m.below(4) {
            mutate(&mut b, &mut m);
        }
        *rep.cases.entry(t.name).or_insert(0) += 1;
        let run = t.run;
        let input = b.clone();
        if panic::catch_unwind(move || run(&input)).is_err() {
            let (at, what) =
                last.lock().unwrap_or_else(|p| p.into_inner()).clone();
            let key = format!("{}, {at}", t.name);
            let e = rep.crashes.entry(key).or_insert(Crash {
                count: 0,
                first: what,
                input: b,
            });
            e.count += 1;
        }
    }
    panic::set_hook(hook);
    let jail =
        std::env::temp_dir().join(format!("conch-fuzz-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(jail);
    rep
}

#[cfg(test)]
mod tests {
    use super::*;

    // The same seed gives the same changes (on any machine).
    #[test]
    fn fuzz_is_repeatable() {
        let mut a = Mix::new(20261214);
        let mut b = Mix::new(20261214);
        let mut x = b"Ramkali,387.63".to_vec();
        let mut y = x.clone();
        for _ in 0..50 {
            mutate(&mut x, &mut a);
            mutate(&mut y, &mut b);
        }
        assert_eq!(x, y);
    }

    // Every seed parses cleanly before it is changed.
    #[test]
    fn fuzz_seeds_are_good() {
        for t in targets() {
            for s in &t.seeds {
                let run = t.run;
                let s = s.clone();
                assert!(
                    panic::catch_unwind(move || run(&s)).is_ok(),
                    "{}",
                    t.name
                );
            }
        }
    }

    // The fuzzer finds the planted bug in Dhruv's parser.
    #[test]
    fn fuzz_finds_dhruv() {
        let r = run_on(&[dhruv()], 2_000, 1);
        assert!(!r.crashes.is_empty());
    }

    // A short run finds nothing: every crash found has been fixed.
    #[test]
    fn fuzz_short_run() {
        let r = run(26_000, 1);
        assert!(r.crashes.is_empty(), "{:?}", r.crashes.keys());
    }
}
