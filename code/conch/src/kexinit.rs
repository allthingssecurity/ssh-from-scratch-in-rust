//! Chapter 2: KEXINIT, each side's menu (RFC 4253, section 7.1).
//!
//! Both sides send one as their first packet, without waiting for the
//! other's. Each holds a 16-byte random cookie and ten name-lists, in
//! order of preference; for each list, the two sides agree on the first
//! name in the client's list that the server's list also has.

use crate::msg::KEXINIT;
use crate::wire::{Reader, WireError, Writer};
use std::fmt;

/// The ten menus, in the order they sit in the message.
pub const MENUS: [&str; 10] = [
    "key exchange",
    "host key",
    "cipher, client to server",
    "cipher, server to client",
    "MAC, client to server",
    "MAC, server to client",
    "compression, client to server",
    "compression, server to client",
    "language, client to server",
    "language, server to client",
];

/// conch's own menu: the names for each job, and nothing it cannot do.
/// Chapter 14 puts the hybrid post-quantum key exchange (pqkex.rs) in
/// front of chapter 3's curve25519-sha256.
pub const CONCH_KEX: [&str; 2] = ["mlkem768x25519-sha256", "curve25519-sha256"];
pub const CONCH_HOST_KEY: &str = "ssh-ed25519";
pub const CONCH_CIPHER: &str = "chacha20-poly1305@openssh.com";
pub const CONCH_COMPRESSION: &str = "none";
/// RFC 8308 2.1 (chapter 6): not a method but a sign, "send me your
/// EXT_INFO". It goes in the key exchange list of the first KEXINIT;
/// the server's sign is "ext-info-s", so the two never match.
pub const EXT_INFO_C: &str = "ext-info-c";

/// Ciphers that check their own packets, so no MAC is chosen for them.
/// OpenSSH's PROTOCOL.chacha20poly1305 (tag V_9_9): the MAC lists are
/// ignored when this cipher is chosen. Chapter 15: the same for AES-GCM
/// (OpenSSH's PROTOCOL 1.6, not RFC 5647 5.1).
const CHECKS_ITS_OWN: &[&str] = &[CONCH_CIPHER, "aes256-gcm@openssh.com"];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KexInit {
    pub cookie: [u8; 16],
    /// The ten name-lists, in the order of `MENUS`.
    pub menus: [Vec<String>; 10],
    pub first_kex_packet_follows: bool,
    /// RFC 4253 7.1: "uint32 0 (reserved for future extension)".
    pub reserved: u32,
}

impl KexInit {
    /// conch's KEXINIT. The cookie is 16 fresh random bytes.
    pub fn conch(cookie: [u8; 16]) -> Self {
        let one = |s: &str| vec![s.to_string()];
        KexInit {
            cookie,
            menus: [
                CONCH_KEX.iter().map(|s| s.to_string()).collect(),
                one(CONCH_HOST_KEY),
                one(CONCH_CIPHER),
                one(CONCH_CIPHER),
                vec![], // the cipher checks its own packets
                vec![],
                one(CONCH_COMPRESSION),
                one(CONCH_COMPRESSION),
                vec![],
                vec![],
            ],
            first_kex_packet_follows: false,
            reserved: 0,
        }
    }

    /// Chapter 6: the client's KEXINIT also asks for the server's
    /// EXT_INFO, so its key exchange list is 11 bytes longer.
    pub fn conch_client(cookie: [u8; 16]) -> Self {
        let mut k = KexInit::conch(cookie);
        k.menus[0].push(EXT_INFO_C.to_string());
        k
    }

    /// Chapter 14: offer one key exchange only (`--kex NAME`), keeping
    /// "ext-info-c" if it was there.
    pub fn kex_only(mut self, name: &str) -> Self {
        self.menus[0].retain(|n| n == EXT_INFO_C);
        self.menus[0].insert(0, name.to_string());
        self
    }

    /// The payload: byte 20, the cookie, ten name-lists, a boolean and
    /// a uint32.
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.byte(KEXINIT).bytes(&self.cookie);
        for list in &self.menus {
            let names: Vec<&str> = list.iter().map(String::as_str).collect();
            w.name_list(&names);
        }
        w.boolean(self.first_kex_packet_follows);
        w.uint32(self.reserved);
        w.finish()
    }

    pub fn decode(payload: &[u8]) -> Result<Self, WireError> {
        let mut r = Reader::new(payload);
        let t = r.byte("message type")?;
        if t != KEXINIT {
            return Err(WireError {
                at: 0,
                what: format!("type {t}, not {KEXINIT} (KEXINIT)"),
            });
        }
        let mut cookie = [0u8; 16];
        cookie.copy_from_slice(r.take(16, "cookie")?);
        let mut menus: [Vec<String>; 10] = Default::default();
        for (i, menu) in menus.iter_mut().enumerate() {
            *menu = r.name_list(MENUS[i])?;
        }
        let first_kex_packet_follows = r.boolean("first_kex_packet_follows")?;
        let reserved = r.uint32("reserved")?;
        r.end("KEXINIT")?;
        Ok(KexInit {
            cookie,
            menus,
            first_kex_packet_follows,
            reserved,
        })
    }
}

/// The names both sides agreed on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Agreed {
    pub kex: String,
    pub host_key: String,
    pub cipher: [String; 2],
    /// `None`: the cipher checks its own packets.
    pub mac: [Option<String>; 2],
    pub compression: [String; 2],
}

/// No name in common on one menu.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NoMatch {
    pub menu: &'static str,
    pub client: Vec<String>,
}

impl fmt::Display for NoMatch {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(
            f,
            "no {} in common (the client offered {})",
            self.menu,
            self.client.join(",")
        )
    }
}

/// RFC 4253 7.1: "the first algorithm on the client's name-list that
/// is also on the server's name-list".
pub fn first_match(client: &[String], server: &[String]) -> Option<String> {
    client.iter().find(|c| server.contains(c)).cloned()
}

pub fn negotiate(
    client: &KexInit,
    server: &KexInit,
) -> Result<Agreed, NoMatch> {
    let pick = |i: usize| {
        first_match(&client.menus[i], &server.menus[i]).ok_or(NoMatch {
            menu: MENUS[i],
            client: client.menus[i].clone(),
        })
    };
    let kex = pick(0)?;
    let host_key = pick(1)?;
    let cipher = [pick(2)?, pick(3)?];
    let mut mac = [None, None];
    for d in 0..2 {
        if !CHECKS_ITS_OWN.contains(&cipher[d].as_str()) {
            mac[d] = Some(pick(4 + d)?);
        }
    }
    Ok(Agreed {
        kex,
        host_key,
        cipher,
        mac,
        compression: [pick(6)?, pick(7)?],
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn list(s: &str) -> Vec<String> {
        s.split(',').map(str::to_string).collect()
    }

    // The lab sshd's menus, research/lab-probe.md 2.3 (OpenSSH 10.5).
    fn openssh_server() -> KexInit {
        let mut k = KexInit::conch([0; 16]);
        k.menus = [
            list(
                "mlkem768x25519-sha256,sntrup761x25519-sha512,\
                 sntrup761x25519-sha512@openssh.com,curve25519-sha256,\
                 curve25519-sha256@libssh.org,ecdh-sha2-nistp256,\
                 ecdh-sha2-nistp384,ecdh-sha2-nistp521,ext-info-s,\
                 kex-strict-s-v00@openssh.com",
            ),
            list("ssh-ed25519,rsa-sha2-512,rsa-sha2-256,ecdsa-sha2-nistp256"),
            list(CIPHERS),
            list(CIPHERS),
            list(MACS),
            list(MACS),
            list("none,zlib@openssh.com"),
            list("none,zlib@openssh.com"),
            vec![],
            vec![],
        ];
        k
    }
    const CIPHERS: &str = "chacha20-poly1305@openssh.com,\
        aes128-gcm@openssh.com,aes256-gcm@openssh.com,aes128-ctr,\
        aes192-ctr,aes256-ctr";
    const MACS: &str = "umac-64-etm@openssh.com,umac-128-etm@openssh.com,\
        hmac-sha2-256-etm@openssh.com,hmac-sha2-512-etm@openssh.com,\
        hmac-sha1-etm@openssh.com,umac-64@openssh.com,\
        umac-128@openssh.com,hmac-sha2-256,hmac-sha2-512,hmac-sha1";

    #[test]
    fn sizes() {
        // the chapter's worked sizes (code/ch02-packets/byhand.py)
        assert_eq!(openssh_server().encode().len(), 1026);
        // chapter 14: "mlkem768x25519-sha256," adds 22 bytes to 156
        assert_eq!(KexInit::conch([0; 16]).encode().len(), 178);
        // chapter 6: ",ext-info-c" adds 11 bytes
        assert_eq!(KexInit::conch_client([0; 16]).encode().len(), 189);
        let old = KexInit::conch_client([0; 16]).kex_only("curve25519-sha256");
        assert_eq!(old.encode().len(), 167);
        assert_eq!(old.menus[0], ["curve25519-sha256", EXT_INFO_C]);
    }

    #[test]
    fn round_trip() {
        let k = openssh_server();
        assert_eq!(KexInit::decode(&k.encode()).unwrap(), k);
        let c = KexInit::conch([7; 16]);
        assert_eq!(KexInit::decode(&c.encode()).unwrap(), c);
    }

    #[test]
    fn conch_and_openssh_agree() {
        let a = negotiate(&KexInit::conch([0; 16]), &openssh_server()).unwrap();
        assert_eq!(a.kex, "mlkem768x25519-sha256");
        assert_eq!(a.host_key, "ssh-ed25519");
        assert_eq!(a.cipher[0], CONCH_CIPHER);
        assert_eq!(a.mac, [None, None]);
        assert_eq!(a.compression[1], "none");
    }

    #[test]
    fn the_client_order_decides() {
        // the server prefers mlkem768x25519-sha256; the client's order wins
        let c = list("curve25519-sha256,mlkem768x25519-sha256");
        let s = openssh_server().menus[0].clone();
        assert_eq!(first_match(&c, &s).unwrap(), "curve25519-sha256");
    }

    #[test]
    fn no_common_cipher() {
        let mut c = KexInit::conch([0; 16]);
        c.menus[2] = list("aes256-cbc");
        let e = negotiate(&c, &openssh_server()).unwrap_err();
        assert_eq!(e.menu, "cipher, client to server");
    }

    #[test]
    fn decode_errors() {
        let mut p = KexInit::conch([0; 16]).encode();
        p.truncate(122); // 100 before chapter 14 added 22 bytes
        let e = KexInit::decode(&p).unwrap_err();
        assert!(e.to_string().contains("cipher, server to client"), "{e}");
        let mut p = KexInit::conch([0; 16]).encode();
        p[0] = 21;
        assert!(KexInit::decode(&p).is_err());
    }
}
