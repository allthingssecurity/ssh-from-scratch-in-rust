//! Chapter 14: mlkem768x25519-sha256 (RFC 10042), the key exchange
//! OpenSSH picks first since 10.0: ML-KEM-768 and X25519 side by side,
//! one secret from each, both hashed into K.
//!
//! ```text
//! K -> L  type 30  string C_INIT   ML-KEM public key (1184) || X25519 (32)
//! L -> K  type 31  string K_S      the host key (51 bytes)
//!                  string S_REPLY  ML-KEM ciphertext (1088) || X25519 (32)
//!                  string signature
//! K = SHA-256(ML-KEM secret || X25519 secret), hashed as a *string*
//! ```
//!
//! ML-KEM itself is the copied `bedrock` crate (code/vendor/NOTE.md),
//! used here as a box with three handles: keygen, encaps, decaps.
//!
//! For learning: not audited, never for real secrets.

use crate::kex::{self, KAs};
use crate::msg::{KEX_ECDH_INIT, KEX_ECDH_REPLY};
use crate::random::Random;
use crate::sha256::Sha256;
use crate::wire::{Reader, WireError, Writer};
use crate::x25519;
use bedrock::kpke::MIDDLE as ML_KEM_768;
use bedrock::mlkem;

pub const NAME: &str = "mlkem768x25519-sha256";
/// FIPS 203 Table 3, ML-KEM-768: the public (encapsulation) key and the
/// ciphertext, in bytes.
pub const EK: usize = 1184;
pub const CT: usize = 1088;
/// RFC 10042 2.1: what each side sends, ML-KEM part first.
pub const C_INIT: usize = EK + x25519::LEN; // 1216
pub const S_REPLY: usize = CT + x25519::LEN; // 1120

/// The two 32-byte secrets, and K made from them.
pub struct Secrets {
    /// ML-KEM's shared secret (RFC 10042 calls it K_PQ).
    pub k_pq: [u8; 32],
    /// X25519's shared secret (K_CL, "classical").
    pub k_cl: [u8; 32],
}

impl Secrets {
    /// RFC 10042 2.4: K = HASH(K_PQ || K_CL), with SHA-256.
    pub fn k(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(&self.k_pq);
        h.update(&self.k_cl);
        h.finish()
    }
}

/// K as the hashes take it. RFC 10042 2.5: "K is encoded as a string".
/// `KAs::Mpint` is Dhruv's way, chapter 3's rule carried over.
pub fn encode_k(k: &[u8; 32], how: KAs) -> Vec<u8> {
    let mut w = Writer::new();
    match how {
        KAs::String => w.string(k),
        KAs::Mpint => w.mpint(k),
    };
    w.finish()
}

/// Kavya's half: an ML-KEM key pair and an X25519 private key, made
/// for this one exchange.
pub struct Client {
    dk: Vec<u8>,
    /// ML-KEM's two random inputs (FIPS 203 Algorithm 16), kept only
    /// for the transcript of a test session.
    seeds: ([u8; 32], [u8; 32]),
    private: [u8; x25519::LEN],
    /// C_INIT: the ML-KEM public key, then the X25519 public key.
    pub share: Vec<u8>,
}

impl Client {
    /// keygen: 64 random bytes (d, z) for ML-KEM, 32 for X25519.
    pub fn new(rng: &mut Random) -> std::io::Result<Client> {
        let (mut d, mut z) = ([0u8; 32], [0u8; 32]);
        let mut private = [0u8; x25519::LEN];
        rng.fill(&mut d)?;
        rng.fill(&mut z)?;
        rng.fill(&mut private)?;
        let (ek, dk) = mlkem::keygen_internal(&ML_KEM_768, &d, &z);
        let mut share = ek;
        share.extend_from_slice(&x25519::public_key(&private));
        Ok(Client {
            dk,
            seeds: (d, z),
            private,
            share,
        })
    }

    /// decaps: the box's S_REPLY in, both secrets out.
    pub fn finish(&self, s_reply: &[u8]) -> Result<Secrets, String> {
        if s_reply.len() != S_REPLY {
            return Err(format!(
                "S_REPLY is {} bytes, not {S_REPLY}",
                s_reply.len()
            ));
        }
        let (ct, theirs) = s_reply.split_at(CT);
        let k_pq = mlkem::decaps(&ML_KEM_768, &self.dk, ct)?;
        let theirs: &[u8; 32] = theirs.try_into().expect("32");
        let k_cl = x25519::shared_secret(&self.private, theirs)
            .map_err(|_| "the box's X25519 key gave a secret of zeros")?;
        Ok(Secrets { k_pq, k_cl })
    }

    /// For `--show-secrets` and the transcript: test sessions only.
    pub fn private(&self) -> &[u8; x25519::LEN] {
        &self.private
    }

    /// d and z, the same: test sessions only.
    pub fn seeds(&self) -> &([u8; 32], [u8; 32]) {
        &self.seeds
    }
}

/// The box's half: encaps against Kavya's ML-KEM key, a fresh X25519
/// key, and the reply's S_REPLY. RFC 10042 2.1: the server MUST run
/// FIPS 203's key check first (section 7.2: every number below 3,329).
pub fn server(
    c_init: &[u8],
    rng: &mut Random,
) -> Result<(Vec<u8>, Secrets), String> {
    if c_init.len() != C_INIT {
        return Err(format!("C_INIT is {} bytes, not {C_INIT}", c_init.len()));
    }
    let (ek, theirs) = c_init.split_at(EK);
    mlkem::check_ek(&ML_KEM_768, ek)?;
    let mut m = [0u8; 32];
    let mut private = [0u8; x25519::LEN];
    rng.fill(&mut m).map_err(|e| e.to_string())?;
    rng.fill(&mut private).map_err(|e| e.to_string())?;
    let (k_pq, ct) = mlkem::encaps_internal(&ML_KEM_768, ek, &m)?;
    let theirs: &[u8; 32] = theirs.try_into().expect("32");
    let k_cl = x25519::shared_secret(&private, theirs)
        .map_err(|_| "the client's X25519 key gave a secret of zeros")?;
    let mut s_reply = ct;
    s_reply.extend_from_slice(&x25519::public_key(&private));
    Ok((s_reply, Secrets { k_pq, k_cl }))
}

/// Type 30 with any share: 32 bytes for curve25519-sha256, 1,216 here.
pub fn init_payload(share: &[u8]) -> Vec<u8> {
    let mut w = Writer::new();
    w.byte(KEX_ECDH_INIT).string(share);
    w.finish()
}

/// The share inside a type 30 message.
pub fn init_share(payload: &[u8]) -> Result<Vec<u8>, WireError> {
    let mut r = Reader::new(payload);
    let t = r.byte("message type")?;
    if t != KEX_ECDH_INIT {
        return Err(WireError {
            at: 0,
            what: format!("type {t}, not {KEX_ECDH_INIT}"),
        });
    }
    let share = r.string("C_INIT")?.to_vec();
    r.end("KEX_ECDH_INIT")?;
    Ok(share)
}

/// The reply (type 31) of either key exchange; its middle field is
/// 32 bytes (Q_S) or 1,120 (S_REPLY).
pub struct Reply {
    pub host_key: Vec<u8>,
    pub q_s: Vec<u8>,
    pub signature: Vec<u8>,
}

impl Reply {
    pub fn decode(payload: &[u8], want: usize) -> Result<Reply, WireError> {
        let mut r = Reader::new(payload);
        let t = r.byte("message type")?;
        if t != KEX_ECDH_REPLY {
            return Err(WireError {
                at: 0,
                what: format!("type {t}, not {KEX_ECDH_REPLY}"),
            });
        }
        let host_key = r.string("host key")?.to_vec();
        let at = r.pos();
        let q_s = r.string("Q_S")?.to_vec();
        if q_s.len() != want {
            return Err(WireError {
                at,
                what: format!("Q_S is {} bytes, not {want}", q_s.len()),
            });
        }
        let signature = r.string("signature")?.to_vec();
        r.end("KEX_ECDH_REPLY")?;
        Ok(Reply {
            host_key,
            q_s,
            signature,
        })
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.byte(KEX_ECDH_REPLY).string(&self.host_key);
        w.string(&self.q_s).string(&self.signature);
        w.finish()
    }
}

/// Either key exchange, as the callers see it: Kavya's half before she
/// sends, and what she needs after the reply.
pub enum Kavya {
    Curve([u8; x25519::LEN]),
    Hybrid(Box<Client>),
}

/// What both methods leave behind: K encoded for the hashes, and the
/// pieces the logs and the comparison print.
pub struct Agreed {
    pub k: Vec<u8>,
    /// curve25519-sha256: X; the hybrid: SHA-256(K_PQ || K_CL).
    pub secret: [u8; 32],
    pub parts: Option<Secrets>,
}

impl Kavya {
    pub fn new(name: &str, rng: &mut Random) -> Result<Kavya, String> {
        let e = |x: std::io::Error| x.to_string();
        match name {
            NAME => Ok(Kavya::Hybrid(Box::new(Client::new(rng).map_err(e)?))),
            kex::NAME => {
                let mut private = [0u8; x25519::LEN];
                rng.fill(&mut private).map_err(e)?;
                Ok(Kavya::Curve(private))
            }
            other => Err(format!("conch cannot do the key exchange {other}")),
        }
    }

    /// Q_C: 32 bytes, or C_INIT's 1,216.
    pub fn share(&self) -> Vec<u8> {
        match self {
            Kavya::Curve(p) => x25519::public_key(p).to_vec(),
            Kavya::Hybrid(c) => c.share.clone(),
        }
    }

    /// The length the reply's middle field must have.
    pub fn reply_len(&self) -> usize {
        match self {
            Kavya::Curve(_) => x25519::LEN,
            Kavya::Hybrid(_) => S_REPLY,
        }
    }

    /// K from the reply, encoded the rule's way unless `how` says
    /// otherwise (Dhruv's runs).
    pub fn finish(
        &self,
        q_s: &[u8],
        how: Option<KAs>,
    ) -> Result<Agreed, String> {
        match self {
            Kavya::Curve(p) => {
                let theirs: &[u8; 32] =
                    q_s.try_into().map_err(|_| "Q_S is not 32 bytes")?;
                let x = x25519::shared_secret(p, theirs)
                    .map_err(|_| "the box's key gave a secret of zeros")?;
                let k = kex::encode_k(&x, how.unwrap_or(KAs::Mpint));
                Ok(Agreed {
                    k,
                    secret: x,
                    parts: None,
                })
            }
            Kavya::Hybrid(c) => {
                let s = c.finish(q_s)?;
                let secret = s.k();
                Ok(Agreed {
                    k: encode_k(&secret, how.unwrap_or(KAs::String)),
                    secret,
                    parts: Some(s),
                })
            }
        }
    }
}

/// The box's half of either key exchange: its share, and K.
pub fn answer(
    name: &str,
    q_c: &[u8],
    rng: &mut Random,
    how: Option<KAs>,
) -> Result<(Vec<u8>, Agreed), String> {
    match name {
        NAME => {
            let (s_reply, s) = server(q_c, rng)?;
            let secret = s.k();
            let k = encode_k(&secret, how.unwrap_or(KAs::String));
            let parts = Some(s);
            Ok((s_reply, Agreed { k, secret, parts }))
        }
        kex::NAME => {
            let theirs: &[u8; 32] =
                q_c.try_into().map_err(|_| "Q_C is not 32 bytes")?;
            let mut private = [0u8; x25519::LEN];
            rng.fill(&mut private).map_err(|e| e.to_string())?;
            let x = x25519::shared_secret(&private, theirs)
                .map_err(|_| "the client's key gave a secret of zeros")?;
            let k = kex::encode_k(&x, how.unwrap_or(KAs::Mpint));
            let q_s = x25519::public_key(&private).to_vec();
            Ok((
                q_s,
                Agreed {
                    k,
                    secret: x,
                    parts: None,
                },
            ))
        }
        other => Err(format!("conch cannot do the key exchange {other}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet;

    #[test]
    fn sizes_on_the_wire() {
        // research/lab-probe.md 2.2: 1,232 and 1,280 bytes
        let mut rng = Random::seeded(14);
        let c = Client::new(&mut rng).unwrap();
        assert_eq!(c.share.len(), 1216);
        let init = init_payload(&c.share);
        assert_eq!(init.len(), 1221);
        assert_eq!(packet::padding_len(init.len(), 8), 6);
        assert_eq!(4 + 1 + 1221 + 6, 1232);
        let (s_reply, _) = server(&c.share, &mut rng).unwrap();
        assert_eq!(s_reply.len(), 1120);
        let reply = Reply {
            host_key: vec![0; 51],
            q_s: s_reply,
            signature: vec![0; 83],
        }
        .encode();
        assert_eq!(reply.len(), 1267);
        assert_eq!(packet::padding_len(reply.len(), 8), 8);
        assert_eq!(4 + 1 + 1267 + 8, 1280);
    }

    #[test]
    fn both_sides_agree() {
        let mut rng = Random::seeded(20261214);
        let c = Client::new(&mut rng).unwrap();
        let (s_reply, theirs) = server(&c.share, &mut rng).unwrap();
        let ours = c.finish(&s_reply).unwrap();
        assert_eq!(ours.k_pq, theirs.k_pq);
        assert_eq!(ours.k_cl, theirs.k_cl);
        assert_eq!(ours.k(), theirs.k());
    }

    #[test]
    fn string_trap() {
        // the string is 36 bytes always; the mpint is 37 when the first
        // byte is 128 or more, 35 when it is 0
        let mut k = [0x11; 32];
        assert_eq!(encode_k(&k, KAs::String), encode_k(&k, KAs::Mpint));
        k[0] = 0x9c;
        assert_eq!(encode_k(&k, KAs::String).len(), 36);
        assert_eq!(encode_k(&k, KAs::Mpint).len(), 37);
        k[0] = 0;
        assert_eq!(encode_k(&k, KAs::Mpint).len(), 35);
    }

    #[test]
    fn bad_shares_refused() {
        let mut rng = Random::seeded(1);
        assert!(server(&[0; 100], &mut rng).is_err());
        // an ML-KEM key with a number past the 3,329-hour clock
        let c = Client::new(&mut rng).unwrap();
        let mut bad = c.share.clone();
        bad[0] = 0xff;
        bad[1] |= 0x0f;
        let why = server(&bad, &mut rng).err().unwrap();
        assert!(why.contains("4095"), "{why}");
        assert!(c.finish(&[0; 32]).is_err());
    }

    #[test]
    fn k_is_sha256_of_both() {
        let s = Secrets {
            k_pq: [1; 32],
            k_cl: [2; 32],
        };
        let mut both = vec![1u8; 32];
        both.extend_from_slice(&[2; 32]);
        assert_eq!(s.k(), crate::sha256::sha256(&both));
    }

    /// One field of the golden login (code/ch14-post-quantum/golden.txt).
    fn field(name: &str) -> Vec<u8> {
        let text = include_str!("../../ch14-post-quantum/golden.txt");
        let line = text
            .lines()
            .find(|l| l.split_whitespace().next() == Some(name))
            .unwrap_or_else(|| panic!("golden.txt has no {name}"));
        let hex = line.split_whitespace().nth(1).unwrap();
        (0..hex.len() / 2)
            .map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap())
            .collect()
    }

    fn b32(name: &str) -> [u8; 32] {
        field(name).try_into().unwrap()
    }

    /// The golden login: conch's client against OpenSSH 10.5p1 built
    /// with its key-exchange dumps, saved once. From conch's three test
    /// seeds and the box's reply, conch's code must reach every value
    /// OpenSSH printed: K_PQ, K, H and the six keys.
    #[test]
    fn golden_login() {
        let (d, z) = (b32("MLKEM_D"), b32("MLKEM_Z"));
        let private = b32("PRIVATE_C");
        let (ek, dk) = mlkem::keygen_internal(&ML_KEM_768, &d, &z);
        let mut q_c = ek;
        q_c.extend_from_slice(&x25519::public_key(&private));
        assert_eq!(q_c, field("Q_C"));
        let reply = Reply::decode(&field("REPLY"), S_REPLY).unwrap();
        let c = Client {
            dk,
            seeds: (d, z),
            private,
            share: q_c.clone(),
        };
        let s = c.finish(&reply.q_s).unwrap();
        assert_eq!(s.k_pq.to_vec(), field("K_PQ")); // "server kem key"
        let mut both = s.k_pq.to_vec();
        both.extend_from_slice(&s.k_cl);
        assert_eq!(both, field("K_PQ_K_CL"));
        let k = encode_k(&s.k(), KAs::String);
        assert_eq!(k, field("K")); // OpenSSH's "encoded shared secret"
        // this login's K starts with a byte of 128 or more: Dhruv's
        // mpint would be one byte longer
        assert!(s.k()[0] >= 0x80);
        assert_eq!(encode_k(&s.k(), KAs::Mpint).len(), 37);
        let (i_c, i_s) = (field("I_C"), field("I_S"));
        let (v_c, v_s) = (field("V_C"), field("V_S"));
        let e = kex::Exchange {
            v_c: std::str::from_utf8(&v_c).unwrap(),
            v_s: std::str::from_utf8(&v_s).unwrap(),
            i_c: &i_c,
            i_s: &i_s,
            k_s: &reply.host_key,
            q_c: &q_c,
            q_s: &reply.q_s,
            k: &k,
        };
        assert_eq!(e.hashed().len(), 3509);
        let h = e.hash();
        assert_eq!(h.to_vec(), field("H"));
        let keys = kex::keys(&k, &h, &h, kex::NEED);
        for (i, (letter, _)) in kex::LETTERS.iter().enumerate() {
            let name = (*letter as char).to_string();
            assert_eq!(keys[i], field(&name), "key {name}");
        }
    }
}
