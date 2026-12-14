// Copied from the PQ book's bedrock (MIT, the author's own code): pq-book
// commit 1d0ccf07582431f8ca5e8f79b09ba9f040a2516a,
// code/bedrock/tests/mlkem_acvp.rs. Changed here (vendor/NOTE.md): the
// path when ACVP_DIR is unset, and missing files fail unless ACVP_SKIP=1.

//! Chapter 8's referee: NIST's ML-KEM test files (ACVP-Server, commit
//! c719d09), every keyGen and encapDecap test, read from ACVP_DIR
//! (code/lab/env.sh) or else code/lab/acvp. Fetch them once with
//! `sh code/lab/setup.sh acvp`. Without them each test fails, unless
//! ACVP_SKIP=1 says to skip it.

use bedrock::json::{self, Json};
use bedrock::kpke::Params;
use bedrock::mlkem;

fn dir() -> String {
    std::env::var("ACVP_DIR").unwrap_or_else(|_| {
        concat!(env!("CARGO_MANIFEST_DIR"), "/../../lab/acvp").to_string()
    })
}

fn load(folder: &str) -> Option<Json> {
    let path = format!("{}/{folder}/internalProjection.json", dir());
    match std::fs::read_to_string(&path) {
        Ok(t) => Some(json::parse(&t).expect("the file parses")),
        Err(_) if std::env::var("ACVP_SKIP").as_deref() == Ok("1") => {
            eprintln!("{path} is missing; ACVP_SKIP=1, so skipping");
            None
        }
        Err(e) => panic!(
            "{path}: {e}: no NIST files, so no case was checked. \
             `sh code/lab/setup.sh acvp` fetches them (or set ACVP_DIR; \
             ACVP_SKIP=1 skips this test)"
        ),
    }
}

fn params(g: &Json) -> Params {
    let k = match g.need("parameterSet").unwrap().str().unwrap() {
        "ML-KEM-512" => 2,
        "ML-KEM-768" => 3,
        _ => 4,
    };
    Params::by_k(k).unwrap()
}

fn b(t: &Json, name: &str) -> Vec<u8> {
    t.need(name).unwrap().bytes().unwrap()
}

fn b32(t: &Json, name: &str) -> [u8; 32] {
    b(t, name).try_into().unwrap()
}

#[test]
fn keygen_matches_every_test() {
    let Some(f) = load("ML-KEM-keyGen-FIPS203") else {
        return;
    };
    let mut n = 0;
    for g in f.need("testGroups").unwrap().arr().unwrap() {
        let p = params(g);
        for t in g.need("tests").unwrap().arr().unwrap() {
            let (ek, dk) =
                mlkem::keygen_internal(&p, &b32(t, "d"), &b32(t, "z"));
            assert_eq!(ek, b(t, "ek"));
            assert_eq!(dk, b(t, "dk"));
            n += 1;
        }
    }
    assert_eq!(n, 75);
}

#[test]
fn encap_decap_matches_every_test() {
    let Some(f) = load("ML-KEM-encapDecap-FIPS203") else {
        return;
    };
    let mut n = 0;
    for g in f.need("testGroups").unwrap().arr().unwrap() {
        let p = params(g);
        let function = g.need("function").unwrap().str().unwrap();
        for t in g.need("tests").unwrap().arr().unwrap() {
            n += 1;
            match function {
                "encapsulation" => {
                    let (k, c) =
                        mlkem::encaps_internal(&p, &b(t, "ek"), &b32(t, "m"))
                            .unwrap();
                    assert_eq!(c, b(t, "c"));
                    assert_eq!(k[..], b(t, "k")[..]);
                }
                "decapsulation" => {
                    // valid or modified: the file's k either way (for a
                    // modified c, the rejection key J(z || c))
                    let k = mlkem::decaps(&p, &b(t, "dk"), &b(t, "c")).unwrap();
                    assert_eq!(k[..], b(t, "k")[..]);
                }
                "encapsulationKeyCheck" => {
                    let want = t.need("testPassed").unwrap().bool().unwrap();
                    assert_eq!(mlkem::check_ek(&p, &b(t, "ek")).is_ok(), want);
                }
                "decapsulationKeyCheck" => {
                    let want = t.need("testPassed").unwrap().bool().unwrap();
                    let c = vec![0u8; p.ct_bytes()];
                    assert_eq!(
                        mlkem::check_dk(&p, &b(t, "dk"), &c).is_ok(),
                        want
                    );
                }
                other => panic!("unknown function {other}"),
            }
        }
    }
    assert_eq!(n, 165);
}
