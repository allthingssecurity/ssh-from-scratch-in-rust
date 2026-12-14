# vendor/: ML-KEM, copied for chapter 14

Two small crates, the author's own MIT code, copied unchanged so that
chapter 14 can build OpenSSH's `mlkem768x25519-sha256` key exchange
without any other book. They were taken from the VPN book's repository at
commit `c4b4fab6768c28b90f49727c568b436406977e24` (`code/vendor/bedrock`
and `code/vendor/veil`), where they are byte-identical copies of the
originals named below. Nothing in conch depends on them until chapter 14
(code/tools/conch-check.sh allows the dependency from then on). Both
crates are read only: built and tested, never reformatted or linted.

Every copied file starts with a comment of three or four lines naming its
original repository, commit and path; below that comment it is
byte-identical to the original, except `tests/mlkem_acvp.rs` (its comment
says so): when ACVP_DIR is unset it looks in `code/lab/acvp`, and when
the files are missing it fails instead of passing with no case checked
(`ACVP_SKIP=1` skips it on purpose). The only files written for these
copies are the two `Cargo.toml` files and the two `src/lib.rs` files,
which declare just these modules. The whole `vendor/` folder is
byte-identical to the VPN book's `code/vendor/` at `c4b4fab` (checked with
`diff -r` when it was copied, 2026-12-14), apart from this NOTE.md.

The comments inside name the earlier books' chapters ("Chapter 8: ML-KEM
itself", "chapter 15" in lib.rs). They are left as they are.

## vendor/bedrock (crate `bedrock` 0.16.0)

From the book "Post-Quantum Cryptography from Scratch in Rust", its
repository at commit 1d0ccf07582431f8ca5e8f79b09ba9f040a2516a,
`code/bedrock/src/` (same file names).

| File | Lines | What it is |
|---|---|---|
| `src/mlkem.rs` | 397 | ML-KEM (FIPS 203): KeyGen, Encaps, Decaps, the input checks, implicit rejection |
| `src/kpke.rs` | 435 | K-PKE, the encryption inside ML-KEM, and its byte formats |
| `src/sample.rs` | 403 | the samplers: uniform numbers on the 3329-hour clock, and small noise |
| `src/sha3.rs` | 366 | SHA3-256, SHA3-512, SHAKE128, SHAKE256 (FIPS 202) |
| `src/turboshake.rs` | 344 | the Keccak sponge (itself copied from the MPC book's huddle, commit 194d258) |
| `src/ntt.rs` | 475 | the NTT, for fast polynomial multiplication |
| `src/ring.rs` | 379 | polynomials that wrap around (x^256 + 1 on the clock) |
| `src/regev.rs` | 426 | the clock helpers (`nearer`, `signed`, `Spinner`) that ring, ntt and sample use |
| `src/json.rs` | 241 | hex and JSON reading (itself copied from huddle), for the ACVP test |
| `tests/mlkem_acvp.rs` | 116 | NIST's ACVP referee: all 75 keyGen and 165 encapDecap tests, every output compared |

Line counts include the provenance comment and its blank line. The
modules' own unit tests (53) run with every `cargo test`.

## vendor/veil (crate `veil` 0.12.0, two modules)

From the book "TLS from Scratch in Rust", its repository at commit
82b8016f702d8271c13612243f05c83e9b491709, `code/veil/veil/src/`.

| File | Lines | What bedrock uses it for |
|---|---|---|
| `src/ct.rs` | 37 | the constant-time byte compare in ML-KEM's re-encryption check |
| `src/random.rs` | 36 | random bytes from the OS (`/dev/urandom`) for real keys |

## How to test

    sh code/lab/setup.sh acvp        # NIST's two ML-KEM files, commit c719d09,
                                     # into code/lab/acvp/, sha256-checked
    sh code/tools/conch-check.sh     # sources code/lab/env.sh, which exports
                                     # ACVP_DIR=code/lab/acvp

or by hand, `cargo test --release -p bedrock --test mlkem_acvp` from
`code/`. Without the files the ACVP test fails and prints how to fetch
them (`ACVP_SKIP=1` skips it on purpose).
