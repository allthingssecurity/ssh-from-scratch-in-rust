# conch/src: three copied files

Three files in `src/` are the author's own MIT code from the book "A VPN
from Scratch in Rust" (the VPN book), copied here so that no reader needs
that book. Each starts with a comment naming its source repository,
commit and path; below that comment it is byte-identical to the source
file, tests included.

| File | Source | What it is | Taught again in |
|---|---|---|---|
| `src/x25519.rs` | vpn-book commit `c4b4fab6768c28b90f49727c568b436406977e24`, `code/pouch/src/x25519.rs` (itself copied unchanged from the TLS book's veil, tls-book commit `82b8016f702d8271c13612243f05c83e9b491709`, `code/veil/veil/src/x25519.rs`) | X25519 (RFC 7748), with the section 5.2 and 6.1 vectors; the million-iteration test is `#[ignore]`d (`cargo test --release -p conch -- --ignored`) | chapter 3 |
| `src/chacha20.rs` | vpn-book commit `c4b4fab`, `code/pouch/src/chacha20.rs` | ChaCha20 (RFC 8439, 2.1 to 2.4), with the RFC's vectors; a 12-byte nonce and a 32-bit counter | chapter 5 |
| `src/poly1305.rs` | vpn-book commit `c4b4fab`, `code/pouch/src/poly1305.rs` | Poly1305 (RFC 8439, 2.5), two limb layouts, with the RFC's vectors | chapter 5 |

The comments inside `chacha20.rs` and `poly1305.rs` name the VPN book's
chapters ("Chapter 10: four blocks at once"); the header line says so.
They are left as they are: the files stay byte-identical to their source.

OpenSSH's `chacha20-poly1305@openssh.com` is not RFC 8439's AEAD: it uses
the original ChaCha20 layout, a 64-bit nonce (the packet's sequence
number) and a 64-bit block counter, two keys, and a sealed length
(research/lab-probe.md §6.2). Chapter 5 builds that construction in its
own module, `src/chachapoly.rs`, on top of `chacha20::block`,
`chacha20::xor_keystream` and `poly1305::tag`: a 12-byte nonce of four
zero bytes and then the 8-byte sequence number fills the same 16 words
as the original layout for every counter below 2^32. `chacha20.rs` and
`poly1305.rs` stay unchanged.

Rules for writers: the three files are read only. `cargo fmt -p conch`
leaves them unchanged (checked when they were copied, 2026-12-14); if a
later rustfmt ever disagrees, the formatting is not "fixed" here. They
use only `std` and contain no `unsafe`.
