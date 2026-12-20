# SSH from Scratch in Rust: the code

This is the code for the book **[SSH from Scratch in Rust](https://leanpub.com/sshfromscratchinrust)**. The book starts in a milk cooperative near Indore. Every
morning Kavya, at head office, fetches the day's ledger from forty village collection centres, and her requests pass
through Nikhil's internet shop, where everything sent the old way can be read and changed. On the way to a line
Nikhil can neither read nor change, the book builds `conch` (the shell you blow to call across a distance), an SSH
client and server written from scratch that OpenSSH accepts as a peer in both directions: your own `ssh` logs in to
conch's server, and conch's client logs in to OpenSSH's `sshd`. It covers the remote shell with no lock, packets
and the wire format, the X25519 key exchange and the exchange hash, Ed25519 host keys and `known_hosts`, sealing
with `chacha20-poly1305@openssh.com`, password and public-key logins, channels, a terminal (PTY), conch's own
server, port forwarding (`-L`, `-R`, `-D` with SOCKS5, and `-J`), SFTP, `ssh-agent` and conch's own agent,
certificates, the post-quantum key exchange `mlkem768x25519-sha256`, rekeying and `aes256-gcm@openssh.com` for
sessions that run all day, and the Terrapin attack with OpenSSH's strict KEX. Every chapter also shows what breaks
when a shortcut is taken (an unchecked host key, a counter that starts again at 0, a password sent where a key
belongs, a deleted packet nobody notices) and checks conch against published test values and against OpenSSH
itself.

conch is in `code/conch`. `code/vendor` holds ML-KEM (`bedrock`) and two small helpers (`veil`), copied in from the
author's earlier books so chapter 14 can use them; `code/vendor/NOTE.md` and `code/conch/NOTE.md` say what was
copied, from where, at which commit, and what changed. Each chapter's code is a git tag `chNN` (`ch01` to `ch16`),
and each chapter has a folder `code/chNN-*` with a README listing the chapter's lab runs as numbered steps,
`byhand.py` (every number the chapter works by hand, in plain Python) and a `run.sh` that rebuilds conch, repeats
the chapter's runs and checks the results. `code/lab` holds the scripts that run the lab, and `results/raw/` the
outputs the book quotes.

## Getting started

The book's "Before you start" chapter walks through every step below, with what each one printed on the author's
Mac. In short: you need a terminal, git, a C linker and Rust. The linker comes with the build tools: on macOS, the
Xcode Command Line Tools (`xcode-select --install`); on Ubuntu or Debian,
`sudo apt install build-essential zlib1g-dev git curl python3 openssh-client openssh-server netcat-openbsd xxd`.
Then install Rust through rustup (https://rustup.rs), open a new terminal (or run `. "$HOME/.cargo/env"`), and:

```
git clone https://github.com/allthingssecurity/ssh-from-scratch-in-rust ssh-book
cd ssh-book
git checkout ch01
cd code
cargo run -q --release -- --version
```

It prints `conch 0.1.0` (conch's version follows the chapters: 1.0.0 at `ch16`). `code/rust-toolchain.toml` pins
the Rust version (1.100.1), and rustup installs it the first time cargo runs. Clone into your home folder, not
`/tmp`: OpenSSH refuses key files under a folder other users can write to. The Rust commands in the book run from
the `code` folder, and the lab scripts from the `ssh-book` folder. At the end of a chapter, `git checkout ch02` (and
so on) moves you to the next chapter's code.

**The lab sshd.** The book never logs in to your machine's own SSH server, never turns on the Mac's Remote Login,
and never reads or writes your `~/.ssh` folder. Instead it runs OpenSSH's own server, `/usr/sbin/sshd`, as you, with
no `sudo`, listening only on `127.0.0.1` port 2222. From the `ssh-book` folder:

```
sh code/lab/lab-sshd.sh start                    # first time: makes the lab's test keys and configs
ssh -F code/lab/sshd/ssh_config lab uname -sm    # log in to it with your own ssh
sh code/lab/lab-sshd.sh stop                     # when you are done for the day
```

Its keys, its settings and the client settings that go with it live in `code/lab/sshd/`, which git does not track.
If port 2222 is taken (often by the lab sshd of a second copy of this code), give the lab another port once:
`LAB_SSHD_PORT=2224 sh code/lab/lab-sshd.sh start`. The script remembers the port in `code/lab/sshd/port`, and the
chapters' scripts follow it; where the book's commands say 2222, type yours.

**The lab VM, from chapter 6.** Chapter 6 needs a box with an account and a password of its own, and chapter 10 a
second machine for its tunnels: a small Linux VM inside your Mac, made with Lima 2.2 or newer. Lima installs without
administrator rights: `brew install lima` if you already use Homebrew, or, without Homebrew, Lima's release archive
(`lima-2.2.0-Darwin-arm64.tar.gz`, checked against the release's `SHA256SUMS`) unpacked into `~/.local`; "Before you
start" gives the commands. Then, from the `ssh-book` folder, with at least 8 GiB free:

```
sh code/lab/setup.sh vm            # creates conch-lab: Ubuntu 26.04, 2 CPUs, 2 GiB
sh code/lab/linux-box.sh stop      # when you are done for the day; `start` brings it back
```

The VM has OpenSSH 10.2p1 and an account `lakhan` with the lab password `sanwer-milk-2026`, printed in the book and
protecting nothing else, behind a second sshd that runs as root with PAM on port 2250; Lima forwards it to the Mac's
`127.0.0.1:2250`. Nothing on the Mac needs `sudo`; inside the VM the script uses `sudo` for `apt`, the account and
that sshd. The other downloads come when a chapter first needs them: chapters 3 and 14 build OpenSSH 10.5p1 from its
release file (checked against a pinned SHA-256) to print its key-exchange values, and chapter 14's
`sh code/lab/setup.sh acvp` fetches NIST's two ML-KEM ACVP files into `code/lab/acvp/`, checked against
`code/lab/acvp.sha256`. Python 3.9 or newer is optional: it runs each chapter's `byhand.py`.

On Linux the same lab sshd runs as you; Ubuntu 26.04's OpenSSH 10.2p1 sends a longer version line and different
message sizes than the Mac's 10.5p1, and each chapter says where its outputs differ.

Tested on a Mac (macOS 27.2.1, Apple M4 Pro, Rust 1.100.1, OpenSSH_10.5p1 with LibreSSL 3.3.6, Lima 2.2.0) and in
the lab VM (Ubuntu 26.04 LTS, kernel 7.0.0-28-generic, aarch64, Rust 1.100.1, OpenSSH_10.2p1 Ubuntu-2ubuntu3.8 with
OpenSSL 3.5.5).

## The chapters

| Tag | Chapter |
|---|---|
| | **Part I. A shell with no lock** |
| `ch01` | 1. What Nikhil sees |
| `ch02` | 2. Packets and the wire format |
| | **Part II. Keys and a handshake** |
| `ch03` | 3. A shared secret in the open |
| `ch04` | 4. Recognising the voice (Ed25519 host keys) |
| `ch05` | 5. Sealing the packets |
| | **Part III. Logging in and getting work done** |
| `ch06` | 6. Who are you? (user authentication) |
| `ch07` | 7. Many calls on one line (channels) |
| `ch08` | 8. A real terminal (PTY) |
| | **Part IV. Our own server** |
| `ch09` | 9. conch-server |
| `ch10` | 10. Tunnels (port forwarding) |
| `ch11` | 11. The nightly ledger (SFTP) |
| | **Part V. Trust for forty boxes, the future, and the close** |
| `ch12` | 12. The keyring (ssh-agent) |
| `ch13` | 13. Forty boxes, one signature (certificates) |
| `ch14` | 14. A lock for 2040 (post-quantum key exchange) |
| `ch15` | 15. Sessions that run all day |
| `ch16` | 16. What goes wrong, and the close |

## A warning

conch was written to teach how SSH works. It is for learning only: it has not been audited or certified, and
chapter 16 shows the kinds of mistakes that break SSH connections. Never use it to protect real secrets; use
OpenSSH. The private keys inside `code/conch/src/keyfile.rs` are test keys made with `ssh-keygen` for conch's tests,
and the lab password above is printed in the book: both are published on purpose and protect nothing. The lab's
own keys are made on your machine by `lab-sshd.sh` and stay out of git.

SSH is a registered trademark of SSH Communications Security Corporation in the United States, the European Union
and other countries. This book and the conch software are not affiliated with, sponsored by or endorsed by SSH
Communications Security, or by the OpenSSH project. GitHub is a trademark of GitHub, Inc. Linux is a registered
trademark of Linus Torvalds. Apple, Mac and macOS are trademarks of Apple Inc. Ubuntu is a registered trademark of
Canonical Ltd. Other product names are trademarks of their owners; conch is not affiliated with any of them.

## License

The code in this repository is under the MIT License (see `LICENSE`). Some of it comes from the author's earlier
books, also under the MIT License, copied in unchanged; each copied file's first lines say from where:

- `code/conch/src/x25519.rs` (X25519, RFC 7748), from the book A VPN from Scratch in Rust (commit c4b4fab), which
  had copied it from the book TLS from Scratch in Rust (commit 82b8016);
- `code/conch/src/chacha20.rs` and `code/conch/src/poly1305.rs` (ChaCha20 and Poly1305, RFC 8439), from the VPN book
  (commit c4b4fab);
- `code/vendor/bedrock` (ML-KEM, FIPS 203, with SHA-3, the NTT and the samplers it needs) from the book
  Post-Quantum Cryptography from Scratch in Rust (commit 1d0ccf0), whose Keccak sponge and JSON reader came from the
  book Computing on Secrets: MPC from Scratch in Rust; and `code/vendor/veil` (`ct.rs`, `random.rs`) from the TLS
  book (commit 82b8016); both taken from the VPN book's `code/vendor` at commit c4b4fab;
- `code/lab/env.sh`, `setup.sh`, `linux-box.sh`, `inside-lab-vm-setup.sh` and `run-template.sh` are adapted from the
  VPN book's lab scripts (commit c4b4fab).

The tests carry published test values only, each with its source: the vectors of RFC 7748 (X25519), RFC 8032
(Ed25519), RFC 8439 (ChaCha20 and Poly1305), RFC 2202 (HMAC) and RFC 4648 (base64), the worked packet of
draft-ietf-sshm-chacha20-poly1305-04, the examples of FIPS 180-4 (SHA-1, SHA-256, SHA-512) and FIPS 197 (AES), and
the GCM specification's test cases. The referees themselves are not part of this repository: OpenSSH (10.5p1 on the
Mac, 10.2p1 in the lab VM) comes with the operating system, chapters 3 and 14 build OpenSSH 10.5p1 from its release
file, and NIST's ACVP vectors for ML-KEM (US government work, public domain in the United States) are downloaded by
`code/lab/setup.sh acvp` and checked against `code/lab/acvp.sha256`. The book's text is not part of this repository
and is not covered by this license.
