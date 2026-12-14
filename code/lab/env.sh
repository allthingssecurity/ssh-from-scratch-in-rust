# Settings shared by the lab scripts and the chapters' run.sh files. Every
# value can be overridden from the environment, so you never need to edit this
# file:
#   LAB_SSHD_PORT=2224 sh code/lab/lab-sshd.sh start
# Nothing here is secret. Chapter 1 needs none of this (WRITERS.md): a reader
# there has only Rust, a terminal and the Mac's own OpenSSH.
#
# Scripts source this file; a reader never does. Every command the book shows
# the reader names its tool by its full path in the checkout (WRITERS.md,
# "Commands in the text").
#
# Adapted from the VPN book's code/lab/env.sh (pouch, commit c4b4fab).

# The book's root, whichever folder a script is called from (code/lab/,
# code/tools/ or code/chNN-slug/: all two levels below the root).
# bash sets BASH_SOURCE when sourced; zsh and dash set $0 to the script that
# sources this file, which lives two levels below the root too.
_env_here=${BASH_SOURCE:-$0}
BOOK=${BOOK:-$(cd "$(dirname "$_env_here")/../.." && pwd)}
CODE=${CODE:-$BOOK/code}
RESULTS=${RESULTS:-$BOOK/results}
CACHE=${CACHE:-$BOOK/code/lab/cache}     # downloads (not in git)
OUT=${OUT:-$BOOK/code/lab/out}           # scratch files made by run.sh (not in git)
# A writer's git worktree has no downloads of its own (cache/, acvp/): _lab
# NAME then names the main checkout's lab folder. In a normal checkout, and in
# a ZIP download with no .git at all (git fails, `|| true` keeps going), it
# always answers $BOOK/code/lab.
_lab() {
  if [ ! -e "$BOOK/code/lab/$1" ]; then
    _git_common=$(git -C "$BOOK" rev-parse --path-format=absolute --git-common-dir 2>/dev/null || true)
    _main_lab=${_git_common%/.git}/code/lab
    if [ -n "$_git_common" ] && [ -e "$_main_lab/$1" ]; then echo "$_main_lab"; return; fi
  fi
  echo "$BOOK/code/lab"
}
# One shared build folder for the whole book (code/.cargo/config.toml names
# the same place). In a writer's worktree it is the main checkout's target/.
_main_root() {
  _git_common=$(git -C "$BOOK" rev-parse --path-format=absolute --git-common-dir 2>/dev/null || true)
  if [ -n "$_git_common" ]; then echo "${_git_common%/.git}"; else echo "$BOOK"; fi
}
CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-$(_main_root)/target}
export CARGO_TARGET_DIR

# --- Pinned versions (research/lab-probe.md §1.1, run 2026-12-14) ---
RUST=${RUST:-1.100.1}                    # same as code/rust-toolchain.toml (stable; the VPN book's)
LIMA_VERSION=${LIMA_VERSION:-2.2.0}      # limactl --version on the Mac
PYTHON_MIN=${PYTHON_MIN:-3.9}            # python3 for byhand.py (standard library only; Apple ships 3.9)
# OpenSSH, the main referee, in both directions. The text quotes the Mac's
# own (OpenSSH_10.5p1, LibreSSL 3.3.6, macOS 27.2); the lab VM has Ubuntu
# 26.04's 10.2p1. Homebrew's is 10.6p2 and is not used. Outputs that depend
# on the version (KEXINIT sizes, the version line) name it.
OPENSSH_MAC=${OPENSSH_MAC:-10.5p1}
OPENSSH_VM=${OPENSSH_VM:-10.2p1}

# --- The referees (research/lab-probe.md §5 and §6) ---
# 1. OpenSSH: ssh, sshd, sftp, ssh-agent, ssh-keygen. On the Mac, sshd runs
#    as the reader, never as root (lab-sshd.sh).
# 2. asyncssh (Python), the second, independent implementation: pinned in a
#    venv made by `setup.sh referee` (code/lab/venv, not in git). paramiko is
#    NOT a referee: it has no chacha20-poly1305 (lab-probe §5.2).
ASYNCSSH_VERSION=${ASYNCSSH_VERSION:-2.24.2}
# 3. Published test values, copied into the tests by the chapter that needs
#    them (no download): RFC 7748 (X25519), RFC 8032 §7.1 (Ed25519), RFC 8439
#    (ChaCha20, Poly1305), FIPS 180-4's examples (SHA-256, SHA-512), RFC 4231
#    (HMAC), draft-ietf-sshm-chacha20-poly1305-04 Appendix A (one whole
#    sealed SSH packet, recomputed in lab-probe §6.2).
#    NIST's ML-KEM values for chapter 14 are the one download: two ACVP files
#    (below), checked against code/lab/acvp.sha256.
ACVP_REPO=${ACVP_REPO:-https://github.com/usnistgov/ACVP-Server}
ACVP_COMMIT=${ACVP_COMMIT:-c719d09ba78c58c8a2083f0967c23fafb2e088bc}       # 2026-12-01, the PQ book's pin
ACVP_RAW=${ACVP_RAW:-https://raw.githubusercontent.com/usnistgov/ACVP-Server/$ACVP_COMMIT/gen-val/json-files}
ACVP_DIR=${ACVP_DIR:-$(_lab acvp)/acvp}  # code/lab/acvp/<folder>/internalProjection.json (not in git)
ACVP_MANIFEST_SHA256=${ACVP_MANIFEST_SHA256:-0d9851a66d8f8782fb942815dc492b410df511b8b07cd9529156c14b9062345e}
export ACVP_DIR                          # vendor/bedrock's tests read it

# --- The network (research/lab-probe.md §7: all of 2200-2299 free) ---
# On the Mac, every party the book starts is a separate process on 127.0.0.1,
# one port each from this block. It avoids the earlier books' 7400-7709.
PARTY_HOST=${PARTY_HOST:-127.0.0.1}      # never 0.0.0.0 on the Mac
PORT_FIRST=${PORT_FIRST:-2200}
PORT_LAST=${PORT_LAST:-2299}
PORT_PLAIN=${PORT_PLAIN:-2201}           # chapter 1's plain-text remote shell (no lock)
# LAB_SSHD_PORT, OpenSSH's sshd as the reader (lab-sshd.sh), the referee
# server: 2222, or the port it last started on (the lab sshd's part below).
PORT_CONCH=${PORT_CONCH:-2223}           # conch-server (chapter 9 on)
PORT_TAP=${PORT_TAP:-2230}               # the tap: copies bytes both ways and prints each packet's size
PORT_NIKHIL=${PORT_NIKHIL:-2231}         # Nikhil's man in the middle (changes, deletes, replays)
PORT_AGENT_TEST=${PORT_AGENT_TEST:-2240} # spare for agent and forwarding tests
PORT_FWD_FIRST=${PORT_FWD_FIRST:-2290}   # forwarding targets and listeners (lab-probe §1.4: 2290-2293)
PORT_FWD_LAST=${PORT_FWD_LAST:-2299}

# --- The lab sshd: OpenSSH's own sshd, run as the reader, no sudo ---
# (research/lab-probe.md §1, §10). Its state (keys, configs, known_hosts,
# pid, log) lives in code/lab/sshd/ (not in git) and is made on first start.
# It never reads or writes ~/.ssh.
LAB_SSHD_DIR=${LAB_SSHD_DIR:-$BOOK/code/lab/sshd}
# Its port: LAB_SSHD_PORT if set; else the one `lab-sshd.sh start` last
# used, which it writes to $LAB_SSHD_DIR/port; else 2222. So a reader whose
# 2222 is taken chooses another once,
#   LAB_SSHD_PORT=2224 sh code/lab/lab-sshd.sh start
# and every later start, the client config and every run.sh follow it.
if [ -z "${LAB_SSHD_PORT:-}" ] && [ -f "$LAB_SSHD_DIR/port" ]; then
  LAB_SSHD_PORT=$(cat "$LAB_SSHD_DIR/port")
fi
LAB_SSHD_PORT=${LAB_SSHD_PORT:-2222}
LAB_SSHD_LOGLEVEL=${LAB_SSHD_LOGLEVEL:-DEBUG1}   # what the probe ran with; INFO for quieter logs
SSHD=${SSHD:-/usr/sbin/sshd}             # sshd must be started by its absolute path (it re-executes itself)

# --- Fixed values: every run.sh uses these, so every byte in the book repeats
# on any machine (WRITERS.md, conch: the design). Test values only. ---
FIXED_SEED=${FIXED_SEED:-20261214}       # seeds conch's test random source (keys, cookies, ephemerals)
FIXED_NOW=${FIXED_NOW:-1797206400}       # "now" for certificates and timers: 2026-12-14 00:00:00 UTC

# --- The book's public repository (build.py's REPO; chapter headers link it) ---
REPO=${REPO:-https://github.com/allthingssecurity/ssh-from-scratch-in-rust}

# --- The lab VM: conch-lab, one Lima VM (Ubuntu 26.04 arm64), from chapter 6:
# real accounts with passwords behind a root sshd with PAM (chapter 6), and a
# second machine for tunnels (chapter 10). Made with `sh code/lab/setup.sh
# vm`, kept until the book is done, stopped when idle, deleted at the end.
# Never touch the unrelated Lima instance `vmm`. ---
LIMACTL=${LIMACTL:-$(command -v limactl || echo limactl)}
BOX=${BOX:-conch-lab}
BOX_CPUS=${BOX_CPUS:-2}
BOX_MEMORY=${BOX_MEMORY:-2}              # GiB
BOX_DISK=${BOX_DISK:-10}                 # GiB: the probe's VM used 3.5 GB; Rust and a build add about 2
BOX_TEMPLATE=${BOX_TEMPLATE:-template:ubuntu-26.04}
# Inside the VM: a second OpenSSH sshd, as root, with PAM, on this port, for
# password and keyboard-interactive logins with a lab account (never the
# reader's own password). Lima forwards it to the Mac's 127.0.0.1 (lab-probe
# §4.2), and only it: every other guest port is ignored.
BOX_SSHD_PORT=${BOX_SSHD_PORT:-2250}
BOX_USER=${BOX_USER:-lakhan}             # the lab account (Lakhan bhaiya's box at Sanwer)
BOX_PASSWORD=${BOX_PASSWORD:-sanwer-milk-2026}   # a lab password, printed in the book; protects nothing
# Never these: the probe's Lima instance and any VM the lab did not create.
BOX_NEVER=${BOX_NEVER:-vmm}
