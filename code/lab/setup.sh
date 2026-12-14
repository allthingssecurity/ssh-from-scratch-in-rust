#!/bin/sh
# Sets up the book's lab, in parts. Nothing here uses sudo on the Mac, and
# nothing here reads or writes ~/.ssh.
#
#   mac       checks the machine's tools: git, python3 (3.9 or newer), Rust
#             through rustup, OpenSSH's ssh, sshd, ssh-keygen and
#             sftp-server, and (from chapter 6) limactl, found on PATH
#             (Homebrew's, or Lima's release archive unpacked into
#             ~/.local). It installs nothing; it says what would.
#   sshd      makes the lab's keys and configs and starts OpenSSH's sshd as
#             you on 127.0.0.1:2222 (lab-sshd.sh start; stop it with
#             lab-sshd.sh stop)
#   referee   asyncssh, the second referee (Python), pinned, in a venv at
#             code/lab/venv (about 40 MB; not in git)
#   acvp      chapter 14 only: NIST's two ML-KEM ACVP files (commit c719d09,
#             about 2 MB) into code/lab/acvp/, each checked against
#             code/lab/acvp.sha256 (vendor/bedrock's tests read them)
#   vm        chapter 6 on: creates the lab VM conch-lab (linux-box.sh
#             create): Ubuntu 26.04, 2 CPUs, 2 GiB, the lab account
#             `lakhan` behind a root sshd with PAM on port 2250, and a second
#             machine for chapter 10's tunnels
#
#   sh code/lab/setup.sh                     # mac
#   sh code/lab/setup.sh mac sshd            # check, then start the lab sshd
#   sh code/lab/setup.sh --dry-run vm        # print what it would do
#
# Safe to repeat. Every version, URL and commit comes from env.sh. Works in a
# git checkout, a writer's worktree and a ZIP download, under bash, zsh or
# dash. The VM is made once (chapter 6) and kept, stopped when idle; it never
# touches the Lima instance `vmm`.
#
# Adapted from the VPN book's code/lab/setup.sh (pouch, commit c4b4fab).
set -e
LAB=$(cd "$(dirname "$0")" && pwd)
. "$LAB/env.sh"
DRY=
[ "${1:-}" = "--dry-run" ] && { DRY=--dry-run; shift; }

say() { echo "setup: $*"; }
die() { echo "setup: error: $*" >&2; exit 1; }

# version_ge HAVE WANT: true when dotted version HAVE >= WANT.
version_ge() {
  awk -v h="$1" -v w="$2" 'BEGIN {
    n = split(h, a, "."); m = split(w, b, ".");
    for (i = 1; i <= (n > m ? n : m); i++) {
      x = a[i] + 0; y = b[i] + 0;
      if (x > y) exit 0; if (x < y) exit 1;
    }
    exit 0 }'
}

sha256_of() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | cut -d ' ' -f 1
  else
    shasum -a 256 "$1" | cut -d ' ' -f 1
  fi
}

# fetch URL FILE SHA256: download unless FILE is there with the right hash;
# a file that does not match is never kept.
fetch() {
  if [ -f "$2" ] && [ "$(sha256_of "$2")" = "$3" ]; then
    say "ok      ${2#"$BOOK"/} (sha256 checked)"
    return
  fi
  if [ -n "$DRY" ]; then echo "would fetch: $1"; return; fi
  command -v curl >/dev/null 2>&1 || die "no curl"
  mkdir -p "$(dirname "$2")"
  say "fetch   $1"
  nice -n 10 curl -fsSL --retry 3 --retry-delay 2 -o "$2.part" "$1" || {
    rm -f "$2.part"
    die "download failed: $1"
  }
  got=$(sha256_of "$2.part")
  if [ "$got" != "$3" ]; then
    rm -f "$2.part"
    die "$1: sha256 is $got, expected $3"
  fi
  mv "$2.part" "$2"
  say "ok      ${2#"$BOOK"/} (sha256 checked)"
}

setup_acvp() {
  [ "$(sha256_of "$LAB/acvp.sha256")" = "$ACVP_MANIFEST_SHA256" ] ||
    die "code/lab/acvp.sha256 is not the list env.sh pins"
  while read -r sum path; do
    [ -n "$sum" ] || continue
    fetch "$ACVP_RAW/$path" "$ACVP_DIR/$path" "$sum"
  done <"$LAB/acvp.sha256"
}

setup_referee() {
  VENV=$LAB/venv
  if [ -x "$VENV/bin/python" ] &&
    "$VENV/bin/python" -c "import asyncssh, sys; sys.exit(asyncssh.__version__ != '$ASYNCSSH_VERSION')" 2>/dev/null; then
    say "ok      asyncssh $ASYNCSSH_VERSION in code/lab/venv"
    return
  fi
  if [ -n "$DRY" ]; then
    echo "would run: python3 -m venv $VENV && $VENV/bin/pip install asyncssh==$ASYNCSSH_VERSION"
    return
  fi
  nice -n 10 python3 -m venv "$VENV"
  nice -n 10 "$VENV/bin/pip" install -q "asyncssh==$ASYNCSSH_VERSION"
  say "ok      asyncssh $("$VENV/bin/python" -c 'import asyncssh; print(asyncssh.__version__)') in code/lab/venv"
}

setup_mac() {
  missing=
  command -v git >/dev/null 2>&1 && say "ok      $(git --version)" ||
    { say "missing git"; missing="$missing git"; }
  if command -v python3 >/dev/null 2>&1; then
    pv=$(python3 -c 'import sys; print("%d.%d" % sys.version_info[:2])')
    version_ge "$pv" "$PYTHON_MIN" && say "ok      python3 $pv" ||
      { say "python3 $pv is older than $PYTHON_MIN"; missing="$missing python3"; }
  else
    say "missing python3"; missing="$missing python3"
  fi
  if command -v rustup >/dev/null 2>&1; then
    # rust-toolchain.toml in code/ names the version; rustup fetches it on
    # the first cargo command there.
    say "ok      rustup ($(rustup --version 2>/dev/null | head -n 1)); code/ pins Rust $RUST"
  else
    say "missing rustup: https://rustup.rs (the book's Before you start)"; missing="$missing rustup"
  fi
  if command -v ssh >/dev/null 2>&1 && command -v ssh-keygen >/dev/null 2>&1; then
    say "ok      $(ssh -V 2>&1)"
  else
    say "missing ssh"; missing="$missing openssh-client"
  fi
  if [ -x "$SSHD" ]; then
    say "ok      $SSHD"
  else
    say "missing $SSHD"; missing="$missing openssh-server"
  fi
  if command -v limactl >/dev/null 2>&1; then
    lv=$(limactl --version | awk '{ print $NF }')
    version_ge "$lv" "$LIMA_VERSION" && say "ok      limactl $lv (the lab VM, from chapter 6)" ||
      say "limactl $lv is older than $LIMA_VERSION (needed from chapter 6: brew upgrade lima, or Lima $LIMA_VERSION's release archive, as in Before you start)"
  else
    case $(uname -s) in
      Darwin) say "no limactl on PATH yet (needed from chapter 6: brew install lima, or without Homebrew Lima $LIMA_VERSION's release archive in ~/.local, as in Before you start)" ;;
      *) say "no limactl (on Linux the lab VM is optional: your own machine is the Linux side)" ;;
    esac
  fi
  if [ -n "$missing" ]; then
    case $(uname -s) in
      Darwin) die "missing:$missing (rustup from https://rustup.rs; git and python3 come with the Xcode command line tools; ssh and sshd come with macOS)" ;;
      *) die "install:$missing (apt: git python3 openssh-client openssh-server; rustup from https://rustup.rs)" ;;
    esac
  fi
}

ALL="mac"
PARTS=${*:-$ALL}
for part in $PARTS; do
  case $part in
    mac) setup_mac ;;
    sshd)
      if [ -n "$DRY" ]; then echo "would run: sh $LAB/lab-sshd.sh start"; else sh "$LAB/lab-sshd.sh" start; fi ;;
    referee) setup_referee ;;
    acvp) setup_acvp ;;
    vm) sh "$LAB/linux-box.sh" $DRY create ;;
    *) die "unknown part '$part' (mac sshd referee acvp vm)" ;;
  esac
done
say "done: $PARTS"
