#!/bin/sh
# Chapter 9: reruns every output the chapter quotes into
# results/raw/ch09-*.txt and checks what it prints (from the ssh-book
# folder: sh code/ch09-server/run.sh). The chapter does not ask you to run
# it. Follows code/lab/run-template.sh.
#
# conch-server runs as you on 127.0.0.1:2223 (PORT_CONCH), one run at a
# time, each stopping after a fixed number of connections (--calls). The
# Mac's own ssh logs in to it with the lab's client settings (-F
# lab/sshd/ssh_config) and a known_hosts file of the chapter's own
# (lab/out/ch09/known_hosts): never ~/.ssh. The shell session is played by
# `conch drive` (chapter 8), so nobody sits at the keyboard.
#
# What differs in every run: the host key (32 bytes from the operating
# system, so its fingerprint is new each time), OpenSSH's ephemeral keys
# and so K and H, the times, the process numbers and the pty's name. The
# Debian search's time depends on the machine; its count of keys does not.
#
# The server runs as you, so its log names your login: it is written
# <you>, the host name <host>, the code folder <code folder>, and the TCP
# ports are cut to "...".
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/../lab/env.sh"
CH=ch09
RAW=$RESULTS/raw
mkdir -p "$RAW" "$OUT/$CH"
cd "$CODE"
PORT=$PORT_CONCH
ME=$(id -un)
HOST=$(hostname -s)
C=lab/out/$CH

busy() { lsof -nP -iTCP:"$PORT" -sTCP:LISTEN >/dev/null 2>&1; }
SERVER=
cleanup() {
  [ -n "$SERVER" ] && kill "$SERVER" 2>/dev/null || true
}
trap cleanup EXIT INT TERM
for _ in 1 2 3 4 5 6 7 8 9 10; do busy || break; sleep 1; done
if busy; then echo "$CH: port $PORT is busy" >&2; exit 1; fi

nice -n 19 cargo build -q --release -j 2
# A private copy: the shared target/ may be rebuilt by another checkout
# while this script runs.
cp "$CARGO_TARGET_DIR/release/conch" "$C/conch"
"$C/conch" --version | grep -qx 'conch 0.9.0' || {
  echo "$CH: target/release/conch is not 0.9.0 (another checkout rebuilt it?)" >&2
  exit 1
}
CONCH=$C/conch
header() {
  echo "# $1"
  if command -v sw_vers >/dev/null; then
    OS="macOS $(sw_vers -productVersion), $(sysctl -n machdep.cpu.brand_string)"
  else
    OS="$(. /etc/os-release && echo "$PRETTY_NAME"), $(uname -m)"
  fi
  echo "# $OS, $(rustc --version), $(ssh -V 2>&1), $(date -u +%Y-%m-%d)"
}
# Names and ports out of everything saved.
scrub() {
  sed -E -e "s|$CODE|<code folder>|g" -e "s|$HOME|~|g" \
    -e "s/$ME/<you>/g" -e "s/$HOST/<host>/g" \
    -e 's/127\.0\.0\.1:[0-9]+/127.0.0.1:.../g' \
    -e 's/port [0-9]+/port .../g'
}
# conch-server in the background, for N connections, with host key KEY;
# its log to FILE: serve N FILE KEY [flags].
serve() {
  n=$1 log=$2 key=$3
  shift 3
  "$CONCH" server --host-key "$key" \
    --authorized-keys "$C/authorized_keys" --port "$PORT" --calls "$n" \
    "$@" 2>"$log" &
  SERVER=$!
  for _ in $(seq 1 50); do busy && return; sleep 0.1; done
  echo "$CH: conch-server did not start" >&2
  cat "$log" >&2
  exit 1
}
# Wait for the server to end after its last connection.
served() {
  for _ in $(seq 1 50); do kill -0 "$SERVER" 2>/dev/null || break; sleep 0.1; done
  wait "$SERVER" || true
  SERVER=
}
SSH="ssh -F lab/sshd/ssh_config -o UserKnownHostsFile=$C/known_hosts -p $PORT lab"

{ header "cargo run -q --release -- --version"; "$CONCH" --version; } \
  >"$RAW/$CH-version.txt"
{ header "python3 code/ch09-server/byhand.py --answers ($(python3 --version))"
  python3 "$HERE/byhand.py" --answers; } >"$RAW/$CH-byhand.txt"
{ header "cargo test -q --release -p conch -- keygen authorized keyfile"
  nice -n 19 cargo test --release -j 2 -p conch -- --test-threads 1 \
    keygen authorized keyfile 2>&1 |
    grep -E '^test |^test result|^running [1-9]' |
    grep -v ' 0 passed; 0 failed'; } >"$RAW/$CH-test.txt"

# The lab's client key, made by lab-sshd.sh, and Kavya's key from chapter 6
# (made once in the lab folder, never in ~/.ssh).
if [ ! -f lab/sshd/client_ed25519 ]; then
  sh lab/lab-sshd.sh start >/dev/null
  sh lab/lab-sshd.sh stop >/dev/null
fi
KEY=lab/sshd/kavya_ed25519
if [ ! -f "$KEY" ]; then
  ssh-keygen -q -t ed25519 -N '' -C kavya@head-office -f "$KEY"
fi

# 9.3: the box's host key, from the operating system (README step 1)
rm -f "$C/host_ed25519" "$C/host_ed25519.pub"
{ header "cargo run -q --release -- keygen -f lab/out/ch09/host_ed25519 -C sanwer-box && ssh-keygen -lf lab/out/ch09/host_ed25519.pub"
  "$CONCH" keygen -f "$C/host_ed25519" -C sanwer-box
  ssh-keygen -lf "$C/host_ed25519.pub"
  echo "# ssh-keygen -y -f lab/out/ch09/host_ed25519 (the public key, from the private file)"
  ssh-keygen -y -f "$C/host_ed25519"
  echo "# cat lab/out/ch09/host_ed25519.pub"
  cat "$C/host_ed25519.pub"
  echo "# wc -c lab/out/ch09/host_ed25519 lab/out/ch09/host_ed25519.pub"
  wc -c "$C/host_ed25519" "$C/host_ed25519.pub" | sed -E 's/^ +//'
  echo "# ls -l lab/out/ch09/host_ed25519 lab/out/ch09/host_ed25519.pub | cut -c 1-10"
  ls -l "$C/host_ed25519" "$C/host_ed25519.pub" | cut -c 1-10; } |
  scrub >"$RAW/$CH-keygen.txt"

# 9.6: the two lab files conch-server and ssh need (README step 2)
cat lab/sshd/client_ed25519.pub "$KEY.pub" >"$C/authorized_keys"
echo "[127.0.0.1]:$PORT $(cut -d ' ' -f 1,2 "$C/host_ed25519.pub")" >"$C/known_hosts"

# 9.4: Dhruv's key, from process id 23517, and Nikhil's search (README step 3)
rm -f "$C/dhruv_host" "$C/dhruv_host.pub" "$C/found" "$C/found.pub"
{ header "cargo run -q --release -- keygen -f lab/out/ch09/dhruv_host --weak-pid 23517 -C sanwer-box"
  "$CONCH" keygen -f "$C/dhruv_host" --weak-pid 23517 -C sanwer-box
  echo "# cargo run -q --release -- keysearch lab/out/ch09/dhruv_host.pub --save lab/out/ch09/found"
  nice -n 19 "$CONCH" keysearch "$C/dhruv_host.pub" --save "$C/found"
  echo "# ssh-keygen -y -f lab/out/ch09/found; cut -d ' ' -f 2 lab/out/ch09/dhruv_host.pub"
  ssh-keygen -y -f "$C/found"
  cut -d ' ' -f 2 "$C/dhruv_host.pub"; } | scrub >"$RAW/$CH-debian.txt"
# Kavya's laptop has Dhruv's key in its known_hosts; Nikhil answers with
# the key he found (README step 4).
echo "[127.0.0.1]:$PORT $(cut -d ' ' -f 1,2 "$C/dhruv_host.pub")" >"$C/known_hosts_dhruv"
serve 1 "$C/impostor-server.log" "$C/found"
{ header "ssh -v -F lab/sshd/ssh_config -o UserKnownHostsFile=lab/out/ch09/known_hosts_dhruv -p 2223 lab uname -sm (conch-server started with --host-key lab/out/ch09/found)"
  ssh -v -F lab/sshd/ssh_config -o UserKnownHostsFile="$C/known_hosts_dhruv" \
    -p "$PORT" lab uname -sm </dev/null 2>"$C/impostor-ssh.txt"
  echo "# ssh -v said (grep):"
  grep -E 'Server host key|is known and matches|Authenticated to' "$C/impostor-ssh.txt"; } |
  scrub >"$RAW/$CH-impostor.txt"
served

# 9.6 and 9.7: the Mac's ssh runs one command (README steps 5 and 6)
serve 1 "$C/exec-server.log" "$C/host_ed25519" --log
{ header "ssh -v -F lab/sshd/ssh_config -o UserKnownHostsFile=lab/out/ch09/known_hosts -p 2223 lab uname -sm 2>ssh-v.txt"
  $SSH -v uname -sm </dev/null 2>"$C/ssh-v.txt"
  echo "# grep -E 'remote software|kex: |Server host key|is known|WARNING|Authenticated|Exit status' ssh-v.txt"
  grep -E 'remote software|kex: |Server host key|is known|WARNING|Authenticated|Exit status' "$C/ssh-v.txt"; } |
  scrub >"$RAW/$CH-exec.txt"
served
{ header "cargo run -q --release -- server --log --host-key lab/out/ch09/host_ed25519 --authorized-keys lab/out/ch09/authorized_keys 2>server.log (the log of that login)"
  cat "$C/exec-server.log"; } | scrub >"$RAW/$CH-exec-server.txt"

# 9.8: a shell on a pseudo-terminal, ssh -tt played by conch drive
# (README step 7)
serve 1 "$C/shell-server.log" "$C/host_ed25519" --log
{ header "cargo run -q --release -- drive --size 64x12 --keys ch09-server/keys/shell.keys --stderr ssh-tt.txt -- ssh -tt -F lab/sshd/ssh_config -o UserKnownHostsFile=lab/out/ch09/known_hosts -p 2223 lab"
  "$CONCH" drive --size 64x12 --keys ch09-server/keys/shell.keys \
    --stderr "$C/ssh-tt.txt" -- \
    ssh -tt -F lab/sshd/ssh_config -o UserKnownHostsFile="$C/known_hosts" \
    -p "$PORT" lab || true
  echo "# cat ssh-tt.txt (ssh's standard error)"
  cat "$C/ssh-tt.txt"; } | scrub >"$RAW/$CH-shell.txt"
served
{ header "the log conch-server wrote in that run (server.log)"
  cat "$C/shell-server.log"; } | scrub >"$RAW/$CH-shell-server.txt"

# 9.5: K hashed as a string (chapter 3's trap, on the box's side), 20
# logins (README step 8)
serve 20 "$C/kstring-server.log" "$C/host_ed25519" --log --k-as-string
{ header "20 × ssh -F lab/sshd/ssh_config -o UserKnownHostsFile=lab/out/ch09/known_hosts -p 2223 lab true (conch-server started with --k-as-string)"
  for i in $(seq 1 20); do
    if $SSH true </dev/null 2>"$C/k-$i.err"; then
      echo "login $i: ok"
    else
      echo "login $i: $(head -n 1 "$C/k-$i.err")"
    fi
  done
  echo "# grep 'K, first byte' server.log"
  sleep 0.5
  grep 'K, first byte' "$C/kstring-server.log"; } | scrub >"$RAW/$CH-kstring.txt"
served

# 9.9: conch's client and conch's server, the ledger (README step 9)
LEDGER=$CODE/ch01-what-nikhil-sees/sanwer/ledger-2026-12-14.csv
serve 1 "$C/conch-server.log" "$C/host_ed25519" --log
{ header "CONCH_SEED=$FIXED_SEED cargo run -q --release -- exec --log --known-hosts lab/out/ch09/known_hosts -i lab/sshd/kavya_ed25519 -p 2223 127.0.0.1 cat \$PWD/ch01-what-nikhil-sees/sanwer/ledger-2026-12-14.csv >ledger.csv 2>conch.log; cmp ledger.csv ch01-what-nikhil-sees/sanwer/ledger-2026-12-14.csv && echo same"
  CONCH_SEED=$FIXED_SEED "$CONCH" exec --log --known-hosts "$C/known_hosts" \
    -i "$KEY" -p "$PORT" 127.0.0.1 cat "$LEDGER" </dev/null \
    >"$C/ledger.csv" 2>"$C/conch.log"
  cmp "$C/ledger.csv" "$LEDGER" && echo same
  echo "# cat conch.log"
  cat "$C/conch.log"; } | scrub >"$RAW/$CH-conch.txt"
served
{ header "the log conch-server wrote in that run (server.log)"
  cat "$C/conch-server.log"; } | scrub >"$RAW/$CH-conch-server.txt"

# --- the checks: what the chapter quotes is still there ---
R=$RAW/$CH
grep -q '^conch 0.9.0$' "$R-version.txt"
grep -q '^§9.3 host_ed25519: 36 + 329 + 34 = 399 bytes$' "$R-byhand.txt"
grep -q '^§9.5 4 + 1 + 179 = 184, padding 8: 192 bytes on the wire$' "$R-byhand.txt"
grep -q '^§9.7 USERAUTH_PK_OK sealed: .* = 100 bytes on the wire$' "$R-byhand.txt"
grep -q 'keyfile::tests::writes_ssh_keygen_file ... ok' "$R-test.txt"
grep -q 'keygen::tests::keygen_search_finds_small_pid ... ok' "$R-test.txt"
! grep -q 'FAILED' "$R-test.txt"
FP=$(grep '^The key fingerprint is ' "$R-keygen.txt" | cut -d ' ' -f 5)
grep -q "^256 $FP sanwer-box (ED25519)$" "$R-keygen.txt"
[ "$(grep -c '^ssh-ed25519 ' "$R-keygen.txt")" = 2 ]
grep -q '^399 lab/out/ch09/host_ed25519$' "$R-keygen.txt"
grep -q '^92 lab/out/ch09/host_ed25519.pub$' "$R-keygen.txt"
grep -q '^-rw-------' "$R-keygen.txt"
grep -q '^found it: process id 23517, after 23517 keys' "$R-debian.txt"
[ "$(grep -c "$(cut -d ' ' -f 2 "$C/dhruv_host.pub")" "$R-debian.txt")" = 2 ]
grep -q 'is known and matches the ED25519 host key' "$R-impostor.txt"
grep -q 'Authenticated to 127.0.0.1' "$R-impostor.txt"
grep -q -E '^(Darwin|Linux) ' "$R-exec.txt"
grep -q 'remote software version conch_0.9' "$R-exec.txt"
grep -q 'kex: algorithm: curve25519-sha256' "$R-exec.txt"
grep -q 'Authenticated to 127.0.0.1 (\[127.0.0.1\]:2223) using "publickey"' "$R-exec.txt"
grep -q 'Exit status 0' "$R-exec.txt"
grep -q 'type 60 (USERAUTH_PK_OK)' "$R-exec-server.txt"
grep -q '^Accepted publickey for <you>' "$R-exec-server.txt"
grep -q '"exit-status", want reply no, status 0' "$R-exec-server.txt"
grep -q '^|-' "$R-shell.txt"
# Ubuntu 26.04's tty (uutils coreutils) ends its line with no line break,
# so there the size follows the PTY's name on the same line.
grep -q -e '^|12 64 ' -e '^|/dev/pts/[0-9]*12 64 ' "$R-shell.txt"
! grep -q '^|0 *|$' "$R-shell.txt"
grep -q '"pty-req", want reply yes, TERM xterm-256color, 64 × 12' "$R-shell-server.txt"
# The Mac's ssh sends 51 terminal settings (340 bytes on the wire);
# Ubuntu 26.04's sends 52 (348).
case $(uname -s) in
  Darwin) grep -A1 '"pty-req", want reply yes' "$R-shell-server.txt" | grep -q ', 340 bytes, sealed' ;;
  *) grep -A1 '"pty-req", want reply yes' "$R-shell-server.txt" | grep -q ', [0-9]* bytes, sealed' ;;
esac
grep -q 'window 1048576, max packet 16384' "$R-shell-server.txt"
grep -q 'incorrect signature' "$R-kstring.txt"
grep -q ': ok$' "$R-kstring.txt"
[ "$(grep -c '^login ' "$R-kstring.txt")" = 20 ]
grep -q '^same$' "$R-conch.txt"
grep -q '1832 bytes of standard output' "$R-conch.txt"
grep -A1 '1832 bytes$' "$R-conch-server.txt" | grep -q '1868 bytes, sealed'
# No home folder, login name or host name in a results file.
for f in "$RAW/$CH"-*.txt; do
  if grep -q -e "$HOME" -e "$ME" -e "$HOST" "$f"; then
    echo "$CH: $f names the home folder, the login or the host" >&2
    exit 1
  fi
done
if busy; then echo "$CH: a party is still listening" >&2; exit 1; fi
echo "$CH: all runs match the book (results/raw/$CH-*.txt)"
