#!/bin/sh
# Chapter 2: reruns every output the chapter quotes into
# results/raw/ch02-*.txt and checks the numbers it prints (from the
# ssh-book folder: sh code/ch02-packets/run.sh). The chapter does not ask
# you to run it. Follows code/lab/run-template.sh.
#
# conch's random bytes (its KEXINIT cookie and padding) come from
# CONCH_SEED here, so they repeat; OpenSSH's cookie and the client's
# port number are new in every run.
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/../lab/env.sh"
CH=ch02
RAW=$RESULTS/raw
mkdir -p "$RAW" "$OUT/$CH"
cd "$CODE"
SSHD_PORT=$LAB_SSHD_PORT
TAP=$PORT_TAP
LEDGER=ch01-what-nikhil-sees/sanwer/ledger-2026-12-14.csv

busy() {
  lsof -nP -iTCP:"$SSHD_PORT" -sTCP:LISTEN >/dev/null 2>&1 ||
    lsof -nP -iTCP:"$TAP" -sTCP:LISTEN >/dev/null 2>&1
}
STARTED_SSHD=
cleanup() {
  pkill -f "release/conch tap $TAP" 2>/dev/null || true
  [ -n "$STARTED_SSHD" ] && sh "$CODE/lab/lab-sshd.sh" stop >/dev/null 2>&1 || true
}
trap cleanup EXIT INT TERM
for _ in 1 2 3 4 5 6 7 8 9 10; do busy || break; sleep 1; done
if busy; then echo "$CH: port $SSHD_PORT or $TAP is busy" >&2; exit 1; fi

nice -n 19 cargo build -q --release -j 2
CONCH="$CARGO_TARGET_DIR/release/conch"
header() {
  echo "# $1"
  if command -v sw_vers >/dev/null; then
    OS="macOS $(sw_vers -productVersion), $(sysctl -n machdep.cpu.brand_string)"
  else
    OS="$(. /etc/os-release && echo "$PRETTY_NAME"), $(uname -m)"
  fi
  echo "# $OS, $(rustc --version), $(ssh -V 2>&1), $(date -u +%Y-%m-%d)"
}
LOG=$LAB_SSHD_DIR/sshd.log
# The lab sshd's log lines written since mark() was called.
mark() { MARK=$(wc -l <"$LOG"); }
since() { sleep 0.5; tail -n +"$((MARK + 1))" "$LOG" | grep -E "$1" || true; }

{ header "cargo run -q --release -- --version"; "$CONCH" --version; } \
  >"$RAW/$CH-version.txt"
{ header "python3 code/ch02-packets/byhand.py --answers ($(python3 --version))"
  python3 "$HERE/byhand.py" --answers; } >"$RAW/$CH-byhand.txt"

sh "$CODE/lab/lab-sshd.sh" start >/dev/null
STARTED_SSHD=1
export CONCH_SEED=$FIXED_SEED

# 2.4 and 2.5: read the server's KEXINIT, send ours, agree on names
mark
{ header "CONCH_SEED=$FIXED_SEED cargo run -q --release -- client --log 127.0.0.1:$SSHD_PORT"
  "$CONCH" client --log "127.0.0.1:$SSHD_PORT"; } >"$RAW/$CH-client.txt"
{ header "grep -E 'kex:|expecting|Connection closed' code/lab/sshd/sshd.log (the lines of that connection)"
  since 'kex: |expecting|Connection closed'; } >"$RAW/$CH-sshd-agree.txt"

# 2.6: Dhruv's fix, no padding
mark
{ header "CONCH_SEED=$FIXED_SEED cargo run -q --release -- client --log --no-padding 127.0.0.1:$SSHD_PORT"
  "$CONCH" client --log --no-padding "127.0.0.1:$SSHD_PORT" 2>&1 || echo "(exit status $?)"; } \
  >"$RAW/$CH-nopadding.txt"
{ header "grep -E 'padding|fatal' code/lab/sshd/sshd.log (the lines of that connection)"
  since 'padding|fatal'; } >"$RAW/$CH-sshd-nopadding.txt"

# 2.7: OpenSSH's own login, through the tap
"$CONCH" tap "$TAP" "$SSHD_PORT" >"$OUT/$CH/tap.txt" 2>&1 &
TAP_PID=$!
for _ in 1 2 3 4 5 6 7 8 9 10; do
  lsof -nP -iTCP:"$TAP" -sTCP:LISTEN >/dev/null 2>&1 && break
  sleep 0.2
done
ssh -F "$LAB_SSHD_DIR/ssh_config" -p "$TAP" -o HostKeyAlias="[127.0.0.1]:$SSHD_PORT" \
  lab cat "$CODE/$LEDGER" >"$OUT/$CH/ledger.csv"
wait "$TAP_PID"
{ header "cargo run -q --release -- tap $TAP $SSHD_PORT (and, in a second terminal, README step 4's ssh)"
  cat "$OUT/$CH/tap.txt"; } >"$RAW/$CH-tap.txt"
{ header "wc -c (the ledger before and after the trip)"
  echo "sent by the box: $(wc -c <"$LEDGER" | tr -d ' ') bytes"
  echo "arrived: $(wc -c <"$OUT/$CH/ledger.csv" | tr -d ' ') bytes"
  cmp -s "$LEDGER" "$OUT/$CH/ledger.csv" && echo "the same bytes: yes"; } \
  >"$RAW/$CH-ledger.txt"

sh "$CODE/lab/lab-sshd.sh" stop >/dev/null
STARTED_SSHD=

# --- the checks: the numbers the chapter quotes are still there ---
grep -q '^conch 0.2.0$' "$RAW/$CH-version.txt"
grep -q '^§2.4 ten lists: 1004; 1 + 16 + 1004 + 1 + 4 = 1026$' "$RAW/$CH-byhand.txt"
grep -q 'type 20 (KEXINIT), 1040 bytes (length 1036, padding 9, payload 1026, MAC 0)' "$RAW/$CH-client.txt"
grep -q 'type 20 (KEXINIT), 168 bytes (length 164, padding 7, payload 156, MAC 0)' "$RAW/$CH-client.txt"
grep -q '^  key exchange   curve25519-sha256$' "$RAW/$CH-client.txt"
grep -q 'sent nothing more' "$RAW/$CH-client.txt"
grep -q 'kex: algorithm: curve25519-sha256' "$RAW/$CH-sshd-agree.txt"
grep -q 'kex: host key algorithm: ssh-ed25519' "$RAW/$CH-sshd-agree.txt"
grep -q 'client->server cipher: chacha20-poly1305@openssh.com MAC: <implicit> compression: none' \
  "$RAW/$CH-sshd-agree.txt"
grep -q 'expecting SSH2_MSG_KEX_ECDH_INIT' "$RAW/$CH-sshd-agree.txt"
grep -q '161 bytes (length 157, padding 0, payload 156, MAC 0)' "$RAW/$CH-nopadding.txt"
grep -q 'closed the connection' "$RAW/$CH-nopadding.txt"
grep -q 'padding error: need 153 block 8 mod 1' "$RAW/$CH-sshd-nopadding.txt"
grep -q 'L to K, 1040 bytes, type 20 (KEXINIT)' "$RAW/$CH-tap.txt"
# OpenSSH's own client menu is 1,672 bytes from the Mac's 10.5p1; another
# version sends its own size (Ubuntu 26.04's 10.2p1: 1,568).
case $(ssh -V 2>&1) in
  OpenSSH_10.5p1*) grep -q 'K to L, 1672 bytes, type 20 (KEXINIT)' "$RAW/$CH-tap.txt" ;;
  *) grep -q 'K to L, [0-9]* bytes, type 20 (KEXINIT)' "$RAW/$CH-tap.txt" ;;
esac
[ "$(grep -c ': match$' "$RAW/$CH-tap.txt")" = 2 ]
grep -q '^the same bytes: yes$' "$RAW/$CH-ledger.txt"
# No home folder, login name or host name in a results file.
for f in "$RAW/$CH"-*.txt; do
  if grep -q -e "$HOME" -e "$(id -un)" -e "$(hostname -s)" "$f"; then
    echo "$CH: $f names the home folder, the login or the host" >&2
    exit 1
  fi
done
if busy; then echo "$CH: a party is still listening" >&2; exit 1; fi
echo "$CH: all runs match the book (results/raw/$CH-*.txt)"
