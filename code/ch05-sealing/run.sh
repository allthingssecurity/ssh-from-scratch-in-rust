#!/bin/sh
# Chapter 5: reruns every output the chapter quotes into
# results/raw/ch05-*.txt and checks the numbers it prints (from the
# ssh-book folder: sh code/ch05-sealing/run.sh). The chapter does not ask
# you to run it. Follows code/lab/run-template.sh.
#
# conch's random bytes (cookie, padding, its private key for the exchange)
# come from CONCH_SEED, so they repeat. OpenSSH's half of every exchange is
# new in every run, so the keys C and D, and with them every sealed byte,
# are new too: the checks look for sizes and verdicts, not for those bytes.
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/../lab/env.sh"
CH=ch05
RAW=$RESULTS/raw
mkdir -p "$RAW" "$OUT/$CH"
cd "$CODE"
SSHD_PORT=$LAB_SSHD_PORT
TAP=$PORT_TAP
BOX="[127.0.0.1]:$SSHD_PORT"
KH=lab/sshd/known_hosts
LEDGER=ch01-what-nikhil-sees/sanwer/ledger-2026-12-14.csv

busy() {
  for p in "$SSHD_PORT" "$TAP"; do
    lsof -nP -iTCP:"$p" -sTCP:LISTEN >/dev/null 2>&1 && return 0
  done
  return 1
}
STARTED_SSHD=
cleanup() {
  pkill -f "ch05/conch tap $TAP" 2>/dev/null || true
  [ -n "$STARTED_SSHD" ] && sh "$CODE/lab/lab-sshd.sh" stop >/dev/null 2>&1 || true
}
trap cleanup EXIT INT TERM
for _ in 1 2 3 4 5 6 7 8 9 10; do busy || break; sleep 1; done
if busy; then echo "$CH: port $SSHD_PORT or $TAP is busy" >&2; exit 1; fi

# Another chapter's writer may build its own conch into the same shared
# target/ at any moment, so this chapter runs its own copy, checked by
# its version.
own_conch() {
  for _ in 1 2 3; do
    nice -n 19 cargo build -q --release -j 2 --manifest-path "$CODE/Cargo.toml"
    mkdir -p "$OUT/$CH"
    cp "$CARGO_TARGET_DIR/release/conch" "$OUT/$CH/conch"
    if [ "$("$OUT/$CH/conch" --version)" = "conch 0.5.0" ]; then
      CONCH="$OUT/$CH/conch"
      return 0
    fi
    sleep 2
  done
  echo "$CH: target/release/conch is not conch 0.5.0" >&2
  exit 1
}
own_conch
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
mark() { MARK=$(wc -l <"$LOG"); }
since() { sleep 0.5; tail -n +"$((MARK + 1))" "$LOG" | grep -E "$1" || true; }
# The tap in the background, until it has passed one connection.
tap_start() {
  "$CONCH" tap "$TAP" "$SSHD_PORT" "$@" >"$OUT/$CH/tap.txt" 2>&1 &
  TAP_PID=$!
  for _ in 1 2 3 4 5 6 7 8 9 10; do
    lsof -nP -iTCP:"$TAP" -sTCP:LISTEN >/dev/null 2>&1 && return 0
    sleep 0.2
  done
  echo "$CH: the tap did not start" >&2
  exit 1
}

{ header "cargo run -q --release -- --version"; "$CONCH" --version; } \
  >"$RAW/$CH-version.txt"
{ header "python3 code/ch05-sealing/byhand.py --answers ($(python3 --version))"
  python3 "$HERE/byhand.py" --answers; } >"$RAW/$CH-byhand.txt"

# 5.3 to 5.6: RFC 8439's values and the draft's worked packet
{ header "cargo test -q --release -p conch -- chacha20 poly1305 chachapoly"
  nice -n 19 cargo test -q --release -j 2 -p conch -- chacha20 poly1305 chachapoly 2>&1 |
    grep -v -e '^$' -e 'Finished' -e 'Running' -e 'Compiling'; } >"$RAW/$CH-test.txt"

sh "$CODE/lab/lab-sshd.sh" start >/dev/null
STARTED_SSHD=1
export CONCH_SEED=$FIXED_SEED

# 5.7, 5.8, 5.12: first light, and what the box logged
mark
{ header "CONCH_SEED=$FIXED_SEED cargo run -q --release -- client --log --known-hosts $KH 127.0.0.1:$SSHD_PORT"
  "$CONCH" client --log --known-hosts "$KH" "127.0.0.1:$SSHD_PORT"; } >"$RAW/$CH-client.txt"
{ header "grep -E 'NEWKEYS|KEX done|disconnect|Disconnected|audit' code/lab/sshd/sshd.log (that connection)"
  since 'NEWKEYS|KEX done|isconnect|audit_event'; } >"$RAW/$CH-sshd.txt"

# 5.9: the same through Nikhil's tap, which keeps every byte it passed
tap_start --capture "$OUT/$CH/capture-conch.bin"
"$CONCH" client --known-hosts "$KH" --host-key-alias "$BOX" "127.0.0.1:$TAP" \
  >"$OUT/$CH/client-tapped.txt"
wait "$TAP_PID"
{ header "cargo run -q --release -- tap $TAP $SSHD_PORT --capture capture.bin (and conch's client through it, README step 4)"
  cat "$OUT/$CH/tap.txt"
  echo "--- run.sh: \"ssh-userauth\" in the $(wc -c <"$OUT/$CH/capture-conch.bin" | tr -d ' ') bytes the tap kept: $(grep -c -a 'ssh-userauth' "$OUT/$CH/capture-conch.bin" || true) times"; } \
  >"$RAW/$CH-tap.txt"

# 5.9: OpenSSH's own ssh fetches the ledger through the tap
tap_start --capture "$OUT/$CH/capture-ssh.bin"
ssh -F "$LAB_SSHD_DIR/ssh_config" -p "$TAP" -o HostKeyAlias="$BOX" \
  -o KexAlgorithms=curve25519-sha256 lab cat "$CODE/$LEDGER" >"$OUT/$CH/ledger.csv"
wait "$TAP_PID"
{ header "cargo run -q --release -- tap $TAP $SSHD_PORT --capture capture.bin (and README step 5's ssh ... cat the ledger)"
  sed -n '/^The login table/,$p' "$OUT/$CH/tap.txt"
  echo "--- run.sh: the ledger arrived: $(wc -c <"$OUT/$CH/ledger.csv" | tr -d ' ') bytes, the same as the file: $(cmp -s "$LEDGER" "$OUT/$CH/ledger.csv" && echo yes || echo NO)"
  echo "--- run.sh: \"Ramkali\" in the ledger: $(grep -c Ramkali "$LEDGER") times; in the $(wc -c <"$OUT/$CH/capture-ssh.bin" | tr -d ' ') bytes the tap kept: $(grep -c -a Ramkali "$OUT/$CH/capture-ssh.bin" || true) times"; } \
  >"$RAW/$CH-tap-ssh.txt"

# 5.10: Nikhil flips the lowest bit of sealed byte 21 (the h of ssh-userauth)
tap_start --flip 21
mark
{ header "CONCH_SEED=$FIXED_SEED cargo run -q --release -- client --log --known-hosts $KH --host-key-alias '$BOX' 127.0.0.1:$TAP"
  "$CONCH" client --log --known-hosts "$KH" --host-key-alias "$BOX" "127.0.0.1:$TAP" 2>&1 || true; } \
  >"$RAW/$CH-flip-client.txt"
wait "$TAP_PID"
{ header "cargo run -q --release -- tap $TAP $SSHD_PORT --flip 21 (README step 6)"
  cat "$OUT/$CH/tap.txt"; } >"$RAW/$CH-flip-tap.txt"
{ header "grep -E 'NEWKEYS|KEX done|fatal|isconnect|audit' code/lab/sshd/sshd.log (that connection)"
  since 'KEX done|fatal|Bad packet|isconnect|audit_event'; } >"$RAW/$CH-flip-sshd.txt"

# 5.11: Dhruv's count from zero
mark
{ header "CONCH_SEED=$FIXED_SEED cargo run -q --release -- client --seq-from-zero --known-hosts $KH 127.0.0.1:$SSHD_PORT"
  "$CONCH" client --seq-from-zero --known-hosts "$KH" "127.0.0.1:$SSHD_PORT" 2>&1 || true; } \
  >"$RAW/$CH-dhruv.txt"
{ header "grep -E 'KEX done|Bad packet|fatal|audit' code/lab/sshd/sshd.log (that connection)"
  since 'KEX done|fatal|Bad packet|isconnect|audit_event'; } >"$RAW/$CH-dhruv-sshd.txt"

sh "$CODE/lab/lab-sshd.sh" stop >/dev/null
STARTED_SSHD=

# --- the checks: the numbers the chapter quotes are still there ---
grep -q '^conch 0.5.0$' "$RAW/$CH-version.txt"
grep -q "the same as the draft's Figure 18: True$" "$RAW/$CH-byhand.txt"
grep -q '^§5.8 4 + 24 = 28 bytes sealed, + 16 of tag = 44 bytes on the wire$' "$RAW/$CH-byhand.txt"
grep -q 'test result: ok' "$RAW/$CH-test.txt"
if grep -q -e FAILED -e panicked "$RAW/$CH-test.txt"; then
  echo "$CH: a test failed" >&2; exit 1
fi
grep -q 'test result: ok. 2[0-9] passed' "$RAW/$CH-test.txt"
C=$RAW/$CH-client.txt
grep -q -- '-> type 21 (NEWKEYS), 16 bytes (length 12, padding 10, payload 1, MAC 0), sequence number 2' "$C"
grep -q -- '<- type 21 (NEWKEYS), 16 bytes (length 12, padding 10, payload 1, MAC 0), sequence number 2' "$C"
grep -q -- '-> type 5 (SERVICE_REQUEST), sequence number 3' "$C"
grep -q -- '<- type 6 (SERVICE_ACCEPT), sequence number 3' "$C"
grep -q 'on the wire      44 bytes: 28 sealed + 16 of tag; tag good, opened' "$C"
grep -q 'opened: type 6 (SERVICE_ACCEPT), service "ssh-userauth"' "$C"
grep -q 'on the wire      68 bytes: 52 sealed + 16 of tag' "$C"
grep -q '00 00 00 18 06 05 00 00 00 0c 73 73 68 2d 75 73' "$C"
grep -q 'KEX done' "$RAW/$CH-sshd.txt"
grep -q 'Received disconnect from 127.0.0.1 port [0-9]*:11: conch has no name to give yet \[preauth\]' "$RAW/$CH-sshd.txt"
# macOS's sshd writes this audit line; Ubuntu's writes "unhandled event 12".
case $(uname -s) in
  Darwin) grep -q 'connection closed without authentication' "$RAW/$CH-sshd.txt" ;;
esac
grep -q 'K to L, 16 bytes, type 21 (NEWKEYS)' "$RAW/$CH-tap.txt"
grep -q 'K to L, 44 sealed bytes in one read' "$RAW/$CH-tap.txt"
grep -q '"ssh-userauth" in the [0-9]* bytes the tap kept: 0 times' "$RAW/$CH-tap.txt"
[ "$(grep -c ': match$' "$RAW/$CH-tap.txt")" = 2 ]
[ "$(grep -c ': match$' "$RAW/$CH-tap-ssh.txt")" = 2 ]
grep -q 'the same as the file: yes' "$RAW/$CH-tap-ssh.txt"
grep -q 'in the [0-9]* bytes the tap kept: 0 times' "$RAW/$CH-tap-ssh.txt"
grep -q 'Nikhil changed: sealed byte 21 from K' "$RAW/$CH-flip-tap.txt"
grep -q 'the server closed the connection' "$RAW/$CH-flip-client.txt"
grep -q 'message authentication code incorrect' "$RAW/$CH-flip-sshd.txt"
grep -q 'counted again from 0' "$RAW/$CH-dhruv.txt"
# conch's prediction of the box's misreading, and the box's log, agree
want=$(sed -n 's/.*its first 4 bytes read as a length of \([0-9]*\)$/\1/p' "$RAW/$CH-dhruv.txt")
[ -n "$want" ]
grep -q "Bad packet length $want\\." "$RAW/$CH-dhruv-sshd.txt"
# No home folder, login name or host name in a results file.
for f in "$RAW/$CH"-*.txt; do
  if grep -q -e "$HOME" -e "$(id -un)" -e "$(hostname -s)" "$f"; then
    echo "$CH: $f names the home folder, the login or the host" >&2
    exit 1
  fi
done
if busy; then echo "$CH: a party is still listening" >&2; exit 1; fi
echo "$CH: all runs match the book (results/raw/$CH-*.txt)"
