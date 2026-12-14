#!/bin/sh
# Chapter 3: reruns every output the chapter quotes into
# results/raw/ch03-*.txt and checks the numbers it prints (from the
# ssh-book folder: sh code/ch03-shared-secret/run.sh). The chapter does not
# ask you to run it. Follows code/lab/run-template.sh.
#
# conch's random bytes (cookie, padding, its private key for the exchange)
# come from CONCH_SEED, so they repeat. OpenSSH's half of every exchange is
# new in every run, so the shared secret, H and the six keys are new too:
# the checks look for verdicts and sizes, not for those values. The golden
# login (golden.txt, results/raw/ch03-golden-*.txt) was saved once by
# compare.sh and is checked again here by cargo test and byhand.py.
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/../lab/env.sh"
CH=ch03
RAW=$RESULTS/raw
mkdir -p "$RAW" "$OUT/$CH"
cd "$CODE"
SSHD_PORT=$LAB_SSHD_PORT
TAP=$PORT_TAP
DEBUG_PORT=${DEBUG_SSHD_PORT:-2241}
LEDGER=ch01-what-nikhil-sees/sanwer/ledger-2026-12-14.csv

busy() {
  for p in "$SSHD_PORT" "$TAP" "$DEBUG_PORT"; do
    lsof -nP -iTCP:"$p" -sTCP:LISTEN >/dev/null 2>&1 && return 0
  done
  return 1
}
STARTED_SSHD=
cleanup() {
  pkill -f "ch03/conch tap $TAP" 2>/dev/null || true
  [ -n "$STARTED_SSHD" ] && sh "$CODE/lab/lab-sshd.sh" stop >/dev/null 2>&1 || true
}
trap cleanup EXIT INT TERM
for _ in 1 2 3 4 5 6 7 8 9 10; do busy || break; sleep 1; done
if busy; then echo "$CH: port $SSHD_PORT, $TAP or $DEBUG_PORT is busy" >&2; exit 1; fi

# Another chapter's writer may build its own conch into the same shared
# target/ at any moment, so this chapter runs its own copy, checked by
# its version.
own_conch() {
  for _ in 1 2 3; do
    nice -n 19 cargo build -q --release -j 2 --manifest-path "$CODE/Cargo.toml"
    mkdir -p "$OUT/ch03"
    cp "$CARGO_TARGET_DIR/release/conch" "$OUT/ch03/conch"
    if [ "$("$OUT/ch03/conch" --version)" = "conch 0.3.0" ]; then
      CONCH="$OUT/ch03/conch"
      return 0
    fi
    sleep 2
  done
  echo "ch03: target/release/conch is not conch 0.3.0" >&2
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

{ header "cargo run -q --release -- --version"; "$CONCH" --version; } \
  >"$RAW/$CH-version.txt"
{ header "python3 code/ch03-shared-secret/byhand.py --answers ($(python3 --version))"
  python3 "$HERE/byhand.py" --answers; } >"$RAW/$CH-byhand.txt"

# 3.3, 3.4, 3.8: the published values (RFC 7748, FIPS 180-4) and the
# golden login, in cargo test
{ header "cargo test -q --release -p conch -- x25519 sha256 kex"
  nice -n 19 cargo test -q --release -j 2 -p conch -- x25519 sha256 kex 2>&1 |
    grep -v -e '^$' -e 'Finished' -e 'Running' -e 'Compiling'; } >"$RAW/$CH-test.txt"

# 3.4: SHA-256 of the ledger, three ways, and of Nikhil's changed copy
if command -v shasum >/dev/null; then SHASUM="shasum -a 256"; else SHASUM=sha256sum; fi
sed -e 's/387\.63/187.63/' -e 's/16573\.32/16373.32/' "$LEDGER" >"$OUT/$CH/ledger-changed.csv"
{ header "cargo run -q --release -- sha256 $LEDGER; $SHASUM ...; python3 hashlib"
  "$CONCH" sha256 "$LEDGER"
  $SHASUM "$LEDGER"
  python3 -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest() + "  " + sys.argv[1] + " (python3 hashlib)")' "$LEDGER"
  echo "Nikhil's copy (387.63 -> 187.63, 16573.32 -> 16373.32):"
  (cd "$OUT/$CH" && "$CONCH" sha256 ledger-changed.csv); } >"$RAW/$CH-sha256-ledger.txt"
# Every length from 0 to 200 bytes, against python3's hashlib: the
# padding's three cases (room in the last block, exactly full, a new one).
{ header "conch sha256 against python3 hashlib, messages of 0 to 200 bytes (run.sh)"
  same=0
  n=0
  # (head -c 0 is refused on macOS, so dd cuts the bytes)
  while [ "$n" -le 200 ]; do
    ours=$(dd if="$LEDGER" bs=1 count="$n" 2>/dev/null | "$CONCH" sha256 | cut -d ' ' -f 1)
    theirs=$(dd if="$LEDGER" bs=1 count="$n" 2>/dev/null | python3 -c 'import hashlib,sys; print(hashlib.sha256(sys.stdin.buffer.read()).hexdigest())')
    [ "$ours" = "$theirs" ] && same=$((same + 1))
    n=$((n + 1))
  done
  echo "the first 0 to 200 bytes of the ledger: $same of 201 hashes the same as hashlib's"; } \
  >"$RAW/$CH-sha256-lengths.txt"

# 3.5 to 3.7: conch's client and the lab sshd, which logs at DEBUG3 here
LAB_SSHD_LOGLEVEL=DEBUG3 sh "$CODE/lab/lab-sshd.sh" start >/dev/null
STARTED_SSHD=1
export CONCH_SEED=$FIXED_SEED
mark
{ header "CONCH_SEED=$FIXED_SEED cargo run -q --release -- client --log 127.0.0.1:$SSHD_PORT"
  "$CONCH" client --log "127.0.0.1:$SSHD_PORT"; } >"$RAW/$CH-client.txt"
H=$(sed -n '/^  H  /,/^  session/p' "$RAW/$CH-client.txt" | grep -v session |
  sed 's/^  H  //' | tr -d ' \n')
{ header "grep -E 'KEX|kex|hash|sign|NEWKEYS' code/lab/sshd/sshd.log (the lab sshd at LogLevel DEBUG3, that connection)"
  since 'KEX|kex: |hash|sign|NEWKEYS|Connection closed'
  echo "--- run.sh: the connection's lines at DEBUG3: $(tail -n +"$((MARK + 1))" "$LOG" | wc -l | tr -d ' ')"
  short=$(echo "$H" | cut -c 1-8)
  spaced=$(echo "$H" | cut -c 1-8 | sed 's/../& /g; s/ $//')
  hits=$(tail -n +"$((MARK + 1))" "$LOG" | grep -c -i -e "$short" -e "$spaced" || true)
  echo "--- run.sh: lines holding H's first 4 bytes ($spaced): $hits"; } \
  >"$RAW/$CH-sshd-debug3.txt"

# 3.10: OpenSSH's own ssh through the tap, with the method conch uses
"$CONCH" tap "$TAP" "$SSHD_PORT" >"$OUT/$CH/tap.txt" 2>&1 &
TAP_PID=$!
for _ in 1 2 3 4 5 6 7 8 9 10; do
  lsof -nP -iTCP:"$TAP" -sTCP:LISTEN >/dev/null 2>&1 && break
  sleep 0.2
done
ssh -F "$LAB_SSHD_DIR/ssh_config" -p "$TAP" -o HostKeyAlias="[127.0.0.1]:$SSHD_PORT" \
  -o KexAlgorithms=curve25519-sha256 lab cat "$CODE/$LEDGER" >"$OUT/$CH/ledger.csv"
wait "$TAP_PID"
{ header "cargo run -q --release -- tap $TAP $SSHD_PORT (and README step 6's ssh -o KexAlgorithms=curve25519-sha256)"
  cat "$OUT/$CH/tap.txt"; } >"$RAW/$CH-tap.txt"
{ header "wc -c (the ledger before and after the trip)"
  echo "sent by the box: $(wc -c <"$LEDGER" | tr -d ' ') bytes"
  echo "arrived: $(wc -c <"$OUT/$CH/ledger.csv" | tr -d ' ') bytes"
  cmp -s "$LEDGER" "$OUT/$CH/ledger.csv" && echo "the same bytes: yes"; } \
  >"$RAW/$CH-ledger.txt"
sh "$CODE/lab/lab-sshd.sh" stop >/dev/null
STARTED_SSHD=

# 3.8 and 3.9: OpenSSH built with its key-exchange dumps, against conch
{ header "sh ch03-shared-secret/compare.sh"
  sh "$HERE/compare.sh" 1 2>&1 | grep -v '^compare: '; } >"$RAW/$CH-compare.txt"
{ header "sh ch03-shared-secret/compare.sh 20"
  sh "$HERE/compare.sh" 20 2>&1 | grep -v '^compare: '; } >"$RAW/$CH-compare-20.txt"
{ header "sh ch03-shared-secret/compare.sh 20 --k-as-string"
  sh "$HERE/compare.sh" 20 --k-as-string 2>&1 | grep -v '^compare: '; } >"$RAW/$CH-dhruv-20.txt"

# --- the checks: the numbers the chapter quotes are still there ---
grep -q '^conch 0.3.0$' "$RAW/$CH-version.txt"
grep -q '^§3.2 Kavya from Lakhan.s 8, 7 steps: 8, 13, 2, 16, 9, 4, 15$' "$RAW/$CH-byhand.txt"
grep -q '^§3.5 KEX_ECDH_REPLY payload 1 + 55 + 36 + 87 = 179; 4 + 1 + 179 = 184; padding 8; 192 bytes$' "$RAW/$CH-byhand.txt"
[ "$(grep -c "OpenSSH's: True" "$RAW/$CH-byhand.txt")" = 9 ]
grep -q "Dhruv's way (K as a 36-byte string): H = .*OpenSSH's: False" "$RAW/$CH-byhand.txt"
grep -q 'test result: ok' "$RAW/$CH-test.txt"
if grep -q -e FAILED -e panicked "$RAW/$CH-test.txt"; then
  echo "$CH: a test failed" >&2; exit 1
fi
[ "$(grep -c '^ffa46e476c73cdd1852790a2187ffd07eea9cd6b6f16d857beb3d4391c75d564 ' "$RAW/$CH-sha256-ledger.txt")" = 3 ]
grep -q '^7e6f0ff3e6a3b119ce2b338dca326a43af56ec2c487fded94265bd96e6176da4  ledger-changed.csv$' "$RAW/$CH-sha256-ledger.txt"
grep -q ': 201 of 201 hashes the same' "$RAW/$CH-sha256-lengths.txt"
grep -q 'type 30 (KEX_ECDH_INIT), 48 bytes (length 44, padding 6, payload 37, MAC 0)' "$RAW/$CH-client.txt"
grep -q 'type 31 (KEX_ECDH_REPLY), 192 bytes (length 188, padding 8, payload 179, MAC 0)' "$RAW/$CH-client.txt"
grep -q '^   Q_C, conch.s public key    93 ef 13 53 fa ca 3a 8a 29 d3 40 9f b2 f2 2b 1a$' "$RAW/$CH-client.txt"
# V_S is the box's own version line: 20 bytes from the Mac's OpenSSH
# 10.5p1, 40 from Ubuntu 26.04's 10.2p1, and H's input grows with it.
case $(ssh -V 2>&1) in
  OpenSSH_10.5p1*) grep -q 'SHA-256 of 139[89] bytes (4 + 17) + (4 + 20) + (4 + 156) + (4 + 1026) + (4 + 51)' "$RAW/$CH-client.txt" ;;
  *) grep -q 'SHA-256 of [0-9]* bytes (4 + 17) + (4 + [0-9]*) + (4 + 156) + (4 + 1026) + (4 + 51)' "$RAW/$CH-client.txt" ;;
esac
grep -q 'NOT CHECKED' "$RAW/$CH-client.txt"
grep -q 'mm_answer_sign: ssh-ed25519 KEX signature len=83' "$RAW/$CH-sshd-debug3.txt"
grep -q "lines holding H's first 4 bytes (.*): 0$" "$RAW/$CH-sshd-debug3.txt"
grep -q 'K to L, 48 bytes, type 30 (KEX_ECDH_INIT)' "$RAW/$CH-tap.txt"
grep -q 'L to K, 192 bytes, type 31 (KEX_ECDH_REPLY)' "$RAW/$CH-tap.txt"
[ "$(grep -c ': match$' "$RAW/$CH-tap.txt")" = 2 ]
grep -q '^the same bytes: yes$' "$RAW/$CH-ledger.txt"
grep -q '^12 of 12 fields the same$' "$RAW/$CH-compare.txt"
grep -q '^20 of 20 logins: ' "$RAW/$CH-compare-20.txt"
# Dhruv's way: every login whose X25519 result starts at 80 or above differs
if grep -E 'starts [89a-f].*the same$' "$RAW/$CH-dhruv-20.txt"; then
  echo "$CH: a login with K's top bit set matched Dhruv's way" >&2; exit 1
fi
grep -q 'H DIFFERENT' "$RAW/$CH-dhruv-20.txt"
# No home folder, login name or host name in a results file.
for f in "$RAW/$CH"-*.txt; do
  if grep -q -e "$HOME" -e "$(id -un)" -e "$(hostname -s)" "$f"; then
    echo "$CH: $f names the home folder, the login or the host" >&2
    exit 1
  fi
done
if busy; then echo "$CH: a party is still listening" >&2; exit 1; fi
echo "$CH: all runs match the book (results/raw/$CH-*.txt)"
