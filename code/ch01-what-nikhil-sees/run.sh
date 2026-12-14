#!/bin/sh
# Chapter 1, "What Nikhil sees": reruns every output the chapter quotes into
# results/raw/ch01-*.txt and checks the numbers the text uses. The chapter
# never asks the reader to run this; it is for the book's verifiers.
#   sh code/ch01-what-nikhil-sees/run.sh
# The Mac (or Linux), no sudo, nothing but 127.0.0.1: the Sanwer box on
# 2201, Nikhil's tap on 2230, the lab sshd on 2222. Each party is told how
# many calls to answer (--calls), so it exits by itself; a trap stops
# whatever is left, even when a step fails.
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/../lab/env.sh"
CH=ch01
RAW=$RESULTS/raw
mkdir -p "$RAW" "$OUT/$CH"
cd "$CODE"

listening() { lsof -nP -iTCP:"$1" -sTCP:LISTEN >/dev/null 2>&1; }
# Only this chapter's three ports: another chapter's writer may have its own
# lab sshd elsewhere in 2200-2299.
busy() {
  listening "$PORT_PLAIN" || listening "$PORT_TAP" || listening "$LAB_SSHD_PORT"
}
STARTED_SSHD=
cleanup() {
  pkill -f 'release/conch plain' 2>/dev/null || true
  [ -n "$STARTED_SSHD" ] && sh "$CODE/lab/lab-sshd.sh" stop >/dev/null 2>&1 || true
}
trap cleanup EXIT INT TERM
for _ in 1 2 3 4 5 6 7 8 9 10; do busy || break; sleep 1; done
if busy; then echo "$CH: $PORT_PLAIN, $PORT_TAP or $LAB_SSHD_PORT is busy" >&2; exit 1; fi

nice -n 19 cargo build -q --release -j 2
CONCH="$CARGO_TARGET_DIR/release/conch"
header() {
  printf '# %s\n' "$1"
  if command -v sw_vers >/dev/null; then
    OS="macOS $(sw_vers -productVersion), $(sysctl -n machdep.cpu.brand_string)"
  else
    OS="$(. /etc/os-release && echo "$PRETTY_NAME"), $(uname -m)"
  fi
  echo "# $OS, $(rustc --version), $(ssh -V 2>&1), $(date -u +%Y-%m-%d)"
}
wait_port() {
  for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
    listening "$1" && return 0
    sleep 0.1
  done
  echo "$CH: nothing is listening on $1" >&2
  exit 1
}

# One call through the tap: the box, then Nikhil, then Kavya. NAME names the
# results files; BOXPW is the box's password, KPW the one Kavya types; the
# rest are the tap's flags.
call() {
  NAME=$1 BOXPW=$2 KPW=$3
  shift 3
  { header "cargo run -q --release -- plain serve --password $BOXPW"
    "$CONCH" plain serve --password "$BOXPW" --calls 1; } \
    >"$RAW/$CH-$NAME-box.txt" 2>&1 &
  BOXPID=$!
  wait_port "$PORT_PLAIN"
  { header "cargo run -q --release -- plain tap${*:+ $*}"
    "$CONCH" plain tap --calls 1 "$@"; } >"$RAW/$CH-$NAME-tap.txt" 2>&1 &
  TAPPID=$!
  wait_port "$PORT_TAP"
  { header "cargo run -q --release -- plain run --port 2230 --user kavya \
--password $KPW cat ledger-2026-12-14.csv"
    "$CONCH" plain run --port 2230 --user kavya --password "$KPW" \
      cat ledger-2026-12-14.csv; } >"$RAW/$CH-$NAME-kavya.txt" 2>&1 || true
  wait "$TAPPID" "$BOXPID"
}

{ header "cargo run -q --release -- --version"; "$CONCH" --version; } \
  >"$RAW/$CH-version.txt"
{ header "cargo test -q -p conch"
  nice -n 19 cargo test -q -j 2 -p conch 2>&1 | grep -e 'test result' -e '^running'; } \
  >"$RAW/$CH-test.txt"
{ header "python3 ch01-what-nikhil-sees/byhand.py --answers ($(python3 --version))"
  python3 "$HERE/byhand.py" --answers; } >"$RAW/$CH-byhand.txt"

# 1.4: Kavya fetches the ledger straight from the box
{ header "cargo run -q --release -- plain serve --password doodh-2026"
  "$CONCH" plain serve --password doodh-2026 --calls 1; } \
  >"$RAW/$CH-direct-box.txt" 2>&1 &
BOXPID=$!
wait_port "$PORT_PLAIN"
{ header "cargo run -q --release -- plain run --user kavya --password doodh-2026 \
cat ledger-2026-12-14.csv"
  "$CONCH" plain run --user kavya --password doodh-2026 \
    cat ledger-2026-12-14.csv; } >"$RAW/$CH-direct-kavya.txt" 2>&1
wait "$BOXPID"
# 1.5: the same call through Nikhil's tap
call monday doodh-2026 doodh-2026
# 1.5: Dhruv's fix, a new password on Tuesday morning
call tuesday doodh-1512 doodh-1512
# 1.5: Monday's password on Tuesday: the box refuses it
call refused doodh-1512 doodh-2026
# 1.6: Kavya asks Nikhil to change one payment, and the total with it
call change doodh-2026 doodh-2026 --change 387.63=187.63 --change 16573.32=16373.32

# 1.8 and 1.9: OpenSSH's first line, then what follows it
sh "$CODE/lab/lab-sshd.sh" start >/dev/null
STARTED_SSHD=1
LOGSTART=$(wc -l <"$LAB_SSHD_DIR/sshd.log")
{ header "nc -w 2 127.0.0.1 2222 </dev/null | xxd"
  nc -w 2 127.0.0.1 2222 </dev/null | xxd; } >"$RAW/$CH-nc-version.txt"
{ header "printf 'SSH-2.0-conch_0.1\\r\\n' | nc -w 2 127.0.0.1 2222 | xxd | head -n 3"
  printf 'SSH-2.0-conch_0.1\r\n' | nc -w 2 127.0.0.1 2222 | xxd | head -n 3; } \
  >"$RAW/$CH-nc-binary.txt"
{ header "printf 'SSH-2.0-conch_0.1\\r\\n' | nc -w 2 127.0.0.1 2222 | wc -c"
  printf 'SSH-2.0-conch_0.1\r\n' | nc -w 2 127.0.0.1 2222 | wc -c | tr -d ' '; } \
  >"$RAW/$CH-nc-count.txt"
sleep 0.5
{ header "the lab sshd's log for the three calls above (code/lab/sshd/sshd.log)"
  tail -n "+$((LOGSTART + 1))" "$LAB_SSHD_DIR/sshd.log" |
    grep -e 'Connection from' -e 'remote software version' -e 'kex_exchange' \
      -e 'Connection closed' -e 'compat_banner' || true; } >"$RAW/$CH-sshd-log.txt"
sh "$CODE/lab/lab-sshd.sh" stop >/dev/null
STARTED_SSHD=

# --- the checks: the numbers the chapter quotes are still there ---
f() { echo "$RAW/$CH-$1.txt"; }
grep -q '^conch 0\.1\.0$' "$(f version)"
grep -q 'test result: ok' "$(f test)"
if grep -q 'FAILED' "$(f test)"; then echo "$CH: a test failed" >&2; exit 1; fi
grep -q '^§1.5 K to L: 6 + 11 + 26 = 43 bytes$' "$(f byhand)"
grep -q '^§1.8 .* = 22$' "$(f byhand)"
grep -q 'kavya logged in, ran `cat ledger-2026-12-14.csv`, sent 1832 bytes' "$(f monday-box)"
grep -q '^1,Ramkali Choudhary,7.3,5.9,53.10,387.63$' "$(f monday-kavya)"
grep -q '^total,41 farmers,356.1,,,16573.32$' "$(f monday-kavya)"
grep -q 'Nikhil saw: L to K, 32 bytes' "$(f monday-tap)"
grep -q 'Nikhil saw: K to L, 11 bytes' "$(f monday-tap)"
grep -q '^    doodh-2026\\n$' "$(f monday-tap)"
grep -q 'Nikhil saw: L to K, 1832 bytes' "$(f monday-tap)"
grep -q 'K to L 43 bytes in 3 pieces, L to K 1876 bytes in 4 pieces' "$(f monday-tap)"
grep -q '^    doodh-1512\\n$' "$(f tuesday-tap)"
grep -q 'login incorrect' "$(f refused-kavya)"
grep -q 'login incorrect for "kavya"' "$(f refused-box)"
grep -q '^1,Ramkali Choudhary,7.3,5.9,53.10,187.63$' "$(f change-kavya)"
grep -q '^total,41 farmers,356.1,,,16373.32$' "$(f change-kavya)"
grep -q 'Nikhil changed: 387.63 to 187.63' "$(f change-tap)"
grep -q 'SSH-2.0-OpenSSH_' "$(f nc-version)"
# The version line is 22 bytes from the Mac's OpenSSH 10.5p1; Ubuntu's
# 10.2p1 adds a comment and sends more (Your turn 1). The 1,040 bytes
# after it are the same on both.
VL=$(tail -n +3 "$(f nc-version)" | xxd -r | wc -c | tr -d ' ')
case $(ssh -V 2>&1) in
  OpenSSH_10.5p1*) [ "$VL" = 22 ] ;;
esac
grep -q "^$((VL + 1040))\$" "$(f nc-count)"
tail -n +3 "$(f nc-binary)" | xxd -r | xxd -p | tr -d '\n' |
  grep -q '^5353482d322e302d4f70656e5353485f.*0d0a0000040c'
# Kavya's copies (below the two header lines) are the box's file, unchanged.
tail -n +3 "$(f direct-kavya)" | cmp -s - "$HERE/sanwer/ledger-2026-12-14.csv"
tail -n +3 "$(f monday-kavya)" | cmp -s - "$HERE/sanwer/ledger-2026-12-14.csv"
grep -q 'call from 127.0.0.1:[0-9]*: kavya logged in' "$(f direct-box)"
# No home folder, login name or host name in a results file.
for r in "$RAW/$CH"-*.txt; do
  if grep -q -e "$HOME" -e "$(id -un)" -e "$(hostname -s)" "$r"; then
    echo "$CH: $r names the home folder, the login or the host" >&2
    exit 1
  fi
done
if busy; then echo "$CH: a party is still listening" >&2; exit 1; fi
echo "$CH: all runs match the book (results/raw/$CH-*.txt)"
