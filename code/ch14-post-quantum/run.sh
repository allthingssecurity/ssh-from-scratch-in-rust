#!/bin/sh
# Chapter 14: reruns every output the chapter quotes into
# results/raw/ch14-*.txt and checks what it prints (from the ssh-book
# folder: sh code/ch14-post-quantum/run.sh). The chapter does not ask you
# to run it. Follows code/lab/run-template.sh.
#
# Parties, each a process on this Mac: the lab sshd (OpenSSH) on
# LAB_SSHD_PORT (2222, or the port code/lab/sshd/port names), which plays
# Lakhan's box; conch-server on PORT_CONCH (2223); the tap on PORT_TAP
# (2230); and compare.sh's OpenSSH built with its key-exchange dumps, on
# DEBUG_SSHD_PORT (2241), one login at a time.
#
# What differs in every run: OpenSSH's half of every exchange (so its
# keys, K, H and the six keys, and which logins Dhruv's way breaks), the
# host key in lab/out/ch14/ if that folder is new, and every time. The
# scrub writes the login <you>, the host <host>, the code folder
# <code folder>, and cuts the ports.
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/../lab/env.sh"
CH=ch14
RAW=$RESULTS/raw
R=$RAW/$CH
mkdir -p "$RAW" "$OUT/$CH"
cd "$CODE"
PORT=$PORT_CONCH
LAB=$LAB_SSHD_PORT
TAP=$PORT_TAP
DEBUG=${DEBUG_SSHD_PORT:-2241}
ME=$(id -un)
HOST=$(hostname -s)
O=lab/out/$CH
LEDGER=ch01-what-nikhil-sees/sanwer/ledger-2026-12-14.csv
KEY=lab/sshd/kavya_ed25519

busy() { lsof -nP -iTCP:"$1" -sTCP:LISTEN >/dev/null 2>&1; }
SERVER= TAPPID= STARTED_SSHD=
cleanup() {
  [ -n "$SERVER" ] && kill "$SERVER" 2>/dev/null || true
  [ -n "$TAPPID" ] && kill "$TAPPID" 2>/dev/null || true
  [ -n "$STARTED_SSHD" ] && sh lab/lab-sshd.sh stop >/dev/null 2>&1 || true
}
trap cleanup EXIT INT TERM
for p in "$PORT" "$TAP" "$DEBUG"; do
  for _ in 1 2 3 4 5 6 7 8 9 10; do busy "$p" || break; sleep 1; done
  if busy "$p"; then echo "$CH: port $p is busy" >&2; exit 1; fi
done

nice -n 19 cargo build -q --release -j 2
# A private copy: the shared target/ may be rebuilt by another checkout
# while this script runs. rm first: on macOS, writing over a binary that
# a process is running gets the next process killed.
rm -f "$O/conch"
cp "$CARGO_TARGET_DIR/release/conch" "$O/conch"
"$O/conch" --version | grep -qx 'conch 0.14.0' || {
  echo "$CH: target/release/conch is not 0.14.0 (another checkout rebuilt it?)" >&2
  exit 1
}
CONCH=$O/conch
header() {
  echo "# $1"
  if command -v sw_vers >/dev/null; then
    OS="macOS $(sw_vers -productVersion), $(sysctl -n machdep.cpu.brand_string)"
  else
    OS="$(. /etc/os-release && echo "$PRETTY_NAME"), $(uname -m)"
  fi
  echo "# $OS, $(rustc --version), $(ssh -V 2>&1), $(date -u +%Y-%m-%d)"
}
# Names, folders and ports out of everything saved.
scrub() {
  ME=$ME HOST=$HOST CODEDIR=$CODE HOMEDIR=$HOME \
    perl -pe 's/\Q$ENV{CODEDIR}\E/<code folder>/g; s/\Q$ENV{HOMEDIR}\E/~/g;
      s/\b\Q$ENV{ME}\E\b/<you>/g; s/\b\Q$ENV{HOST}\E\b/<host>/g;
      s/127\.0\.0\.1:\d+/127.0.0.1:.../g; s/\[127\.0\.0\.1\]:\d+/[127.0.0.1]:.../g;
      s/\bport \d+/port .../g;'
}
now() { python3 -c 'import time; print("%.4f" % time.time())'; }
ms() { python3 -c "print('%.1f' % (($2 - $1) * 1000))"; }

{ header "cargo run -q --release -- --version"; "$CONCH" --version; } \
  >"$R-version.txt"
{ header "python3 code/ch14-post-quantum/byhand.py --answers ($(python3 --version))"
  python3 "$HERE/byhand.py" --answers; } >"$R-byhand.txt"

# 14.4: the copied ML-KEM against NIST's ACVP values (README step 1)
{ header "cargo test --release -p bedrock --test mlkem_acvp"
  nice -n 19 cargo test --release -j 2 -p bedrock --test mlkem_acvp 2>&1 |
    grep -E '^test |^test result|^running'
  echo "# run.sh: the cases in NIST's two files (code/lab/acvp), by parameter set"
  python3 - "$ACVP_DIR" <<'EOF'
import json, sys
for name in ["ML-KEM-keyGen-FIPS203", "ML-KEM-encapDecap-FIPS203"]:
    d = json.load(open("%s/%s/internalProjection.json" % (sys.argv[1], name)))
    by = {}
    for g in d["testGroups"]:
        p = g.get("parameterSet", "?")
        by[p] = by.get(p, 0) + len(g["tests"])
    print("%s: %d cases (%s)" % (name, sum(by.values()),
          ", ".join("%s %d" % kv for kv in sorted(by.items()))))
EOF
} >"$R-acvp.txt"
{ header "cargo test --release -p conch -- --test-threads 1 pqkex kexinit"
  nice -n 19 cargo test --release -j 2 -p conch -- --test-threads 1 pqkex kexinit 2>&1 |
    grep -E '^test |^test result|^running [1-9]' |
    grep -v ' 0 passed; 0 failed'; } >"$R-test.txt"
{ header "cargo run -q --release -- kex-time"; "$CONCH" kex-time; } >"$R-kex-time.txt"

# The lab sshd, and Kavya's key from chapter 6 in its authorized_keys.
if ! sh lab/lab-sshd.sh status >/dev/null 2>&1 || ! busy "$LAB"; then
  sh lab/lab-sshd.sh start >/dev/null
  STARTED_SSHD=1
fi
if [ ! -f "$KEY" ]; then
  ssh-keygen -q -t ed25519 -N '' -C kavya@head-office -f "$KEY"
fi
grep -q "$(cut -d ' ' -f 2 "$KEY.pub")" lab/sshd/authorized_keys ||
  cat "$KEY.pub" >>lab/sshd/authorized_keys

# 14.1: the wall, from chapter 13's conch-server: OpenSSH's three lines.
# 14.5: conch's client against the lab sshd, the hybrid (README step 2)
{ header "CONCH_SEED=$FIXED_SEED cargo run -q --release -- client --log --known-hosts lab/sshd/known_hosts 127.0.0.1:2222"
  CONCH_SEED=$FIXED_SEED "$CONCH" client --log --known-hosts lab/sshd/known_hosts \
    "127.0.0.1:$LAB" 2>&1; } | scrub >"$R-client.txt"

# 14.6 and 14.7: OpenSSH with its dumps (README steps 3 and 4)
{ header "sh ch14-post-quantum/compare.sh"
  DEBUG_SSHD_PORT=$DEBUG sh "$HERE/compare.sh" 2>&1 | grep -v '^compare: '; } |
  scrub >"$R-compare.txt"
{ header "sh ch14-post-quantum/compare.sh 20"
  DEBUG_SSHD_PORT=$DEBUG sh "$HERE/compare.sh" 20 2>&1 | grep -v '^compare: '; } |
  scrub >"$R-compare-20.txt"
{ header "sh ch14-post-quantum/compare.sh 1 --kex curve25519-sha256"
  DEBUG_SSHD_PORT=$DEBUG sh "$HERE/compare.sh" 1 --kex curve25519-sha256 2>&1 |
    grep -v '^compare: '; } | scrub >"$R-compare-curve.txt"
{ header "sh ch14-post-quantum/compare.sh 20 --k-as-mpint"
  DEBUG_SSHD_PORT=$DEBUG sh "$HERE/compare.sh" 20 --k-as-mpint 2>&1 |
    grep -v '^compare: '; } | scrub >"$R-compare-dhruv.txt"
{ header "python3 code/ch14-post-quantum/byhand.py | grep golden (the golden login, again in Python)"
  python3 "$HERE/byhand.py" | grep golden; } >"$R-golden.txt"

# conch-server's files (README step 5)
[ -f "$O/host_ed25519" ] ||
  "$CONCH" keygen -f "$O/host_ed25519" -C sanwer-box >/dev/null
cat lab/sshd/client_ed25519.pub "$KEY.pub" >"$O/authorized_keys"
echo "[127.0.0.1]:$PORT $(cut -d ' ' -f 1,2 "$O/host_ed25519.pub")" \
  >"$O/known_hosts"
serve() {
  log=$1
  shift
  "$CONCH" server --log --host-key "$O/host_ed25519" \
    --authorized-keys "$O/authorized_keys" --port "$PORT" "$@" 2>"$log" &
  SERVER=$!
  for _ in $(seq 1 50); do busy "$PORT" && return; sleep 0.1; done
  echo "$CH: conch-server did not start" >&2
  cat "$log" >&2
  exit 1
}
unserve() {
  kill "$SERVER" 2>/dev/null || true
  wait "$SERVER" 2>/dev/null || true
  SERVER=
}
# The Mac's ssh against conch-server, with the lab's settings.
macssh() {
  ssh -F lab/sshd/ssh_config -o UserKnownHostsFile="$O/known_hosts" \
    -p "$PORT" "$@" </dev/null
}

# 14.8: the Mac's ssh against conch-server, curve25519-sha256 only, then
# conch's menu (README steps 6 and 7)
for kind in curve hybrid; do
  if [ "$kind" = curve ]; then
    serve "$O/server-curve.log" --kex curve25519-sha256
    cmd="cargo run -q --release -- server --log --kex curve25519-sha256 --host-key lab/out/ch14/host_ed25519 --authorized-keys lab/out/ch14/authorized_keys 2>server.log"
  else
    serve "$O/server-hybrid.log"
    cmd="cargo run -q --release -- server --log --host-key lab/out/ch14/host_ed25519 --authorized-keys lab/out/ch14/authorized_keys 2>server.log"
  fi
  macssh lab uname -sm >"$O/ssh-$kind.out" 2>"$O/ssh-$kind.err"
  macssh -v lab true 2>"$O/ssh-v-$kind.txt"
  unserve
  { header "$cmd; then ssh -F lab/sshd/ssh_config -o UserKnownHostsFile=lab/out/ch14/known_hosts -p 2223 lab uname -sm"
    cat "$O/ssh-$kind.err" "$O/ssh-$kind.out"
    echo "# ssh -v ... true 2>ssh-v.txt; grep -E 'kex: algorithm|WARNING|Authenticated' ssh-v.txt"
    grep -E 'kex: algorithm|WARNING|Authenticated' "$O/ssh-v-$kind.txt"
    echo "# grep -E 'agreed|K, first byte' server.log"
    grep -E 'agreed|K, first byte' "$O/server-$kind.log" | head -n 2; } |
    scrub >"$R-ssh-$kind.txt"
done

# 14.7: Dhruv's way on conch-server, twenty logins with the Mac's ssh
# (README step 8)
serve "$O/server-dhruv.log" --k-as-mpint
{ header "cargo run -q --release -- server --log --k-as-mpint --host-key lab/out/ch14/host_ed25519 --authorized-keys lab/out/ch14/authorized_keys 2>dhruv.log; then twenty logins (README step 8)"
  for i in $(seq 1 20); do
    if macssh lab true 2>"$O/err.txt"; then
      echo "login $i: ok"
    else
      echo "login $i: $(tail -n 1 "$O/err.txt")"
    fi
  done
  echo "# grep 'K, first byte' dhruv.log"
  grep 'K, first byte' "$O/server-dhruv.log"; } | scrub >"$R-dhruv.txt"
unserve

# 14.8: conch's client against the lab sshd, both ways, and the box's log
# (README step 9)
for kind in curve hybrid; do
  flag=
  [ "$kind" = curve ] && flag="--kex curve25519-sha256"
  { header "cargo run -q --release -- exec --log ${flag:+$flag }--known-hosts lab/sshd/known_hosts -i lab/sshd/kavya_ed25519 -p 2222 127.0.0.1 uname -sm"
    # shellcheck disable=SC2086
    "$CONCH" exec --log $flag --known-hosts lab/sshd/known_hosts -i "$KEY" \
      -p "$LAB" 127.0.0.1 uname -sm </dev/null 2>&1 |
      grep -E '^conch |^The login|^  (->|<-) |^Logged in|^Darwin|^Linux'
    echo "# grep -E 'kex: algorithm|Accepted publickey' lab/sshd/sshd.log | tail -n 2"
    grep -E 'kex: algorithm|Accepted publickey' lab/sshd/sshd.log | tail -n 2; } |
    scrub >"$R-exec-$kind.txt"
done

# 14.9: what Nikhil sees: the tap between the Mac's ssh and the lab sshd,
# the ledger fetched with each method (README step 10)
for kind in hybrid curve; do
  "$CONCH" tap "$TAP" "$LAB" >"$O/tap-$kind.txt" 2>&1 &
  TAPPID=$!
  for _ in $(seq 1 50); do busy "$TAP" && break; sleep 0.1; done
  opt=
  [ "$kind" = curve ] && opt="-o KexAlgorithms=curve25519-sha256"
  # shellcheck disable=SC2086
  ssh -F lab/sshd/ssh_config -p "$TAP" -o HostKeyAlias="[127.0.0.1]:$LAB" $opt \
    lab cat "$PWD/$LEDGER" </dev/null >"$O/ledger-$kind.csv"
  wait "$TAPPID" 2>/dev/null || true
  TAPPID=
  { header "cargo run -q --release -- tap 2230 2222; then ssh -F lab/sshd/ssh_config -p 2230 -o HostKeyAlias='[127.0.0.1]:2222' ${opt:+$opt }lab cat \"\$PWD/$LEDGER\""
    cat "$O/tap-$kind.txt"
    echo "# cmp lab/out/ch14/ledger-$kind.csv $LEDGER && echo same"
    cmp "$O/ledger-$kind.csv" "$LEDGER" && echo same; } | scrub >"$R-tap-$kind.txt"
done

# 14.10: whole logins, timed: conch and OpenSSH's ssh against the lab
# sshd, each method, interleaved, 21 runs each (README step 11)
{ header "21 logins each, interleaved, the whole command timed: cargo run -q --release -- exec [--kex curve25519-sha256] --known-hosts lab/sshd/known_hosts -i lab/sshd/kavya_ed25519 -p 2222 127.0.0.1 true; ssh -F lab/sshd/ssh_config -o KexAlgorithms=NAME lab true"
  : >"$O/times"
  for i in $(seq 1 21); do
    for who in conch ssh; do
      for kind in curve25519-sha256 mlkem768x25519-sha256; do
        a=$(now)
        if [ "$who" = conch ]; then
          "$CONCH" exec --kex "$kind" --known-hosts lab/sshd/known_hosts \
            -i "$KEY" -p "$LAB" 127.0.0.1 true </dev/null
        else
          ssh -F lab/sshd/ssh_config -o KexAlgorithms="$kind" lab true </dev/null
        fi
        b=$(now)
        echo "$who $kind $(ms "$a" "$b")" >>"$O/times"
      done
    done
  done
  for who in conch ssh; do
    for kind in curve25519-sha256 mlkem768x25519-sha256; do
      t=$(grep "^$who $kind " "$O/times" | cut -d ' ' -f 3 | sort -n)
      echo "$who, $kind: median $(echo "$t" | sed -n 11p) ms, fastest $(echo "$t" | head -n 1), slowest $(echo "$t" | tail -n 1)"
    done
  done; } >"$R-timing.txt"
rm -f "$O/times"

# --- the checks ---
grep -q '^conch 0.14.0$' "$R-version.txt"
grep -q '^§14.5 payload: 1 + 4 + 1216 = 1221; 4 + 1 + 1221 = 1226; padding 6: 1232 bytes on the wire$' "$R-byhand.txt"
grep -q '^§14.5 4 + 1 + 1267 = 1272; padding 8: 1280 bytes on the wire$' "$R-byhand.txt"
[ "$(grep -c "OpenSSH's: True" "$R-byhand.txt")" = 8 ]
grep -q "Dhruv's way (K as an mpint): H = .*, OpenSSH's: False" "$R-byhand.txt"
[ "$(grep -c 'test result: ok' "$R-acvp.txt")" = 1 ]
grep -q 'keyGen-FIPS203: 75 cases' "$R-acvp.txt"
grep -q 'encapDecap-FIPS203: 165 cases' "$R-acvp.txt"
grep -q 'pqkex::tests::golden_login ... ok' "$R-test.txt"
! grep -q 'FAILED' "$R-test.txt"
grep -q '^mlkem768x25519-sha256 ' "$R-kex-time.txt"
grep -q 'type 30 (KEX_ECDH_INIT), 1232 bytes (length 1228, padding 6, payload 1221' "$R-client.txt"
grep -q 'type 31 (KEX_ECDH_REPLY), 1280 bytes (length 1276, padding 8, payload 1267' "$R-client.txt"
grep -q 'K as a string (RFC 10042): 36 bytes' "$R-client.txt"
grep -q 'signature  good' "$R-client.txt"
grep -q '^15 of 15 fields the same$' "$R-compare.txt"
grep -q '^20 of 20 logins' "$R-compare-20.txt"
grep -q '^12 of 12 fields the same$' "$R-compare-curve.txt"
grep -q 'signature over H' "$R-compare-dhruv.txt"
! grep -q '^20 of 20' "$R-compare-dhruv.txt"
[ "$(grep -c 'WARNING: connection is not using a post-quantum' "$R-ssh-curve.txt")" = 2 ]
! grep -q '^\*\* WARNING' "$R-ssh-hybrid.txt"
grep -q 'kex: algorithm: mlkem768x25519-sha256' "$R-ssh-hybrid.txt"
grep -q 'kex: algorithm: curve25519-sha256' "$R-ssh-curve.txt"
grep -q 'incorrect signature' "$R-dhruv.txt"
grep -q 'login .*: ok' "$R-dhruv.txt"
grep -q 'kex: algorithm: mlkem768x25519-sha256' "$R-exec-hybrid.txt"
grep -q '^Accepted publickey for <you>' "$R-exec-hybrid.txt"
grep -q '^Darwin\|^Linux' "$R-exec-hybrid.txt"
grep -q 'kex: algorithm: curve25519-sha256' "$R-exec-curve.txt"
grep -q 'K to L, 1232 bytes, type 30' "$R-tap-hybrid.txt"
grep -q 'L to K, 1280 bytes, type 31' "$R-tap-hybrid.txt"
grep -q 'K to L, 48 bytes, type 30' "$R-tap-curve.txt"
[ "$(grep -c ': match$' "$R-tap-hybrid.txt")" = 2 ]
grep -q '^same$' "$R-tap-hybrid.txt"
grep -q '^same$' "$R-tap-curve.txt"
[ "$(grep -c ': median ' "$R-timing.txt")" = 4 ]
# No home folder, login name or host name in a results file.
for f in "$RAW/$CH"-*.txt; do
  if grep -q -e "$HOME" -e "$ME" -e "$HOST" "$f"; then
    echo "$CH: $f names the home folder, the login or the host" >&2
    exit 1
  fi
done
for p in "$PORT" "$TAP" "$DEBUG"; do
  if busy "$p"; then echo "$CH: a party is still listening on $p" >&2; exit 1; fi
done
echo "$CH: all runs match the book (results/raw/$CH-*.txt)"
