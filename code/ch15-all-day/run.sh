#!/bin/sh
# Chapter 15: reruns every output the chapter quotes into
# results/raw/ch15-*.txt and checks what it prints (from the ssh-book
# folder: sh code/ch15-all-day/run.sh). The chapter does not ask you to
# run it. Follows code/lab/run-template.sh. It takes about ten minutes,
# most of it waiting for dropped links to be noticed.
#
# Parties, each a process on this Mac: the lab sshd (OpenSSH) on
# LAB_SSHD_PORT (2222, or the port code/lab/sshd/port names), which plays
# Lakhan's box; a second sshd from the same files on port 2242,
# started with the -o settings a run needs (RekeyLimit 1M, or
# ClientAliveInterval 5); conch-server on PORT_CONCH (2223); and the tap
# on PORT_TAP (2230), which a run pauses (kill -STOP) to drop the link.
#
# What differs in every run: the random file and its SHA-256, every key
# and H, how many keys a copy goes through (a few bytes either way move a
# rekey), every time and speed. The scrub writes the login <you>, the host
# <host>, the code folder <code folder>, and cuts the ports.
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/../lab/env.sh"
CH=ch15
RAW=$RESULTS/raw
R=$RAW/$CH
mkdir -p "$RAW" "$OUT/$CH"
cd "$CODE"
PORT=$PORT_CONCH
LAB=$LAB_SSHD_PORT
TAP=$PORT_TAP
# The second lab sshd of README step 2, on 2242 as the chapter says (not
# env.sh's BOX_SSHD_PORT: that is the lab VM's 2250, forwarded to the Mac).
BOX=2242
ME=$(id -un)
HOST=$(hostname -s)
O=lab/out/$CH
KEY=lab/sshd/kavya_ed25519
SSHD=$(command -v sshd 2>/dev/null || echo /usr/sbin/sshd)
GCM=aes256-gcm@openssh.com
CHACHA=chacha20-poly1305@openssh.com

busy() { lsof -nP -iTCP:"$1" -sTCP:LISTEN >/dev/null 2>&1; }
SERVER= TAPPID= STARTED_SSHD= CLIENT=
cleanup() {
  [ -n "$SERVER" ] && kill "$SERVER" 2>/dev/null || true
  [ -n "$TAPPID" ] && kill -9 "$TAPPID" 2>/dev/null || true
  [ -n "$CLIENT" ] && kill "$CLIENT" 2>/dev/null || true
  [ -f "$O/box-sshd.pid" ] && kill "$(cat "$O/box-sshd.pid")" 2>/dev/null || true
  [ -n "$STARTED_SSHD" ] && sh lab/lab-sshd.sh stop >/dev/null 2>&1 || true
  rm -f "$O/big5.bin" "$O/big32.bin" "$O/copy.bin"
}
trap cleanup EXIT INT TERM
for p in "$PORT" "$TAP" "$BOX"; do
  for _ in 1 2 3 4 5 6 7 8 9 10; do busy "$p" || break; sleep 1; done
  if busy "$p"; then echo "$CH: port $p is busy" >&2; exit 1; fi
done

nice -n 19 cargo build -q --release -j 2
# A private copy: the shared target/ may be rebuilt by another checkout
# while this script runs. rm first: on macOS, writing over a binary that
# a process is running gets the next process killed.
rm -f "$O/conch"
cp "$CARGO_TARGET_DIR/release/conch" "$O/conch"
"$O/conch" --version | grep -qx 'conch 0.15.0' || {
  echo "$CH: target/release/conch is not 0.15.0 (another checkout rebuilt it?)" >&2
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
now() { perl -MTime::HiRes=time -e 'printf "%.3f\n", time'; }
# Seconds from $3 until a line matching $2 appears in file $1, or "none"
# after $4 seconds.
waitfor() {
  perl -MTime::HiRes=time,sleep -e '
    ($f, $pat, $t0, $cap) = @ARGV;
    while (time - $t0 < $cap) {
      if (open(F, $f)) { while (<F>) { if (/$pat/) { printf "%.1f\n", time - $t0; exit } } close F }
      sleep 0.1;
    }
    print "none\n";' "$@"
}
median() { sort -n | awk '{ v[NR] = $1 } END { print v[int((NR + 1) / 2)] }'; }
spread() { sort -n | awk 'NR == 1 { a = $1 } { b = $1 } END { print a " to " b }'; }
same() {
  if cmp -s "$1" "$2"; then echo "SHA-256 of the copy: $(shasum -a 256 <"$2" | cut -c1-16)..., the same"
  else echo "SHA-256 of the copy: $(shasum -a 256 <"$2" | cut -c1-16)..., DIFFERENT"; fi
}

{ header "cargo run -q --release -- --version"; "$CONCH" --version; } \
  >"$R-version.txt"
{ header "python3 code/ch15-all-day/byhand.py --answers ($(python3 --version))"
  python3 "$HERE/byhand.py" --answers; } >"$R-byhand.txt"

# 15.4 and 15.5: AES and GCM against NIST, the rekey and keepalive
# messages, the fuzzer's own checks (README step 1)
{ header "cargo test --release -p conch -- --test-threads 1 aes gcm rekey fuzz"
  nice -n 19 cargo test --release -j 2 -p conch -- --test-threads 1 aes gcm rekey fuzz 2>&1 |
    grep -E '^test |^test result|^running [1-9]' |
    grep -v ' 0 passed; 0 failed'; } >"$R-test.txt"

# 15.8: the fuzzer, on conch's parsers, then on Dhruv's (README step 6)
{ header "cargo run -q --release -- fuzz"
  "$CONCH" fuzz 2>&1; } | scrub >"$R-fuzz.txt"
{ header "cargo run -q --release -- fuzz --dhruv --cases 20000"
  "$CONCH" fuzz --dhruv --cases 20000 2>&1 || true; } | scrub >"$R-fuzz-dhruv.txt"

# 15.7: seal and open in memory, five times (README step 5)
: >"$O/speed"
for i in 1 2 3 4 5; do "$CONCH" speed >>"$O/speed"; done
{ header "cargo run -q --release -- speed (five runs; the median and the spread)"
  head -n 1 "$O/speed"
  for c in "$CHACHA" "$GCM"; do
    v=$(grep "  $c " "$O/speed" | sed 's/.*: //; s/ MiB.s//')
    echo "$c: median $(echo "$v" | median) MiB/s, $(echo "$v" | spread)"
  done; } >"$R-speed.txt"
# one run more, as the command prints it: what the reader's one run shows
{ header "cargo run -q --release -- speed (one run, as the command prints it)"
  "$CONCH" speed; } >"$R-speed-one.txt"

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
# Random files: 5 MiB to cross a 1 MiB RekeyLimit several times, 32 MiB to
# time copies. Both are deleted at the end.
head -c 5242880 /dev/urandom >"$O/big5.bin"
head -c 33554432 /dev/urandom >"$O/big32.bin"
# A second sshd from the lab's files, with extra settings.
box() {
  "$SSHD" -f "$PWD/lab/sshd/sshd_config" -o Port="$BOX" \
    -o PidFile="$PWD/$O/box-sshd.pid" -E "$PWD/$O/box-sshd.log" "$@"
  for _ in $(seq 1 50); do busy "$BOX" && return; sleep 0.1; done
  echo "$CH: the second sshd did not start" >&2
  exit 1
}
unbox() {
  kill "$(cat "$O/box-sshd.pid")" 2>/dev/null || true
  for _ in $(seq 1 50); do busy "$BOX" || break; sleep 0.1; done
  rm -f "$O/box-sshd.pid"
}
cexec() {
  "$CONCH" exec --known-hosts lab/sshd/known_hosts -i "$KEY" "$@"
}

# 15.2: the box starts the rekeys; conch answers (README step 2)
: >"$O/box-sshd.log"
box -o RekeyLimit=1M
cexec --log-rekey --host-key-alias "[127.0.0.1]:$LAB" -p "$BOX" 127.0.0.1 \
  cat "$PWD/$O/big5.bin" </dev/null >"$O/copy.bin" 2>"$O/rekey-box.err"
unbox
{ header "sshd started with -o RekeyLimit=1M; then cargo run -q --release -- exec --log-rekey --known-hosts lab/sshd/known_hosts -i lab/sshd/kavya_ed25519 -p 2242 127.0.0.1 cat \"\$PWD/big5.bin\" >copy.bin"
  sed -n '/^-- new keys 1,/,/new keys 1 in place/p' "$O/rekey-box.err"
  grep -E '^-- new keys' "$O/rekey-box.err" | sed 1d
  echo "# grep 'rekey out after' sshd.log"
  grep -m 1 'rekey out after' "$O/box-sshd.log" | sed 's/^debug1: //'
  same "$O/big5.bin" "$O/copy.bin"; } | scrub >"$R-rekey-box.txt"

# 15.2 and 15.6: conch starts them, with aes256-gcm (README step 3)
cexec --log-rekey -o RekeyLimit=1M -c "$GCM" -p "$LAB" 127.0.0.1 \
  cat "$PWD/$O/big5.bin" </dev/null >"$O/copy.bin" 2>"$O/rekey-conch.err"
{ header "cargo run -q --release -- exec --log-rekey -o RekeyLimit=1M -c $GCM --known-hosts lab/sshd/known_hosts -i lab/sshd/kavya_ed25519 -p 2222 127.0.0.1 cat \"\$PWD/big5.bin\" >copy.bin"
  sed -n '/^-- new keys 1,/,/new keys 1 in place/p' "$O/rekey-conch.err"
  grep -E '^-- new keys' "$O/rekey-conch.err" | sed 1d
  echo "# grep 'kex: client->server cipher' lab/sshd/sshd.log | tail -n 1"
  grep 'kex: client->server cipher' lab/sshd/sshd.log | tail -n 1 | sed 's/^debug1: //'
  same "$O/big5.bin" "$O/copy.bin"; } | scrub >"$R-rekey-conch.txt"

# conch-server's files
[ -f "$O/host_ed25519" ] ||
  "$CONCH" keygen -f "$O/host_ed25519" -C sanwer-box >/dev/null
cat lab/sshd/client_ed25519.pub "$KEY.pub" >"$O/authorized_keys"
echo "[127.0.0.1]:$PORT $(cut -d ' ' -f 1,2 "$O/host_ed25519.pub")" \
  >"$O/known_hosts"
serve() {
  log=$1
  shift
  "$CONCH" server --host-key "$O/host_ed25519" \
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
macssh() {
  ssh -F lab/sshd/ssh_config -o UserKnownHostsFile="$PWD/$O/known_hosts" \
    -o HostKeyAlias="[127.0.0.1]:$PORT" "$@" </dev/null
}

# 15.6: the Mac's ssh against conch-server, aes256-gcm, and conch-server
# starting the rekeys (README step 4)
serve "$O/rekey-server.log" --log-rekey -o "Ciphers=$CHACHA,$GCM" -o RekeyLimit=1M
macssh -p "$PORT" -c "$GCM" lab cat "$PWD/$O/big5.bin" >"$O/copy.bin" 2>"$O/ssh.err"
unserve
{ header "cargo run -q --release -- server --log-rekey -o Ciphers=$CHACHA,$GCM -o RekeyLimit=1M --host-key lab/out/ch15/host_ed25519 --authorized-keys lab/out/ch15/authorized_keys 2>server.log; then ssh -F lab/sshd/ssh_config -o UserKnownHostsFile=lab/out/ch15/known_hosts -p 2223 -c $GCM lab cat \"\$PWD/big5.bin\" >copy.bin"
  sed -n '/^-- new keys 1,/,/new keys 1 in place/p' "$O/rekey-server.log"
  grep -E '^-- new keys' "$O/rekey-server.log" | sed 1d
  same "$O/big5.bin" "$O/copy.bin"; } | scrub >"$R-rekey-server.txt"

# 15.7: copies timed, conch and the Mac's ssh, each cipher, against the
# lab sshd: five runs each, interleaved (README step 5)
: >"$O/copies"
for i in 1 2 3 4 5; do
  for who in conch ssh; do
    for c in "$CHACHA" "$GCM"; do
      a=$(now)
      if [ "$who" = conch ]; then
        cexec -c "$c" -p "$LAB" 127.0.0.1 cat "$PWD/$O/big32.bin" </dev/null >"$O/copy.bin"
      else
        ssh -F lab/sshd/ssh_config -c "$c" lab cat "$PWD/$O/big32.bin" </dev/null >"$O/copy.bin"
      fi
      b=$(now)
      cmp -s "$O/big32.bin" "$O/copy.bin" || { echo "$CH: a copy differs" >&2; exit 1; }
      echo "$who $c $(perl -e "printf '%.1f', 32 / ($b - $a)")" >>"$O/copies"
    done
  done
done
{ header "32 MiB copied five times each, interleaved, the whole command timed: cargo run -q --release -- exec -c CIPHER --known-hosts lab/sshd/known_hosts -i lab/sshd/kavya_ed25519 -p 2222 127.0.0.1 cat \"\$PWD/big32.bin\" >copy.bin; ssh -F lab/sshd/ssh_config -c CIPHER lab cat ... >copy.bin"
  for who in conch ssh; do
    for c in "$CHACHA" "$GCM"; do
      v=$(grep "^$who $c " "$O/copies" | cut -d ' ' -f 3)
      echo "$who, $c: median $(echo "$v" | median) MiB/s, $(echo "$v" | spread)"
    done
  done
  echo "(every copy compared with the original: the same)"; } >"$R-copies.txt"
rm -f "$O/copies"

tapto() {
  "$CONCH" tap "$TAP" "$1" >"${2:-/dev/null}" 2>&1 &
  TAPPID=$!
  for _ in $(seq 1 50); do busy "$TAP" && return; sleep 0.1; done
  echo "$CH: the tap did not start" >&2
  exit 1
}

# 15.10: what Nikhil sees: the tap between the Mac's ssh and the lab sshd,
# the ledger fetched with each cipher (README step 8)
LEDGER=ch01-what-nikhil-sees/sanwer/ledger-2026-12-14.csv
for c in "$CHACHA" "$GCM"; do
  tapto "$LAB" "$O/tap.txt"
  ssh -F lab/sshd/ssh_config -p "$TAP" -o HostKeyAlias="[127.0.0.1]:$LAB" \
    -c "$c" lab cat "$PWD/$LEDGER" </dev/null >"$O/ledger.csv"
  wait "$TAPPID" 2>/dev/null || true
  TAPPID=
  { header "cargo run -q --release -- tap 2230 2222; then ssh -F lab/sshd/ssh_config -p 2230 -o HostKeyAlias='[127.0.0.1]:2222' -c $c lab cat \"\$PWD/$LEDGER\""
    sed -n '/^The login table/,$p' "$O/tap.txt"
    echo "# cmp ledger.csv $LEDGER && echo same"
    cmp "$O/ledger.csv" "$LEDGER" && echo same; } | scrub >"$R-tap-${c%%-*}.txt"
done
# ... and ten quiet seconds with a keepalive every 2 s
tapto "$LAB" "$O/tap.txt"
ssh -F lab/sshd/ssh_config -p "$TAP" -o HostKeyAlias="[127.0.0.1]:$LAB" \
  -o ServerAliveInterval=2 lab sleep 10 </dev/null
wait "$TAPPID" 2>/dev/null || true
TAPPID=
{ header "cargo run -q --release -- tap 2230 2222; then ssh -F lab/sshd/ssh_config -p 2230 -o HostKeyAlias='[127.0.0.1]:2222' -o ServerAliveInterval=2 lab sleep 10 (the reads after the login)"
  grep -E 'sealed bytes in one read' "$O/tap.txt" | sed -n '5,$p'; } |
  scrub >"$R-tap-keepalive.txt"
rm -f "$O/tap.txt" "$O/ledger.csv"

# 15.3: a dropped link. A party at each end, the tap between; three
# seconds after the login the tap is paused (kill -STOP), and each run
# waits up to 40 s for "Timeout" in the watched file (README step 7).
# $1: the run's name; $2: the file to watch; then the client's command.
drop() {
  name=$1 watch=$2
  shift 2
  "$@" </dev/null >/dev/null 2>"$O/client.err" &
  CLIENT=$!
  sleep 3
  t0=$(now)
  kill -STOP "$TAPPID"
  s=$(waitfor "$watch" 'Timeout' "$t0" 40)
  echo "$name $s" >>"$O/drops"
  kill -9 "$TAPPID" 2>/dev/null || true
  wait "$TAPPID" 2>/dev/null || true
  TAPPID=
  kill "$CLIENT" 2>/dev/null || true
  wait "$CLIENT" 2>/dev/null || true
  CLIENT=
}
: >"$O/drops"
# Nothing set: OpenSSH's defaults at both ends (TCPKeepAlive is on).
tapto "$LAB"
drop none "$O/client.err" ssh -F lab/sshd/ssh_config -p "$TAP" \
  -o HostKeyAlias="[127.0.0.1]:$LAB" lab sleep 45
for i in 1 2 3; do
  tapto "$LAB"
  drop conch "$O/client.err" cexec --log-rekey -o ServerAliveInterval=5 \
    -o ServerAliveCountMax=3 --host-key-alias "[127.0.0.1]:$LAB" -p "$TAP" \
    127.0.0.1 sleep 45
  [ "$i" = 1 ] && cp "$O/client.err" "$O/conch-drop.err"
  tapto "$LAB"
  drop ssh "$O/client.err" ssh -F lab/sshd/ssh_config -p "$TAP" \
    -o HostKeyAlias="[127.0.0.1]:$LAB" -o ServerAliveInterval=5 \
    -o ServerAliveCountMax=3 lab sleep 45
  [ "$i" = 1 ] && cp "$O/client.err" "$O/ssh-drop.err"
  serve "$O/server-drop.log" --log-rekey -o ClientAliveInterval=5 \
    -o ClientAliveCountMax=3
  tapto "$PORT"
  drop conch-server "$O/server-drop.log" macssh -p "$TAP" lab sleep 45
  unserve
  [ "$i" = 1 ] && cp "$O/server-drop.log" "$O/server-drop-1.log"
  : >"$O/box-sshd.log"
  box -o ClientAliveInterval=5 -o ClientAliveCountMax=3
  tapto "$BOX"
  drop sshd "$O/box-sshd.log" ssh -F lab/sshd/ssh_config -p "$TAP" \
    -o HostKeyAlias="[127.0.0.1]:$LAB" lab sleep 45
  unbox
  [ "$i" = 1 ] && grep 'Timeout' "$O/box-sshd.log" >"$O/sshd-drop.txt" || true
done
{ header "a party at each end, cargo run -q --release -- tap 2230 PORT between; three seconds after the login, kill -STOP the tap; seconds until the side named prints 'Timeout' (at most 40)"
  echo "nothing set (OpenSSH's defaults at both ends): $(grep '^none ' "$O/drops" | cut -d ' ' -f 2)"
  for who in conch ssh conch-server sshd; do
    v=$(grep "^$who " "$O/drops" | cut -d ' ' -f 2)
    case $who in
      conch) what="conch exec -o ServerAliveInterval=5 -o ServerAliveCountMax=3" ;;
      ssh) what="ssh -o ServerAliveInterval=5 -o ServerAliveCountMax=3" ;;
      conch-server) what="conch server -o ClientAliveInterval=5 -o ClientAliveCountMax=3" ;;
      sshd) what="sshd -o ClientAliveInterval=5 -o ClientAliveCountMax=3" ;;
    esac
    echo "$what: $(echo $v | tr ' ' ',') s"
  done
  echo "# conch exec ... 2>&1 (the first run, its last lines)"
  grep -E 'keepalive|Timeout' "$O/conch-drop.err" | tail -n 5
  echo "# ssh ... (the first run)"
  grep 'Timeout' "$O/ssh-drop.err"
  echo "# conch server ... 2>server.log (the first run)"
  grep -E 'keepalive|Timeout' "$O/server-drop-1.log" | tail -n 2
  echo "# sshd's log (the first run)"
  sed 's/^.*Timeout/Timeout/' "$O/sshd-drop.txt"; } | scrub >"$R-keepalive.txt"
rm -f "$O/drops" "$O/client.err"

# --- the checks ---
grep -q '^conch 0.15.0$' "$R-version.txt"
grep -q '^§15.7 aes256-gcm: sealed part 1 + 17 + 14 of padding = 32, a multiple of 16; 4 + 32 + 16 = 52 bytes on the wire$' "$R-byhand.txt"
grep -q '^§15.4 on the wire: 4 + 1 + 27 + 4 of padding + 16 of tag = 52 bytes$' "$R-byhand.txt"
grep -q '^§15.2 on the wire: 24 × 32804 = 787296 bytes, + the box.s 1012-byte KEXINIT = 788308 bytes$' "$R-byhand.txt"
[ "$(grep -c "NIST's: True" "$R-byhand.txt")" = 2 ]
grep -q 'aes::tests::aes256_fips197_c3 ... ok' "$R-test.txt"
grep -q 'aesgcm::tests::gcm_spec_case_16 ... ok' "$R-test.txt"
grep -q 'fuzz::tests::fuzz_finds_dhruv ... ok' "$R-test.txt"
! grep -q 'FAILED' "$R-test.txt"
grep -q '^crashes: 0 in 0 place' "$R-fuzz.txt"
grep -q '^conch fuzz: 200000 cases' "$R-fuzz.txt"
grep -q "^crashes: [1-9][0-9]* in 3 place" "$R-fuzz-dhruv.txt"
[ "$(grep -c ': median ' "$R-speed.txt")" = 2 ]
[ "$(grep -c ' sealed and opened in ' "$R-speed-one.txt")" = 2 ]
grep -q 'the box sent KEXINIT' "$R-rekey-box.txt"
grep -q '(the first H, unchanged)' "$R-rekey-box.txt"
grep -q 'the same$' "$R-rekey-box.txt"
grep -q 'conch sends KEXINIT' "$R-rekey-conch.txt"
grep -q "client->server cipher: $GCM" "$R-rekey-conch.txt"
grep -q 'the same$' "$R-rekey-conch.txt"
grep -q "agreed again: .*$GCM" "$R-rekey-server.txt"
grep -q 'the same$' "$R-rekey-server.txt"
[ "$(grep -c ': median ' "$R-copies.txt")" = 4 ]
grep -q '^same$' "$R-tap-chacha20.txt"
grep -q '^same$' "$R-tap-aes256.txt"
[ "$(grep -c ': match$' "$R-tap-aes256.txt")" = 2 ]
grep -q 'K to L, 52 sealed bytes' "$R-tap-keepalive.txt"
grep -q 'nothing set (.*): none$' "$R-keepalive.txt"
! grep -q 'ClientAliveCountMax=3: .*none' "$R-keepalive.txt"
! grep -q 'ServerAliveCountMax=3: .*none' "$R-keepalive.txt"
grep -q 'Timeout, server .* not responding' "$R-keepalive.txt"
grep -q 'Timeout, client not responding' "$R-keepalive.txt"
# No home folder, login name or host name in a results file.
for f in "$RAW/$CH"-*.txt; do
  if grep -q -e "$HOME" -e "$ME" -e "$HOST" "$f"; then
    echo "$CH: $f names the home folder, the login or the host" >&2
    exit 1
  fi
done
for p in "$PORT" "$TAP" "$BOX"; do
  if busy "$p"; then echo "$CH: a party is still listening on $p" >&2; exit 1; fi
done
echo "$CH: all runs match the book (results/raw/$CH-*.txt)"
