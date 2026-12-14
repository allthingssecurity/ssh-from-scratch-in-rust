#!/bin/sh
# Chapter 16: reruns every output the chapter quotes into
# results/raw/ch16-*.txt and checks what it prints (from the ssh-book
# folder: sh code/ch16-what-goes-wrong/run.sh). The chapter does not ask
# you to run it. Follows code/lab/run-template.sh.
#
# Parties, each a process on this Mac: the lab sshd (OpenSSH) on
# LAB_SSHD_PORT (2222, or the port code/lab/sshd/port names), which plays
# Lakhan's box; conch-server on PORT_CONCH (2223); the tap on PORT_TAP
# (2230); Nikhil's tamperer, `conch terrapin`, on PORT_NIKHIL (2231).
#
# What differs in every run: every random byte (OpenSSH's half of each
# exchange, conch's own when CONCH_SEED is unset), the sizes of two sealed
# packets that carry a path (the lab sshd's DEBUG note names its
# authorized_keys file), the number in Dhruv's "Bad packet length", and
# every time. The scrub writes the login <you>, the host <host>, the code
# folder <code folder>, and cuts the ports.
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/../lab/env.sh"
CH=ch16
RAW=$RESULTS/raw
R=$RAW/$CH
mkdir -p "$RAW" "$OUT/$CH"
cd "$CODE"
PORT=$PORT_CONCH
LAB=$LAB_SSHD_PORT
TAP=$PORT_TAP
NIK=$PORT_NIKHIL
ME=$(id -un)
HOST=$(hostname -s)
O=lab/out/$CH
LEDGER=ch01-what-nikhil-sees/sanwer/ledger-2026-12-14.csv
KEY=lab/sshd/kavya_ed25519
VERSION=1.0.0

busy() { lsof -nP -iTCP:"$1" -sTCP:LISTEN >/dev/null 2>&1; }
SERVER= TAPPID= NIKPID= STARTED_SSHD=
cleanup() {
  [ -n "$SERVER" ] && kill "$SERVER" 2>/dev/null || true
  [ -n "$TAPPID" ] && kill "$TAPPID" 2>/dev/null || true
  [ -n "$NIKPID" ] && kill "$NIKPID" 2>/dev/null || true
  [ -n "$STARTED_SSHD" ] && sh lab/lab-sshd.sh stop >/dev/null 2>&1 || true
}
trap cleanup EXIT INT TERM
for p in "$PORT" "$TAP" "$NIK"; do
  for _ in 1 2 3 4 5 6 7 8 9 10; do busy "$p" || break; sleep 1; done
  if busy "$p"; then echo "$CH: port $p is busy" >&2; exit 1; fi
done

nice -n 19 cargo build -q --release -j 2
# A private copy: the shared target/ may be rebuilt by another checkout
# while this script runs. rm first: on macOS, writing over a binary that
# a process is running gets the next process killed.
rm -f "$O/conch"
cp "$CARGO_TARGET_DIR/release/conch" "$O/conch"
"$O/conch" --version | grep -qx "conch $VERSION" || {
  echo "$CH: target/release/conch is not $VERSION (another checkout rebuilt it?)" >&2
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
up() { for _ in $(seq 1 50); do busy "$1" && return; sleep 0.1; done; }
# The lab sshd's log from line $1 on: what it wrote for one login.
since() { tail -n +"$1" lab/sshd/sshd.log; }
mark() { echo $(($(wc -l <lab/sshd/sshd.log) + 1)); }
LOGIN='^conch |^The login|^  (->|<-) |^  strict KEX|^Logged in|^Darwin|^Linux|^conch: error'

{ header "cargo run -q --release -- --version"; "$CONCH" --version; } \
  >"$R-version.txt"
{ header "cargo test --release -p conch -- --test-threads 1 strict terrapin"
  nice -n 19 cargo test --release -j 2 -p conch -- --test-threads 1 strict terrapin 2>&1 |
    grep -E '^test |^test result|^running [1-9]' |
    grep -v ' 0 passed; 0 failed'; } >"$R-test.txt"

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
ALIAS="[127.0.0.1]:$LAB"
# conch exec against the lab sshd, directly or through port $1.
kavya() {
  to=$1
  shift
  "$CONCH" exec --log --host-key-alias "$ALIAS" --known-hosts lab/sshd/known_hosts \
    -i "$KEY" -p "$to" "$@" 127.0.0.1 uname -sm </dev/null 2>&1
}
nikhil() {
  "$CONCH" terrapin "$NIK" "$@" >"$O/nikhil.txt" 2>&1 &
  NIKPID=$!
  up "$NIK"
}
unnikhil() { wait "$NIKPID" 2>/dev/null || true; NIKPID=; }

# 16.1 and 16.3: the morning login with conch's KEXINIT as chapter 15
# left it, no strict KEX (README step 2)
m=$(mark)
{ header "cargo run -q --release -- exec --log --no-strict --known-hosts lab/sshd/known_hosts -i lab/sshd/kavya_ed25519 -p 2222 127.0.0.1 uname -sm"
  kavya "$LAB" --no-strict | grep -E "$LOGIN"
  echo "# grep -E 'Accepted publickey' lab/sshd/sshd.log | tail -n 1"
  since "$m" | grep -E 'Accepted publickey' | tail -n 1; } | scrub >"$R-before.txt"

# The box's EXT_INFO, the packet Nikhil deletes, read off the login above
# as Nikhil reads it off any login: 348 bytes from the Mac's OpenSSH
# 10.5p1 (356 under GCM); Ubuntu 26.04's 10.2p1 sends 284. Under GCM,
# another version's size comes from one plain GCM login.
DROP=$(sed -n 's/.*<- #3 *\([0-9]*\) bytes  type 7 (EXT_INFO).*/\1/p' "$R-before.txt")
[ -n "$DROP" ]
if [ "$DROP" = 348 ]; then
  DROP_GCM=356
else
  DROP_GCM=$(kavya "$LAB" --no-strict -c aes256-gcm@openssh.com |
    sed -n 's/.*<- #3 *\([0-9]*\) bytes  type 7 (EXT_INFO).*/\1/p')
  [ -n "$DROP_GCM" ]
fi

# 16.3: Terrapin. Nikhil's tamperer on 2231 between the tap (2230, on
# Kavya's side) and the box (README steps 3 and 4)
m=$(mark)
nikhil "$LAB" --drop "$DROP"
"$CONCH" tap "$TAP" "$NIK" >"$O/tap.txt" 2>&1 &
TAPPID=$!
up "$TAP"
kavya "$TAP" --no-strict >"$O/kavya.txt"
wait "$TAPPID" 2>/dev/null || true
TAPPID=
unnikhil
{ header "cargo run -q --release -- terrapin 2231 2222 --drop $DROP"
  cat "$O/nikhil.txt"; } | scrub >"$R-terrapin-nikhil.txt"
{ header "cargo run -q --release -- tap 2230 2231"
  grep -v '^    ' "$O/tap.txt"; } | scrub >"$R-terrapin-tap.txt"
{ header "cargo run -q --release -- exec --log --no-strict --host-key-alias '[127.0.0.1]:2222' --known-hosts lab/sshd/known_hosts -i lab/sshd/kavya_ed25519 -p 2230 127.0.0.1 uname -sm"
  grep -E "$LOGIN" "$O/kavya.txt"
  echo "# the lab sshd's log for this login: grep -E 'Accepted|error|fatal|Disconnect|Bad|Corrupt' lab/sshd/sshd.log"
  since "$m" | grep -E 'Accepted|error|fatal|Disconnect|Bad|Corrupt' || true; } |
  scrub >"$R-terrapin-kavya.txt"

# 16.5: strict KEX, conch's client against the lab sshd (README step 5)
m=$(mark)
{ header "cargo run -q --release -- exec --log --known-hosts lab/sshd/known_hosts -i lab/sshd/kavya_ed25519 -p 2222 127.0.0.1 uname -sm"
  kavya "$LAB" | grep -E "$LOGIN"
  echo "# grep -E 'Accepted publickey' lab/sshd/sshd.log | tail -n 1"
  since "$m" | grep -E 'Accepted publickey' | tail -n 1; } | scrub >"$R-strict-exec.txt"

# 16.5: the same attack, now with strict KEX: toward Kavya, then toward
# the box (README step 6)
m=$(mark)
nikhil "$LAB" --drop "$DROP"
kavya "$NIK" >"$O/kavya.txt" || true
unnikhil
{ header "cargo run -q --release -- terrapin 2231 2222 --drop $DROP; then exec --log --host-key-alias '[127.0.0.1]:2222' ... -p 2231 127.0.0.1 uname -sm"
  grep -E "$LOGIN" "$O/kavya.txt"
  echo "# Nikhil's tamperer"
  grep -E '^Nikhil added' "$O/nikhil.txt"
  echo "# the lab sshd's log: grep -E '^(Accepted|Disconnect|Connection closed)' lab/sshd/sshd.log"
  since "$m" | grep -E '^(Accepted|Disconnect|Connection closed)' || true; } |
  scrub >"$R-strict-toward-k.txt"
m=$(mark)
nikhil "$LAB" --toward L
kavya "$NIK" >"$O/kavya.txt" || true
unnikhil
{ header "cargo run -q --release -- terrapin 2231 2222 --toward L; then exec --log --host-key-alias '[127.0.0.1]:2222' ... -p 2231 127.0.0.1 uname -sm"
  grep -E "$LOGIN" "$O/kavya.txt"
  echo "# Nikhil's tamperer"
  grep -E '^Nikhil (added|dropped)' "$O/nikhil.txt"
  echo "# the lab sshd's log: grep -E 'strict KEX|Accepted' lab/sshd/sshd.log"
  since "$m" | grep -E 'strict KEX|Accepted' || true; } |
  scrub >"$R-strict-toward-l.txt"

# 16.6: Dhruv's way, the counts reset on conch's side alone (README step 7)
m=$(mark)
{ header "cargo run -q --release -- exec --log --reset-alone --known-hosts lab/sshd/known_hosts -i lab/sshd/kavya_ed25519 -p 2222 127.0.0.1 uname -sm"
  kavya "$LAB" --reset-alone | grep -E "$LOGIN" || true
  echo "# the lab sshd's log: grep -E 'Bad packet|corrupt|Accepted' lab/sshd/sshd.log"
  since "$m" | grep -E 'Bad packet|corrupt|Accepted' || true; } |
  scrub >"$R-dhruv.txt"

# conch-server's files (README step 8)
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
  up "$PORT"
  busy "$PORT" || { echo "$CH: conch-server did not start" >&2; cat "$log" >&2; exit 1; }
}
unserve() {
  kill "$SERVER" 2>/dev/null || true
  wait "$SERVER" 2>/dev/null || true
  SERVER=
}
macssh() {
  ssh -F lab/sshd/ssh_config -o UserKnownHostsFile="$O/known_hosts" \
    -o HostKeyAlias="[127.0.0.1]:$PORT" "$@" </dev/null
}

# 16.5: the Mac's ssh against conch-server, strict KEX the other way
# (README step 8)
serve "$O/server.log"
macssh -vvv -p "$PORT" lab uname -sm >"$O/ssh.out" 2>"$O/ssh-vvv.txt"
unserve
{ header "cargo run -q --release -- server --log --host-key lab/out/ch16/host_ed25519 --authorized-keys lab/out/ch16/authorized_keys 2>server.log; then ssh -vvv -F lab/sshd/ssh_config -o UserKnownHostsFile=lab/out/ch16/known_hosts -p 2223 lab uname -sm 2>ssh-vvv.txt"
  cat "$O/ssh.out"
  echo "# grep -E 'KEX algorithms' ssh-vvv.txt | head -n 2; grep -E 'strict KEX|kex: algorithm|Authenticated to' ssh-vvv.txt | head -n 3"
  grep -E 'KEX algorithms' "$O/ssh-vvv.txt" | head -n 2
  grep -E 'strict KEX|kex: algorithm|Authenticated to' "$O/ssh-vvv.txt" | head -n 3
  echo "# grep -E 'strict KEX|^  (->|<-) #' server.log | head -n 16"
  grep -E 'strict KEX|^  (->|<-) #' "$O/server.log" | head -n 16; } | scrub >"$R-strict-ssh.txt"

# 16.5: Nikhil's IGNORE toward the Mac's ssh, under strict KEX (README
# step 9)
serve "$O/server.log"
nikhil "$PORT"
macssh -p "$NIK" lab uname -sm >"$O/ssh.out" 2>"$O/ssh.err" || true
unnikhil
unserve
{ header "cargo run -q --release -- terrapin 2231 2223; then ssh -F lab/sshd/ssh_config -o UserKnownHostsFile=lab/out/ch16/known_hosts -o HostKeyAlias='[127.0.0.1]:2223' -p 2231 lab uname -sm"
  cat "$O/ssh.err" "$O/ssh.out"
  echo "# Nikhil's tamperer"
  grep -E '^Nikhil (added|dropped)' "$O/nikhil.txt"
  echo "# grep -E 'strict KEX|conch-server:' server.log"
  grep -E 'strict KEX|conch-server:' "$O/server.log"; } | scrub >"$R-strict-ssh-toward-k.txt"

# 16.7: regreSSHion: conch's signal handlers, and a caller who says
# nothing, without and with a time limit (README steps 10 and 11)
{ header "grep -n '^extern \"C\" fn' conch/src/*.rs"
  grep -n '^extern "C" fn' conch/src/*.rs; } >"$R-handlers.txt"
{ for g in 0 2; do
    serve "$O/grace-$g.log" --login-grace "$g" --calls 1
    echo "# cargo run -q --release -- server --login-grace $g ...; then python3 ch16-what-goes-wrong/quiet.py 2223 5"
    python3 "$HERE/quiet.py" "$PORT" 5
    wait "$SERVER" 2>/dev/null || true
    SERVER=
    echo "# conch-server's log"
    grep -E '^Connection from|^conch-server: ' "$O/grace-$g.log"
  done; } | scrub >"$O/grace.txt"
{ header "the caller who says nothing, against conch-server with --login-grace 0 and 2 (README step 11)"
  cat "$O/grace.txt"; } >"$R-grace.txt"

# 16.8: what conch is made of (README step 12)
{ header "cargo tree -p conch -e normal; grep -A 3 'name = \"libc\"' Cargo.lock; shasum -a 256 ~/.cargo/registry/cache/*/libc-0.2.191.crate; otool -L (or ldd) on conch"
  nice -n 19 cargo tree -q -p conch -e normal 2>/dev/null
  echo "# grep -A 3 'name = \"libc\"' Cargo.lock"
  grep -A 3 'name = "libc"' Cargo.lock
  echo "# shasum -a 256 ~/.cargo/registry/cache/*/libc-0.2.191.crate"
  shasum -a 256 "${CARGO_HOME:-$HOME/.cargo}"/registry/cache/*/libc-0.2.191.crate | sed 's/  .*\//  ~\/.cargo\/registry\/cache\/...\//'
  if command -v otool >/dev/null; then
    echo "# otool -L target/release/conch"
    otool -L "$CONCH" | tail -n +2
  else
    echo "# ldd target/release/conch"
    ldd "$CONCH"
  fi; } | scrub >"$R-deps.txt"

# 16.8: how long a login takes here, to know what half a second more
# would look like: 21 logins each, interleaved. The built program is
# timed, not cargo run, whose own start-up would be in the time
# (README step 13 times one login of each the same way).
{ header "21 logins each, interleaved, the whole command timed: ../target/release/conch exec --known-hosts lab/sshd/known_hosts -i lab/sshd/kavya_ed25519 -p 2222 127.0.0.1 true (run.sh's copy of it); ssh -F lab/sshd/ssh_config lab true"
  : >"$O/times"
  for i in $(seq 1 21); do
    a=$(now)
    "$CONCH" exec --known-hosts lab/sshd/known_hosts -i "$KEY" -p "$LAB" \
      127.0.0.1 true </dev/null
    b=$(now)
    echo "conch $(ms "$a" "$b")" >>"$O/times"
    a=$(now)
    ssh -F lab/sshd/ssh_config lab true </dev/null
    b=$(now)
    echo "ssh $(ms "$a" "$b")" >>"$O/times"
  done
  for who in conch ssh; do
    t=$(grep "^$who " "$O/times" | cut -d ' ' -f 2 | sort -n)
    echo "$who: median $(echo "$t" | sed -n 11p) ms, fastest $(echo "$t" | head -n 1), slowest $(echo "$t" | tail -n 1)"
  done; } >"$R-timing.txt"
rm -f "$O/times"
# README step 13 as a reader types it in zsh, the Mac's shell, whose
# `time` prints one line ending in "total" (bash prints real/user/sys).
if command -v zsh >/dev/null; then
  { header "zsh: README step 13, one login of each"
    zsh -c "time ../target/release/conch exec --known-hosts lab/sshd/known_hosts -i $KEY -p $LAB 127.0.0.1 true; time ssh -F lab/sshd/ssh_config lab true" </dev/null 2>&1 |
      perl -pe 's/-p \d+ /-p 2222 /'; } | scrub >"$R-time-one.txt"
fi
# byhand.py's section 16.8 works with these times, so it runs after them
{ header "python3 code/ch16-what-goes-wrong/byhand.py --answers ($(python3 --version))"
  python3 "$HERE/byhand.py" --answers; } >"$R-byhand.txt"

# 16.4: the same attack on aes256-gcm@openssh.com, without strict KEX:
# the box's EXT_INFO is 356 bytes under GCM (README step 15)
m=$(mark)
nikhil "$LAB" --drop "$DROP_GCM"
kavya "$NIK" --no-strict -c aes256-gcm@openssh.com >"$O/kavya.txt" || true
unnikhil
{ header "cargo run -q --release -- terrapin 2231 2222 --drop $DROP_GCM; then exec --log --no-strict -c aes256-gcm@openssh.com --host-key-alias '[127.0.0.1]:2222' ... -p 2231 127.0.0.1 uname -sm"
  grep -E "$LOGIN" "$O/kavya.txt"
  echo "# Nikhil's tamperer"
  grep -E '^Nikhil (added|dropped)' "$O/nikhil.txt"
  echo "# the lab sshd's log: grep -E '^(Accepted|Connection closed)' lab/sshd/sshd.log"
  since "$m" | grep -E '^(Accepted|Connection closed)' || true; } |
  scrub >"$R-terrapin-gcm.txt"

# 16.9: strict KEX and new keys together: 3 MiB with a rekey every MiB,
# conch against the lab sshd, then the Mac's ssh against conch-server,
# with each cipher (README step 16)
rm -f "$O/big3.bin"
head -c 3145728 /dev/urandom >"$O/big3.bin"
{ header "cargo run -q --release -- exec --log --log-rekey -o RekeyLimit=1M -c CIPHER --known-hosts lab/sshd/known_hosts -i lab/sshd/kavya_ed25519 -p 2222 127.0.0.1 cat \"\$PWD/lab/out/ch16/big3.bin\" >lab/out/ch16/copy.bin"
  for c in chacha20-poly1305@openssh.com aes256-gcm@openssh.com; do
    echo "# -c $c"
    "$CONCH" exec --log --log-rekey -o RekeyLimit=1M -c "$c" \
      --known-hosts lab/sshd/known_hosts -i "$KEY" -p "$LAB" 127.0.0.1 \
      cat "$PWD/$O/big3.bin" </dev/null >"$O/copy.bin" 2>"$O/rekey.err"
    grep -E 'strict KEX|NEWKEYS|waited|in place' "$O/rekey.err"
    cmp "$O/copy.bin" "$O/big3.bin" && echo "the copy and the file: same"
  done; } | scrub >"$R-rekey.txt"
serve "$O/server.log" -o RekeyLimit=1M \
  -o Ciphers=chacha20-poly1305@openssh.com,aes256-gcm@openssh.com --log-rekey
{ header "cargo run -q --release -- server --log --log-rekey -o RekeyLimit=1M -o Ciphers=chacha20-poly1305@openssh.com,aes256-gcm@openssh.com ... 2>server.log; then ssh -F lab/sshd/ssh_config -o UserKnownHostsFile=lab/out/ch16/known_hosts -p 2223 -c CIPHER lab cat \"\$PWD/lab/out/ch16/big3.bin\" >lab/out/ch16/copy.bin"
  for c in chacha20-poly1305@openssh.com aes256-gcm@openssh.com; do
    echo "# -c $c"
    macssh -p "$PORT" -c "$c" lab cat "$PWD/$O/big3.bin" >"$O/copy.bin"
    cmp "$O/copy.bin" "$O/big3.bin" && echo "the copy and the file: same"
  done
  unserve
  echo "# grep -E 'strict KEX|NEWKEYS|waited|in place' server.log"
  grep -E 'strict KEX|NEWKEYS|waited|in place' "$O/server.log"; } |
  scrub >"$R-rekey-ssh.txt"
rm -f "$O/big3.bin" "$O/copy.bin"

# 16.11: the ledger tonight: conch's sftp through the tap, the hybrid
# key exchange and strict KEX (README step 14)
rm -f "$O/ledger-night.csv" "$O/night.cap"
"$CONCH" tap "$TAP" "$LAB" --capture "$O/night.cap" >"$O/tap-night.txt" 2>&1 &
TAPPID=$!
up "$TAP"
"$CONCH" sftp --log --host-key-alias "$ALIAS" --known-hosts lab/sshd/known_hosts \
  -i "$KEY" -p "$TAP" 127.0.0.1 get "$PWD/$LEDGER" "$O/ledger-night.csv" \
  >"$O/sftp-night.txt" 2>&1
wait "$TAPPID" 2>/dev/null || true
TAPPID=
{ header "cargo run -q --release -- tap 2230 2222 --capture lab/out/ch16/night.cap; then sftp --log --host-key-alias '[127.0.0.1]:2222' --known-hosts lab/sshd/known_hosts -i lab/sshd/kavya_ed25519 -p 2230 127.0.0.1 get \"\$PWD/$LEDGER\" lab/out/ch16/ledger-night.csv"
  grep -E "$LOGIN|^got " "$O/sftp-night.txt"
  echo "# the tap's login table"
  sed -n '/^The login table/,$p' "$O/tap-night.txt"
  echo "# cmp lab/out/ch16/ledger-night.csv $LEDGER && echo same"
  cmp "$O/ledger-night.csv" "$LEDGER" && echo same
  echo "# what Nikhil kept: wc -c, then grep -c -a for two things the ledger holds"
  wc -c <"$O/night.cap" | tr -d ' '
  for w in Ramkali 387.63; do
    echo "$w: $(grep -c -a "$w" "$O/night.cap" || true)"
  done
  echo "# the same two in the ledger itself"
  for w in Ramkali 387.63; do
    echo "$w: $(grep -c "$w" "$LEDGER" || true)"
  done; } | scrub >"$R-night.txt"

# --- the checks ---
grep -q "^conch $VERSION\$" "$R-version.txt"
grep -q '^§16.2 IGNORE: payload 1 (type 2) + 4 (an empty string) = 5; 4 + 1 + 5 = 10; padding 6: 16 bytes$' "$R-byhand.txt"
grep -q '^§16.3 sealed: 1 + 318 = 319, padding 9 makes 328; 4 + 328 + 16 = 348 bytes on the wire$' "$R-byhand.txt"
grep -q '^§16.5 on the wire: 4 + 1 + 231 = 236, padding 4: 240 bytes' "$R-byhand.txt"
! grep -q 'FAILED' "$R-test.txt"
grep -q 'strict::tests::strict_ignore_before_newkeys ... ok' "$R-test.txt"
case $(ssh -V 2>&1) in
  OpenSSH_10.5p1*) [ "$DROP" = 348 ] && [ "$DROP_GCM" = 356 ] ;;
esac
grep -q '^Accepted publickey' "$R-before.txt"
grep -q '^Nikhil added: .* 16 bytes, type 2 (IGNORE)' "$R-terrapin-nikhil.txt"
grep -q "^Nikhil dropped: $DROP sealed bytes in all" "$R-terrapin-nikhil.txt"
grep -q 'L to K     16  type 2 (IGNORE)' "$R-terrapin-tap.txt"
[ "$(grep -c ': match$' "$R-terrapin-tap.txt")" = 2 ]
grep -q '<- #1    16 bytes  type 2 (IGNORE), passed over' "$R-terrapin-kavya.txt"
grep -q '<- #4    44 bytes  type 6 (SERVICE_ACCEPT)' "$R-terrapin-kavya.txt"
! grep -q 'EXT_INFO' "$R-terrapin-kavya.txt"
grep -q '^Logged in' "$R-terrapin-kavya.txt"
grep -q '^Darwin\|^Linux' "$R-terrapin-kavya.txt"
grep -q '^Accepted publickey' "$R-terrapin-kavya.txt"
! grep -q -E 'error|fatal|Bad|Corrupt' "$R-terrapin-kavya.txt"
grep -q '  strict KEX: yes' "$R-strict-exec.txt"
grep -q -- '-> #0    44 bytes  type 5 (SERVICE_REQUEST)' "$R-strict-exec.txt"
grep -q '^Accepted publickey' "$R-strict-exec.txt"
grep -q 'strict KEX: type 2 (IGNORE) as packet 1, before the first NEWKEYS' "$R-strict-toward-k.txt"
! grep -q '^Accepted' "$R-strict-toward-k.txt"
grep -q 'strict KEX violation: unexpected packet type 2 (seqnr 1)' "$R-strict-toward-l.txt"
! grep -q '^Accepted' "$R-strict-toward-l.txt"
grep -q 'Bad packet length' "$R-dhruv.txt"
grep -q 'will use strict KEX ordering' "$R-strict-ssh.txt"
grep -q 'Authenticated to' "$R-strict-ssh.txt"
grep -q '  strict KEX: yes' "$R-strict-ssh.txt"
grep -q 'strict KEX violation: unexpected packet type 2 (seqnr 1)' "$R-strict-ssh-toward-k.txt"
[ "$(grep -c "^conch/src/term_unix.rs:.*extern" "$R-handlers.txt")" = 2 ]
! grep -q 'server.rs' "$R-handlers.txt"
grep -q 'still open after 5' "$R-grace.txt"
grep -q 'the box closed the line after 2' "$R-grace.txt"
grep -q 'libc v0.2.191' "$R-deps.txt"
[ "$(grep -c ': median ' "$R-timing.txt")" = 2 ]
[ ! -f "$R-time-one.txt" ] || [ "$(grep -c ' total$' "$R-time-one.txt")" = 2 ]
grep -q 'strict KEX: yes' "$R-night.txt"
grep -q '^same$' "$R-night.txt"
grep -q '^Ramkali: 0$' "$R-night.txt"
[ "$(grep -c ': match$' "$R-night.txt")" = 2 ]
grep -q 'the GCM tag does not match' "$R-terrapin-gcm.txt"
! grep -q '^Accepted' "$R-terrapin-gcm.txt"
[ "$(grep -c 'the copy and the file: same' "$R-rekey.txt")" = 2 ]
[ "$(grep -c 'the copy and the file: same' "$R-rekey-ssh.txt")" = 2 ]
# Two changes of keys on the Mac; in the lab VM more of the file is on
# its way when the first one starts, and each copy changes keys once.
grep -q 'new keys 1 in place' "$R-rekey.txt"
grep -q 'new keys 1 in place' "$R-rekey-ssh.txt"
case $(uname -s) in
  Darwin)
    grep -q 'new keys 2 in place' "$R-rekey.txt"
    grep -q 'new keys 2 in place' "$R-rekey-ssh.txt"
    ;;
esac
grep -q '1 packet waited for NEWKEYS, sent now as #0\|packets waited for NEWKEYS, sent now as #0 ' "$R-rekey.txt"
# No home folder, login name or host name in a results file.
for f in "$RAW/$CH"-*.txt; do
  if grep -q -e "$HOME" -e "$ME" -e "$HOST" "$f"; then
    echo "$CH: $f names the home folder, the login or the host" >&2
    exit 1
  fi
done
for p in "$PORT" "$TAP" "$NIK"; do
  if busy "$p"; then echo "$CH: a party is still listening on $p" >&2; exit 1; fi
done
echo "$CH: all runs match the book (results/raw/$CH-*.txt)"
