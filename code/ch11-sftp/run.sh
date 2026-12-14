#!/bin/sh
# Chapter 11: reruns every output the chapter quotes into
# results/raw/ch11-*.txt and checks what it prints (from the ssh-book
# folder: sh code/ch11-sftp/run.sh). The chapter does not ask you to run
# it. Follows code/lab/run-template.sh.
#
# Parties, each a process on 127.0.0.1: the lab sshd (OpenSSH, with its
# own sftp-server) on LAB_SSHD_PORT (2222), conch-server serving one
# folder over SFTP on PORT_CONCH (2223), and `conch lag`, a relay that
# holds every byte 20 ms each way, on PORT_LAG (2232). The Mac's own
# sftp and scp use the lab's client settings (-F lab/sshd/ssh_config)
# and a known_hosts file of the chapter's own: never ~/.ssh.
#
# Scratch files live in lab/out/ch11/. The two big files (64 MiB and 4
# MiB) are made here and deleted again; at most two copies of the big
# one exist at a time (about 134 MB).
#
# What differs in every run: conch-server's host key (new each run),
# the times, and every speed (they depend on the machine and on what
# else it is doing). The scrub writes the login <you>, the host <host>,
# the code folder <code folder>, and cuts the ports.
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/../lab/env.sh"
CH=ch11
RAW=$RESULTS/raw
mkdir -p "$RAW" "$OUT/$CH"
cd "$CODE"
PORT=$PORT_CONCH
LAB=$LAB_SSHD_PORT
LAG=${PORT_LAG:-2232}
ME=$(id -un)
HOST=$(hostname -s)
O=lab/out/$CH
LEDGER=ch01-what-nikhil-sees/sanwer/ledger-2026-12-14.csv
KEY=lab/sshd/kavya_ed25519

busy() { lsof -nP -iTCP:"$1" -sTCP:LISTEN >/dev/null 2>&1; }
SERVER= RELAY= STARTED_SSHD=
cleanup() {
  [ -n "$SERVER" ] && kill "$SERVER" 2>/dev/null || true
  [ -n "$RELAY" ] && kill "$RELAY" 2>/dev/null || true
  rm -f "$O/year.csv" "$O/year.down" "$O/month.csv" "$O/month.down" \
    "$O/sanwer/year.csv" "$O/head-office/year.csv" "$O/head-office/year.back.csv"
  [ -n "$STARTED_SSHD" ] && sh lab/lab-sshd.sh stop >/dev/null 2>&1 || true
}
trap cleanup EXIT INT TERM
for p in "$PORT" "$LAG"; do
  for _ in 1 2 3 4 5 6 7 8 9 10; do busy "$p" || break; sleep 1; done
  if busy "$p"; then echo "$CH: port $p is busy" >&2; exit 1; fi
done

nice -n 19 cargo build -q --release -j 2
# A private copy: the shared target/ may be rebuilt by another checkout
# while this script runs. rm first: on macOS, writing over a binary that
# a process is running gets the next process killed.
rm -f "$O/conch"
cp "$CARGO_TARGET_DIR/release/conch" "$O/conch"
"$O/conch" --version | grep -qx 'conch 0.11.0' || {
  echo "$CH: target/release/conch is not 0.11.0 (another checkout rebuilt it?)" >&2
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
  ME=$ME HOST=$HOST CODEDIR=$CODE HOMEDIR=$HOME P1=$PORT P2=$LAB P3=$LAG \
    perl -pe 's/\Q$ENV{CODEDIR}\E/<code folder>/g; s/\Q$ENV{HOMEDIR}\E/~/g;
      s/\b\Q$ENV{ME}\E\b/<you>/g; s/\b\Q$ENV{HOST}\E\b/<host>/g;
      s/127\.0\.0\.1:\d+/127.0.0.1:.../g; s/\[127\.0\.0\.1\]:\d+/[127.0.0.1]:.../g;
      s/port \d+/port .../g; s/-P \d+/-P .../g'
}
now() { python3 -c 'import time; print("%.3f" % time.time())'; }
ms() { python3 -c "print(round(($2 - $1) * 1000))"; }

# conch-server in the background, for N connections; its log to FILE.
serve() {
  n=$1 log=$2
  shift 2
  "$CONCH" server --host-key "$O/host_ed25519" \
    --authorized-keys "$O/authorized_keys" --port "$PORT" --calls "$n" \
    --sftp "$O/sanwer" --sftp-log "$O/sftp-server.log" "$@" 2>"$log" &
  SERVER=$!
  for _ in $(seq 1 50); do busy "$PORT" && return; sleep 0.1; done
  echo "$CH: conch-server did not start" >&2
  cat "$log" >&2
  exit 1
}
served() {
  for _ in $(seq 1 50); do kill -0 "$SERVER" 2>/dev/null || break; sleep 0.1; done
  wait "$SERVER" || true
  SERVER=
}
# conch with Kavya's key, against the lab sshd or conch-server.
LABSFTP="--known-hosts lab/sshd/known_hosts -i $KEY -p $LAB 127.0.0.1"
BOXSFTP="$CONCH sftp --known-hosts $O/known_hosts -i $KEY -p $PORT 127.0.0.1"
MACSFTP="sftp -F lab/sshd/ssh_config -o UserKnownHostsFile=$O/known_hosts -P $PORT"

{ header "cargo run -q --release -- --version"; "$CONCH" --version; } \
  >"$RAW/$CH-version.txt"
{ header "python3 code/ch11-sftp/byhand.py --answers ($(python3 --version))"
  python3 "$HERE/byhand.py" --answers; } >"$RAW/$CH-byhand.txt"
{ header "cargo test -q --release -p conch -- --test-threads 1 sftp"
  nice -n 19 cargo test --release -j 2 -p conch -- --test-threads 1 sftp 2>&1 |
    grep -E '^test |^test result|^running [1-9]' |
    grep -v ' 0 passed; 0 failed'; } >"$RAW/$CH-test.txt"

# The lab's client key (made by lab-sshd.sh) and Kavya's key from
# chapter 6, in the lab's authorized_keys (never in ~/.ssh).
if ! sh lab/lab-sshd.sh status >/dev/null 2>&1 || ! busy "$LAB"; then
  sh lab/lab-sshd.sh start >/dev/null
  STARTED_SSHD=1
fi
if [ ! -f "$KEY" ]; then
  ssh-keygen -q -t ed25519 -N '' -C kavya@head-office -f "$KEY"
fi
grep -q "$(cut -d ' ' -f 2 "$KEY.pub")" lab/sshd/authorized_keys ||
  cat "$KEY.pub" >>lab/sshd/authorized_keys

# 11.3: one ledger from OpenSSH's sftp-server, packet by packet
# (README step 1)
mkdir -p "$O/head-office"
rm -f "$O/head-office/ledger-2026-12-14.csv"
{ header "cargo run -q --release -- sftp --trace --log --known-hosts lab/sshd/known_hosts -i lab/sshd/kavya_ed25519 -p 2222 127.0.0.1 get \$PWD/$LEDGER lab/out/ch11/head-office/ledger-2026-12-14.csv"
  CONCH_SEED=$FIXED_SEED $CONCH sftp --trace --log $LABSFTP get "$PWD/$LEDGER" \
    "$O/head-office/ledger-2026-12-14.csv" 2>&1
  echo "# cmp lab/out/ch11/head-office/ledger-2026-12-14.csv $LEDGER && echo same"
  cmp "$O/head-office/ledger-2026-12-14.csv" "$LEDGER" && echo same; } |
  scrub >"$RAW/$CH-lab-get.txt"

# 11.5: conch-server's folder, its key, who may log in (README step 2)
rm -rf "$O/sanwer" "$O/head-office"
mkdir -p "$O/sanwer" "$O/head-office"
cp "$LEDGER" "$O/sanwer/"
chmod 600 "$O/sanwer/ledger-2026-12-14.csv"
TZ=Asia/Kolkata touch -t 202612140610 "$O/sanwer/ledger-2026-12-14.csv"
rm -f "$O/host_ed25519" "$O/host_ed25519.pub" "$O/sftp-server.log"
"$CONCH" keygen -f "$O/host_ed25519" -C sanwer-box >/dev/null
cat lab/sshd/client_ed25519.pub "$KEY.pub" >"$O/authorized_keys"
echo "[127.0.0.1]:$PORT $(cut -d ' ' -f 1,2 "$O/host_ed25519.pub")" >"$O/known_hosts"

# 11.5: the Mac's sftp against conch-server (README step 3)
serve 1 "$O/mac-sftp-server.log" --log
printf 'ls -l\nget ledger-2026-12-14.csv lab/out/ch11/head-office/mac.csv\nget ../../etc/passwd lab/out/ch11/passwd\nbye\n' \
  >"$O/batch"
{ header "sftp -b lab/out/ch11/batch -F lab/sshd/ssh_config -o UserKnownHostsFile=lab/out/ch11/known_hosts -P 2223 lab"
  echo "# cat lab/out/ch11/batch"
  cat "$O/batch"
  echo "# the run"
  $MACSFTP -b "$O/batch" lab 2>&1 | grep -v '^\*\*' || true
  echo "# ls lab/out/ch11/passwd"
  ls "$O/passwd" 2>&1 || true; } | scrub >"$RAW/$CH-mac-sftp.txt"
served
rm -f "$O/head-office/mac.csv"
{ header "the logs of that run: conch-server's (grep subsystem, Starting) and conch sftp-server's (lab/out/ch11/sftp-server.log)"
  grep -E 'subsystem|Starting session' "$O/mac-sftp-server.log"
  echo "# cat lab/out/ch11/sftp-server.log"
  cat "$O/sftp-server.log"; } | scrub >"$RAW/$CH-mac-sftp-server.txt"

# 11.5: scp, which speaks SFTP since OpenSSH 9.0, then scp -O, the old
# way (README step 4)
printf 'date,litre_rate_cow,litre_rate_buffalo\n2026-12-15,38.50,52.00\n' \
  >"$O/rates-2026-12-15.csv"
rm -f "$O/sftp-server.log"
serve 2 "$O/scp-server.log" --log
{ header "scp -v -F lab/sshd/ssh_config -o UserKnownHostsFile=lab/out/ch11/known_hosts -P 2223 lab/out/ch11/rates-2026-12-15.csv lab:rates-2026-12-15.csv 2>scp-v.txt; grep -E 'Sending subsystem|Exit status' scp-v.txt"
  scp -v -F lab/sshd/ssh_config -o UserKnownHostsFile="$O/known_hosts" -P "$PORT" \
    "$O/rates-2026-12-15.csv" lab:rates-2026-12-15.csv 2>"$O/scp-v.txt"
  grep -E 'Sending subsystem|Exit status' "$O/scp-v.txt"
  echo "# scp -O -v ... lab/out/ch11/rates-2026-12-15.csv lab:\$PWD/lab/out/ch11/legacy.csv 2>scp-O.txt; grep -E 'Sending command|Exit status' scp-O.txt"
  scp -O -v -F lab/sshd/ssh_config -o UserKnownHostsFile="$O/known_hosts" -P "$PORT" \
    "$O/rates-2026-12-15.csv" "lab:$PWD/$O/legacy.csv" 2>"$O/scp-O.txt"
  grep -E 'Sending command|Exit status' "$O/scp-O.txt"
  echo "# ls lab/out/ch11/sanwer lab/out/ch11/legacy.csv"
  ls "$O/sanwer" "$O/legacy.csv"; } | scrub >"$RAW/$CH-scp.txt"
served
{ header "the log of those two connections: conch-server's (grep CHANNEL_REQUEST, Starting) and conch sftp-server's"
  grep -E '"subsystem"|"exec"|Starting session' "$O/scp-server.log"
  echo "# cat lab/out/ch11/sftp-server.log"
  cat "$O/sftp-server.log"; } | scrub >"$RAW/$CH-scp-server.txt"
rm -f "$O/legacy.csv" "$O/sanwer/rates-2026-12-15.csv"

# 11.6: the nightly copy, each way, conch and conch (README step 5)
yes 'Sanwer,2026-12-14,Ramkali Choudhary,7.3,5.9,387.63' |
  head -c 67108864 >"$O/year.csv"
rm -f "$O/sftp-server.log"
serve 4 "$O/nightly-server.log"
{ header "the nightly copy: four runs of cargo run -q --release -- sftp --known-hosts lab/out/ch11/known_hosts -i lab/sshd/kavya_ed25519 -p 2223 127.0.0.1 ..."
  echo "# ... get ledger-2026-12-14.csv lab/out/ch11/head-office/ledger-2026-12-14.csv"
  $BOXSFTP get ledger-2026-12-14.csv "$O/head-office/ledger-2026-12-14.csv" 2>&1
  echo "# head office's copy: its mode (octal), size, and modification time in Indore"
  TZ=Asia/Kolkata perl -MPOSIX=strftime -e '@s = stat $ARGV[0] or die;
    printf "mode %o, %d bytes, modified %s, lab/out/ch11/head-office/ledger-2026-12-14.csv\n",
      $s[2] & 07777, $s[7], strftime("%Y-%m-%d %H:%M", localtime $s[9])' "$O/head-office/ledger-2026-12-14.csv"
  echo "# ... put lab/out/ch11/head-office/ledger-2026-12-14.csv ledger-2026-12-14.checked.csv"
  $BOXSFTP put "$O/head-office/ledger-2026-12-14.csv" ledger-2026-12-14.checked.csv 2>&1
  echo "# ... put lab/out/ch11/year.csv year.csv"
  $BOXSFTP put "$O/year.csv" year.csv 2>&1
  rm -f "$O/year.csv"
  echo "# ... get year.csv lab/out/ch11/head-office/year.csv"
  $BOXSFTP get year.csv "$O/head-office/year.csv" 2>&1
  echo "# shasum -a 256 lab/out/ch11/head-office/* lab/out/ch11/sanwer/*"
  shasum -a 256 "$O"/head-office/* "$O"/sanwer/*
  echo "# shasum -a 256 $LEDGER"
  shasum -a 256 "$LEDGER"; } | sed -E 's/, [0-9]+ ms, [0-9.]+ MiB\/s/, ... ms, ... MiB\/s/' |
  scrub >"$RAW/$CH-nightly.txt"
served
rm -f "$O/sanwer/year.csv"
# The year file stays in head-office/ for the resume run below.

# 11.8: Dhruv's cat over exec, and what SFTP does instead (README step 6)
serve 6 "$O/dhruv-server.log"
EXEC="$CONCH exec --known-hosts $O/known_hosts -i $KEY -p $PORT 127.0.0.1"
{ header "Dhruv's copy, and Kavya's: cargo run -q --release -- exec ... (conch-server on 2223) and sftp ..."
  echo "# shasum -a 256 lab/out/ch11/head-office/ledger-2026-12-14.csv"
  shasum -a 256 "$O/head-office/ledger-2026-12-14.csv"
  echo "# ... exec ... cat \$PWD/lab/out/ch11/sanwer/ledger-2026-12-15.csv >lab/out/ch11/head-office/ledger-2026-12-14.csv; echo \"exit \$?\"; wc -c ..."
  set +e
  $EXEC cat "$PWD/$O/sanwer/ledger-2026-12-15.csv" \
    >"$O/head-office/ledger-2026-12-14.csv" 2>"$O/cat.err" </dev/null
  echo "exit $?"
  set -e
  cat "$O/cat.err"
  wc -c "$O/head-office/ledger-2026-12-14.csv" | sed -E 's/^ +//'
  echo "# cp $O/sanwer/ledger-2026-12-14.csv $O/head-office/ (the good copy back)"
  cp -p "$O/sanwer/ledger-2026-12-14.csv" "$O/head-office/"
  echo "# ... sftp ... get ledger-2026-12-15.csv lab/out/ch11/head-office/ledger-2026-12-14.csv; echo \"exit \$?\""
  set +e
  $BOXSFTP get ledger-2026-12-15.csv "$O/head-office/ledger-2026-12-14.csv" 2>&1
  echo "exit $?"
  set -e
  shasum -a 256 "$O/head-office/ledger-2026-12-14.csv"
  echo "# ... sftp ... --stop-after 33554432 get year.csv lab/out/ch11/head-office/year.back.csv"
  cp "$O/head-office/year.csv" "$O/sanwer/year.csv"
  rm -f "$O/head-office/year.csv"
  set +e
  $CONCH sftp --stop-after 33554432 --known-hosts "$O/known_hosts" -i "$KEY" \
    -p "$PORT" 127.0.0.1 get year.csv "$O/head-office/year.back.csv" 2>&1
  echo "exit $?"
  set -e
  wc -c "$O/head-office/year.back.csv" | sed -E 's/^ +//'
  echo "# ... sftp ... --resume get year.csv lab/out/ch11/head-office/year.back.csv"
  $CONCH sftp --resume --known-hosts "$O/known_hosts" -i "$KEY" \
    -p "$PORT" 127.0.0.1 get year.csv "$O/head-office/year.back.csv" 2>&1
  shasum -a 256 "$O/sanwer/year.csv" "$O/head-office/year.back.csv"
  rm -f "$O/sanwer/year.csv" "$O/head-office/year.back.csv"
  echo "# ... exec ... 'cat >\$PWD/lab/out/ch11/sanwer/by-cat.csv' <lab/out/ch11/head-office/ledger-2026-12-14.csv"
  $EXEC "cat >$PWD/$O/sanwer/by-cat.csv" <"$O/head-office/ledger-2026-12-14.csv"
  echo "# ... sftp ... ls /"
  $BOXSFTP ls / 2>/dev/null; } |
  sed -E 's/, [0-9]+ ms, [0-9.]+ MiB\/s/, ... ms, ... MiB\/s/' |
  scrub >"$RAW/$CH-dhruv.txt"
served
rm -f "$O/sanwer/by-cat.csv"

# 11.9: out of the folder, by .. and by a link (README step 7)
ln -sfn /etc "$O/sanwer/etc-link"
serve 3 "$O/escape-server.log"
rm -f "$O/sftp-server.log"
{ header "cargo run -q --release -- sftp --known-hosts lab/out/ch11/known_hosts -i lab/sshd/kavya_ed25519 -p 2223 127.0.0.1 get ../../etc/passwd lab/out/ch11/passwd (then etc-link/passwd, then ls /)"
  set +e
  $BOXSFTP get ../../etc/passwd "$O/passwd" 2>&1
  echo "exit $?"
  echo "# ln -s /etc lab/out/ch11/sanwer/etc-link; ... get etc-link/passwd lab/out/ch11/passwd"
  $BOXSFTP get etc-link/passwd "$O/passwd" 2>&1
  echo "exit $?"
  set -e
  echo "# ... ls /"
  $BOXSFTP ls / 2>/dev/null
  echo "# ls lab/out/ch11/passwd"
  ls "$O/passwd" 2>&1 || true
  echo "# grep -E 'passwd|outside' lab/out/ch11/sftp-server.log"
  sleep 0.3
  grep -E 'passwd|outside' "$O/sftp-server.log"; } | scrub >"$RAW/$CH-escape.txt"
served
rm -f "$O/sanwer/etc-link"

# 11.7: how fast. One machine, one heavy job at a time; every copy
# moves the same 64 MiB from the lab sshd's sftp-server. (README step 8)
rm -f "$O/DIFFERS"
yes 'Sanwer,2026-12-14,Ramkali Choudhary,7.3,5.9,387.63' |
  head -c 67108864 >"$O/year.csv"
head -c 4194304 "$O/year.csv" >"$O/month.csv"
SRC=$PWD/$O/year.csv
printf 'get %s %s\n' "$SRC" "$O/year.down" >"$O/speed.batch"
{ header "64 MiB from the lab sshd (OpenSSH's sftp-server), 5 runs each, whole command timed; conch: sftp --requests N --known-hosts lab/sshd/known_hosts -i lab/sshd/kavya_ed25519 -p 2222 127.0.0.1 get \$PWD/lab/out/ch11/year.csv lab/out/ch11/year.down; OpenSSH: sftp -q -B 32768 -R N -b lab/out/ch11/speed.batch -F lab/sshd/ssh_config lab"
  for n in 1 16 64; do
    for who in conch openssh; do
      : >"$O/times"
      for i in 1 2 3 4 5; do
        a=$(now)
        if [ "$who" = conch ]; then
          $CONCH sftp --requests "$n" --known-hosts lab/sshd/known_hosts \
            -i "$KEY" -p "$LAB" 127.0.0.1 get "$SRC" "$O/year.down" 2>/dev/null
        else
          sftp -q -B 32768 -R "$n" -b "$O/speed.batch" -F lab/sshd/ssh_config \
            lab >/dev/null
        fi
        b=$(now)
        cmp -s "$O/year.csv" "$O/year.down" || echo "$who $n $i" >>"$O/DIFFERS"
        rm -f "$O/year.down"
        ms "$a" "$b" >>"$O/times"
      done
      t=$(sort -n "$O/times" | tr '\n' ' ')
      med=$(sort -n "$O/times" | sed -n 3p)
      echo "$who, $n in flight: median $med ms (runs, sorted: $t)"
    done
  done
  echo "# OpenSSH's default, no -B (it asks the box's limits@openssh.com and reads 261120 bytes at a time):"
  : >"$O/times"
  for i in 1 2 3 4 5; do
    a=$(now)
    sftp -q -b "$O/speed.batch" -F lab/sshd/ssh_config lab >/dev/null
    b=$(now)
    rm -f "$O/year.down"
    ms "$a" "$b" >>"$O/times"
  done
  echo "openssh, default (-R 64): median $(sort -n "$O/times" | sed -n 3p) ms (runs, sorted: $(sort -n "$O/times" | tr '\n' ' '))"
} | scrub >"$RAW/$CH-speed.txt"
rm -f "$O/year.csv"

# 11.7: the same with distance: conch lag holds every byte 20 ms each
# way; 4 MiB, 3 runs each (README step 9)
"$CONCH" lag "$LAG" "$LAB" 20 --calls 20 2>"$O/lag.log" &
RELAY=$!
for _ in $(seq 1 50); do busy "$LAG" && break; sleep 0.1; done
SRC=$PWD/$O/month.csv
printf 'get %s %s\n' "$SRC" "$O/month.down" >"$O/lag.batch"
{ header "4 MiB through conch lag 2232 2222 20 (20 ms each way), 3 runs each, whole command timed; conch: sftp --requests N --host-key-alias '[127.0.0.1]:2222' ... -p 2232 127.0.0.1 get \$PWD/lab/out/ch11/month.csv lab/out/ch11/month.down; OpenSSH: sftp -q -B 32768 -R N -o HostKeyAlias='[127.0.0.1]:2222' -P 2232 -b lab/out/ch11/lag.batch -F lab/sshd/ssh_config lab"
  for n in 1 16 64; do
    for who in conch openssh; do
      : >"$O/times"
      for i in 1 2 3; do
        a=$(now)
        if [ "$who" = conch ]; then
          $CONCH sftp --requests "$n" --host-key-alias "[127.0.0.1]:$LAB" \
            --known-hosts lab/sshd/known_hosts -i "$KEY" -p "$LAG" 127.0.0.1 \
            get "$SRC" "$O/month.down" 2>/dev/null
        else
          sftp -q -B 32768 -R "$n" -o HostKeyAlias="[127.0.0.1]:$LAB" \
            -P "$LAG" -b "$O/lag.batch" -F lab/sshd/ssh_config lab >/dev/null
        fi
        b=$(now)
        cmp -s "$O/month.csv" "$O/month.down" || echo "$who $n $i" >>"$O/DIFFERS"
        rm -f "$O/month.down"
        ms "$a" "$b" >>"$O/times"
      done
      t=$(sort -n "$O/times" | tr '\n' ' ')
      med=$(sort -n "$O/times" | sed -n 2p)
      echo "$who, $n in flight: median $med ms (runs, sorted: $t)"
    done
  done
  echo "# conch's own count for one run at 1 in flight (the copy alone, after the login):"
  $CONCH sftp --requests 1 --host-key-alias "[127.0.0.1]:$LAB" \
    --known-hosts lab/sshd/known_hosts -i "$KEY" -p "$LAG" 127.0.0.1 \
    get "$SRC" "$O/month.down" 2>&1 | grep '^got'
  rm -f "$O/month.down"
} | scrub >"$RAW/$CH-lag.txt"
kill "$RELAY" 2>/dev/null || true
wait "$RELAY" 2>/dev/null || true
RELAY=
rm -f "$O/month.csv" "$O/times"

# --- the checks: what the chapter quotes is still there ---
if [ -e "$O/DIFFERS" ]; then
  echo "$CH: a timed copy differs from its source:" >&2
  cat "$O/DIFFERS" >&2
  exit 1
fi
R=$RAW/$CH
grep -q '^conch 0.11.0$' "$R-version.txt"
grep -q '^§11.3 OPEN: 4 + 1 + 4 + (4 + 22) + 4 + 4 = 43 bytes$' "$R-byhand.txt"
grep -q 'sftp::tests::sftp_open_by_hand ... ok' "$R-test.txt"
grep -q 'sftp_server::tests::sftp_server_jail ... ok' "$R-test.txt"
! grep -q 'FAILED' "$R-test.txt"
grep -q '^<- VERSION, version 3, posix-rename@openssh.com' "$R-lab-get.txt"
grep -q '^<- id 2 ATTRS flags 0000000f: size 1832' "$R-lab-get.txt"
grep -q '^<- id 3 DATA 1832 bytes (1845 bytes)$' "$R-lab-get.txt"
grep -q '^same$' "$R-lab-get.txt"
grep -q '^-rw------- 1 ' "$R-mac-sftp.txt"
grep -q 'File "/../../etc/passwd" not found' "$R-mac-sftp.txt"
grep -q '"subsystem", want reply yes, "sftp"' "$R-mac-sftp-server.txt"
grep -q 'PERMISSION_DENIED) "/../../etc/passwd: outside the served folder"' "$R-mac-sftp-server.txt"
grep -q 'Sending subsystem: sftp' "$R-scp.txt"
grep -q 'Sending command: scp -v -t' "$R-scp.txt"
grep -q '"exec", want reply yes, "scp -v -t' "$R-scp-server.txt"
[ "$(grep -c "$(shasum -a 256 "$LEDGER" | cut -d ' ' -f 1)" "$R-nightly.txt")" = 4 ]
[ "$(grep -c '^efec60ab09d7f9527fa341a86cf4ab706cd7fea123ab900d0f768192a7b2226b ' "$R-nightly.txt")" = 2 ]
grep -q '^-rw------- .*ledger-2026-12-14.checked.csv$' "$R-dhruv.txt"
grep -q '^mode 600, 1832 bytes, modified 2026-12-14 06:10, lab/out/ch11/head-office/ledger' "$R-nightly.txt"
# A new file is rw-r--r-- on the Mac; Ubuntu also lets the owner's group
# write it (rw-rw-r--).
grep -q -e '^-rw-r--r-- .*by-cat.csv$' -e '^-rw-rw-r-- .*by-cat.csv$' "$R-dhruv.txt"
grep -q '^0 lab/out/ch11/head-office/ledger-2026-12-14.csv$' "$R-dhruv.txt"
grep -q 'NO_SUCH_FILE' "$R-dhruv.txt"
grep -q 'conch: error: stopped after 33554432 of 67108864 bytes' "$R-dhruv.txt"
grep -q '^resuming year.csv at byte 33554432 of 67108864$' "$R-dhruv.txt"
grep -q 'outside the served folder' "$R-escape.txt"
grep -q 'leads outside the served folder' "$R-escape.txt"
grep -q 'No such file' "$R-escape.txt"
[ "$(grep -c ': median ' "$R-speed.txt")" = 7 ]
[ "$(grep -c ' in flight: median ' "$R-lag.txt")" = 6 ]
# No home folder, login name or host name in a results file.
for f in "$RAW/$CH"-*.txt; do
  if grep -q -e "$HOME" -e "$ME" -e "$HOST" "$f"; then
    echo "$CH: $f names the home folder, the login or the host" >&2
    exit 1
  fi
done
for p in "$PORT" "$LAG"; do
  if busy "$p"; then echo "$CH: a party is still listening on $p" >&2; exit 1; fi
done
echo "$CH: all runs match the book (results/raw/$CH-*.txt)"
