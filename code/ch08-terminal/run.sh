#!/bin/sh
# Chapter 8: reruns every output the chapter quotes into
# results/raw/ch08-*.txt and checks what it prints (from the ssh-book
# folder: sh code/ch08-terminal/run.sh). The chapter does not ask you to
# run it. Follows code/lab/run-template.sh.
#
# Every terminal session here is played by `conch drive`: it opens a
# pseudo-terminal of its own, starts conch on it, types the keys in
# code/ch08-terminal/keys/*.keys and prints the screen. conch's packet log
# (--log) goes to a file, so it does not draw over the screen. Nobody sits
# at the keyboard, so the runs repeat; the numbers top prints, the times
# and OpenSSH's sealed bytes are new in every run.
#
# The lab sshd runs as you, so its log names your login: it is written
# <you>, the host name <host>, the code folder <code folder>, and the
# TCP ports are cut to "...".
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/../lab/env.sh"
CH=ch08
RAW=$RESULTS/raw
mkdir -p "$RAW" "$OUT/$CH"
cd "$CODE"
SSHD_PORT=$LAB_SSHD_PORT
ME=$(id -un)
HOST=$(hostname -s)
KEYS=ch08-terminal/keys

busy() { lsof -nP -iTCP:"$SSHD_PORT" -sTCP:LISTEN >/dev/null 2>&1; }
STARTED_SSHD=
cleanup() {
  [ -n "$STARTED_SSHD" ] && sh "$CODE/lab/lab-sshd.sh" stop >/dev/null 2>&1 || true
}
trap cleanup EXIT INT TERM
for _ in 1 2 3 4 5 6 7 8 9 10; do busy || break; sleep 1; done
if busy; then echo "$CH: port $SSHD_PORT is busy" >&2; exit 1; fi

nice -n 19 cargo build -q --release -j 2
# A private copy: the shared target/ may be rebuilt by another checkout
# while this script runs.
cp "$CARGO_TARGET_DIR/release/conch" "$OUT/$CH/conch"
"$OUT/$CH/conch" --version | grep -qx 'conch 0.8.0' || {
  echo "$CH: target/release/conch is not 0.8.0 (another checkout rebuilt it?)" >&2
  exit 1
}
CONCH=lab/out/$CH/conch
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

{ header "cargo run -q --release -- --version"; "$CONCH" --version; } \
  >"$RAW/$CH-version.txt"
{ header "python3 code/ch08-terminal/byhand.py --answers ($(python3 --version))"
  python3 "$HERE/byhand.py" --answers; } >"$RAW/$CH-byhand.txt"
{ header "cargo test --release -p conch -- pty term screen drive"
  nice -n 19 cargo test --release -j 2 -p conch -- --test-threads 1 \
    pty term screen drive 2>&1 |
    grep -E '^test |^test result|^running [1-9]'; } >"$RAW/$CH-test.txt"

sh "$CODE/lab/lab-sshd.sh" start >/dev/null
STARTED_SSHD=1
export CONCH_SEED=$FIXED_SEED
KH=lab/sshd/known_hosts
KEY=lab/sshd/kavya_ed25519
# Kavya's key from chapter 6, made once in the lab folder (never ~/.ssh).
if [ ! -f "$KEY" ]; then
  ssh-keygen -q -t ed25519 -N '' -C kavya@head-office -f "$KEY"
fi
grep -qF "$(cut -d ' ' -f 2 "$KEY.pub")" lab/sshd/authorized_keys ||
  cat "$KEY.pub" >>lab/sshd/authorized_keys
EXEC="exec -t --log --known-hosts $KH -i $KEY -p $SSHD_PORT 127.0.0.1"
# top's options differ: redraw every second and list only itself is
# -s 1 -pid on macOS, -d 1 -p on Linux (procps).
# shellcheck disable=SC2016
case $(uname -s) in
  Darwin) TOP='top -s 1 -pid $$' ;;
  *) TOP='top -d 1 -p $$' ;;
esac

# One session: drive SIZE KEYS NAME [conch flags and command...]. The
# screen goes to ch08-NAME.txt, conch's log to ch08-NAME-log.txt.
session() {
  size=$1 keys=$2 name=$3
  shift 3
  log=$OUT/$CH/$name.log
  if [ "$name" = panic ]; then
    # no log: the panic's message goes to the screen, as it would
    { header "$CONCH drive --size $size --keys $KEYS/$keys -- $CONCH $*"
      "$CONCH" drive --size "$size" --keys "$KEYS/$keys" -- "$CONCH" "$@" ||
        true; } | scrub >"$RAW/$CH-$name.txt"
    return
  fi
  { header "$CONCH drive --size $size --keys $KEYS/$keys --stderr $name.log -- $CONCH $*"
    "$CONCH" drive --size "$size" --keys "$KEYS/$keys" --stderr "$log" \
      --record "$OUT/$CH/$name.raw" -- "$CONCH" "$@" || true; } |
    scrub >"$RAW/$CH-$name.txt"
  { header "the log conch wrote in that run ($name.log)"; cat "$log"; } |
    scrub >"$RAW/$CH-$name-log.txt"
}
mark=$(($(wc -l <lab/sshd/sshd.log) + 1))

# 8.4: the box's terminal, seen from inside
# shellcheck disable=SC2016
session 64x16 stty.keys stty $EXEC 'tty; stty size; echo TERM=$TERM; stty -a | grep -o -E "speed [0-9]+ baud|intr = [^;]*|; erase = [^;]*|-?icanon|-?isig|-?echo "'
# 8.5: Dhruv's --cooked, then raw mode with top
# shellcheck disable=SC2016
session 72x16 cooked.keys cooked exec -t --cooked --log --known-hosts $KH \
  -i $KEY -p "$SSHD_PORT" 127.0.0.1 "$TOP"
# shellcheck disable=SC2016
session 72x16 top.keys top $EXEC "$TOP"
{ header "head -c 120 top.raw | cat -v"; head -c 120 "$OUT/$CH/top.raw" | cat -v; echo; } |
  scrub >"$RAW/$CH-top-bytes.txt"
# 8.6: a panic in raw mode, and kill -9
# shellcheck disable=SC2016
session 72x16 panic.keys panic exec -t --panic-after 1500 --known-hosts $KH \
  -i $KEY -p "$SSHD_PORT" 127.0.0.1 "$TOP"
# shellcheck disable=SC2016
session 72x16 kill.keys kill $EXEC "$TOP"
# 8.7: Ctrl-C as a byte, and as a "signal" request
SH="env PS1='sanwer\$ ' /bin/sh -i"
session 48x8 byte.keys byte $EXEC "$SH"
session 48x8 signal.keys signal exec -t --ctrl-c-as-signal --log \
  --known-hosts $KH -i $KEY -p "$SSHD_PORT" 127.0.0.1 "$SH"
# 8.8 and 8.9: vi on the ledger; the window grows from 48 to 72 columns
session 48x12 vi.keys vi $EXEC \
  "cd $CODE/ch01-what-nikhil-sees/sanwer && vi --clean -n ledger-2026-12-14.csv"
sleep 1
# What the lab sshd wrote about these sessions (README step 9).
{ header "grep -E 'pty-req|alloc|Starting session|window-change|req signal|killpg' lab/sshd/sshd.log"
  tail -n +"$mark" lab/sshd/sshd.log |
    grep -E 'request pty-req|session_pty_req|Starting session|request window-change|req signal|killpg'; } |
  scrub >"$RAW/$CH-sshd.txt"
sh "$CODE/lab/lab-sshd.sh" stop >/dev/null
STARTED_SSHD=

# --- the checks: what the chapter quotes is still there ---
R=$RAW/$CH
grep -q '^conch 0.8.0$' "$R-version.txt"
grep -q '^§8.4 sealed: 1 + 301 = 302, padding 10, packet_length 312; 4 + 312 + 16 = 332 bytes on the wire$' "$R-byhand.txt"
grep -q '^§8.8 sealed: 1 + 39 = 40, padding 8, packet_length 48; 4 + 48 + 16 = 68 bytes on the wire$' "$R-byhand.txt"
grep -q 'pty::tests::pty_modes_by_hand ... ok' "$R-test.txt"
! grep -q 'FAILED' "$R-test.txt"
grep -q 'pty-req: TERM xterm-256color, 64 × 16 characters, 0 × 0 pixels, 49 modes in 246 bytes' "$R-stty-log.txt"
grep -q '"pty-req", want reply yes' "$R-stty-log.txt"
grep -A1 '"pty-req", want reply yes' "$R-stty-log.txt" | grep -q ', 332 bytes, sealed'
# Ubuntu 26.04's tty (uutils coreutils) ends its line with no line break,
# so there the size follows the PTY's name on the same line.
grep -q -e '^|16 64 ' -e '^|/dev/pts/[0-9]*16 64 ' "$R-stty.txt"
grep -q 'TERM=xterm-256color' "$R-stty.txt"
OK='the terminal after it: echo on, line editing (icanon) on, Ctrl-C as a signal (isig) on'
RAWMODE='the terminal after it: echo off, line editing (icanon) off, Ctrl-C as a signal (isig) off'
grep -q "^$OK" "$R-stty.txt"
grep -q 'the program ended: killed by signal INT' "$R-cooked.txt"
! grep -q 'typed' "$R-cooked-log.txt"
grep -q '1 byte typed: 71' "$R-top-log.txt"
grep -A1 '1 byte typed: 71' "$R-top-log.txt" | grep -q ', 36 bytes, sealed'
grep -q '"exit-status", status 0' "$R-top-log.txt"
grep -q "^$OK" "$R-top.txt"
grep -q 'panicked at' "$R-panic.txt"
grep -q 'the program ended: exit status 101' "$R-panic.txt"
grep -q "^$OK" "$R-panic.txt"
grep -q 'the program ended: killed by signal KILL' "$R-kill.txt"
grep -q "^$RAWMODE" "$R-kill.txt"
grep -q '^|^C ' "$R-byte.txt"
[ "$(grep -c '^|sanwer\$' "$R-byte.txt")" -ge 2 ]
grep -q '"signal", "INT"' "$R-signal-log.txt"
[ "$(grep -c '^|sanwer\$' "$R-signal.txt")" = 1 ]
grep -q 'the program ended: killed by signal TERM' "$R-signal.txt"
grep -q "^$OK" "$R-signal.txt"
grep -q '"window-change", want reply no, 72 × 12' "$R-vi-log.txt"
grep -A1 '"window-change"' "$R-vi-log.txt" | grep -q ', 68 bytes, sealed'
grep -q '1832B' "$R-vi.txt"
grep -q 'total,41 farmers,356.1,,,16573.32' "$R-vi.txt"
grep -q -e 'session_pty_req: session 0 alloc /dev/tty' -e 'session_pty_req: session 0 alloc /dev/pts/' "$R-sshd.txt"
grep -q 'request window-change reply 0' "$R-sshd.txt"
grep -q 'session_signal_req: signal INT, killpg' "$R-sshd.txt"
# No home folder, login name or host name in a results file.
for f in "$RAW/$CH"-*.txt; do
  if grep -q -e "$HOME" -e "$ME" -e "$HOST" "$f"; then
    echo "$CH: $f names the home folder, the login or the host" >&2
    exit 1
  fi
done
if busy; then echo "$CH: a party is still listening" >&2; exit 1; fi
echo "$CH: all runs match the book (results/raw/$CH-*.txt)"
