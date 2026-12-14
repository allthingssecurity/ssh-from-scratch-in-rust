#!/bin/sh
# Chapter 6: reruns every output the chapter quotes into
# results/raw/ch06-*.txt and checks the numbers it prints (from the
# ssh-book folder: sh code/ch06-user-auth/run.sh). The chapter does not ask
# you to run it. Follows code/lab/run-template.sh.
#
# Two boxes. The lab sshd on the Mac (OpenSSH 10.5p1, as you, keys only)
# takes Kavya's key; the lab VM conch-lab (OpenSSH 10.2p1, root, PAM, port
# 2250) takes the lab account lakhan's lab password. The VM must exist
# (sh code/lab/setup.sh vm); if it is stopped, this script starts it and
# stops it again at the end.
#
# conch's random bytes come from CONCH_SEED; OpenSSH's are new in every run,
# so every session id, signature and sealed byte differs from the book's.
# Kavya's key (code/lab/sshd/kavya_ed25519) is made by ssh-keygen the first
# time and kept, like the lab's other keys; its fingerprint is your own.
# The lab sshd runs as you, so the Mac's runs name your login: scrub.py
# writes it as <you> (and its bytes in the hex dumps as ??).
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/../lab/env.sh"
CH=ch06
RAW=$RESULTS/raw
mkdir -p "$RAW" "$OUT/$CH"
cd "$CODE"
SSHD_PORT=$LAB_SSHD_PORT
VM_PORT=$BOX_SSHD_PORT
ME=$(id -un)
SCRUB="python3 $HERE/scrub.py $ME"

busy() { lsof -nP -iTCP:"$SSHD_PORT" -sTCP:LISTEN >/dev/null 2>&1; }
vm_running() { "$LIMACTL" list --format '{{.Status}}' "$BOX" 2>/dev/null | grep -qx Running; }
STARTED_SSHD=
STARTED_VM=
cleanup() {
  [ -n "$STARTED_SSHD" ] && sh "$CODE/lab/lab-sshd.sh" stop >/dev/null 2>&1 || true
  [ -n "$STARTED_VM" ] && sh "$CODE/lab/linux-box.sh" stop >/dev/null 2>&1 || true
}
trap cleanup EXIT INT TERM
for _ in 1 2 3 4 5 6 7 8 9 10; do busy || break; sleep 1; done
if busy; then echo "$CH: port $SSHD_PORT is busy" >&2; exit 1; fi
"$LIMACTL" list -q 2>/dev/null | grep -qx "$BOX" || {
  echo "$CH: no lab VM $BOX: make it first with sh code/lab/setup.sh vm" >&2
  exit 1
}

nice -n 19 cargo build -q --release -j 2
# A private copy: the shared target/ may be rebuilt by another checkout
# while this script runs.
cp "$CARGO_TARGET_DIR/release/conch" "$OUT/$CH/conch"
"$OUT/$CH/conch" --version | grep -qx 'conch 0.6.0' || {
  echo "$CH: target/release/conch is not 0.6.0 (another checkout rebuilt it?)" >&2
  exit 1
}
CONCH="$OUT/$CH/conch"
header() {
  echo "# $1"
  if command -v sw_vers >/dev/null; then
    OS="macOS $(sw_vers -productVersion), $(sysctl -n machdep.cpu.brand_string)"
  else
    OS="$(. /etc/os-release && echo "$PRETTY_NAME"), $(uname -m)"
  fi
  echo "# $OS, $(rustc --version), $(ssh -V 2>&1), $(date -u +%Y-%m-%d)"
}
# Paths OpenSSH prints in full are shortened to the code folder's.
short() { sed -e "s|$CODE/||g" -e "s|$OUT/$CH/||g"; }

{ header "cargo run -q --release -- --version"; "$CONCH" --version; } \
  >"$RAW/$CH-version.txt"
{ header "python3 code/ch06-user-auth/byhand.py --answers ($(python3 --version))"
  python3 "$HERE/byhand.py" --answers; } >"$RAW/$CH-byhand.txt"

# 6.5 and 6.6: the key file and the request, against ssh-keygen's files
{ header "cargo test --release -p conch -- --test-threads 1 keyfile userauth kexinit::tests::sizes"
  nice -n 19 cargo test --release -j 2 -p conch -- --test-threads 1 \
    keyfile userauth kexinit::tests::sizes 2>&1 |
    grep -E '^test |^test result|^running [1-9]'; } >"$RAW/$CH-test.txt"

sh "$CODE/lab/lab-sshd.sh" start >/dev/null
STARTED_SSHD=1
export CONCH_SEED=$FIXED_SEED
KH=lab/sshd/known_hosts
KEY=lab/sshd/kavya_ed25519

# 6.5: Kavya's key, made once by ssh-keygen in the lab folder, and its
# public line added to the lab's authorized_keys (never ~/.ssh).
if [ ! -f "$KEY" ]; then
  { header "ssh-keygen -t ed25519 -N '' -C kavya@head-office -f $KEY"
    ssh-keygen -t ed25519 -N '' -C kavya@head-office -f "$KEY" 2>&1 | short; } \
    >"$RAW/$CH-keygen.txt"
fi
grep -qF "$(cut -d ' ' -f 2 "$KEY.pub")" lab/sshd/authorized_keys ||
  cat "$KEY.pub" >>lab/sshd/authorized_keys
{ header "wc -c $KEY; ssh-keygen -lf $KEY.pub"
  wc -c <"$KEY" | tr -d ' '
  ssh-keygen -lf "$KEY.pub"
  echo "# sed '1d;\$d' $KEY | base64 -d | xxd | head -n 4"
  sed '1d;$d' "$KEY" | base64 -d | xxd | head -n 4; } >"$RAW/$CH-keyfile.txt"

# 6.5: a key with a passphrase: conch refuses it; OpenSSH takes 0.14 s a try
LOCKED=$OUT/$CH/locked_ed25519
rm -f "$LOCKED" "$LOCKED.pub"
ssh-keygen -q -t ed25519 -N lab-passphrase -C kavya@head-office -f "$LOCKED"
{ header "cargo run -q --release -- client --user kavya --identity locked_ed25519 127.0.0.1:$SSHD_PORT"
  "$CONCH" client --user kavya --identity "$LOCKED" "127.0.0.1:$SSHD_PORT" 2>&1 |
    short || true
  echo "# for i in 1 2 3; do /usr/bin/time -p ssh-keygen -y -P lab-passphrase -f locked_ed25519; done"
  for i in 1 2 3; do
    /usr/bin/time -p ssh-keygen -y -P lab-passphrase -f "$LOCKED" 2>&1 >/dev/null | grep '^real'
  done
  echo "# the same without a passphrase: ssh-keygen -y -f $KEY"
  /usr/bin/time -p ssh-keygen -y -f "$KEY" 2>&1 >/dev/null | grep '^real'; } \
  >"$RAW/$CH-locked.txt"

# 6.8: conch logs in to the lab sshd with Kavya's key
{ header "CONCH_SEED=$FIXED_SEED cargo run -q --release -- client --log --known-hosts $KH --user \"\$USER\" --identity $KEY --save-request kavya-request.hex 127.0.0.1:$SSHD_PORT"
  "$CONCH" client --log --known-hosts "$KH" --user "$ME" --identity "$KEY" \
    --save-request "$OUT/$CH/kavya-request.hex" "127.0.0.1:$SSHD_PORT" 2>&1 | short; } |
  $SCRUB >"$RAW/$CH-login.txt"
# 6.9: the same signed request, in a new connection
{ header "CONCH_SEED=$FIXED_SEED cargo run -q --release -- client --log --known-hosts $KH --user \"\$USER\" --replay-request kavya-request.hex 127.0.0.1:$SSHD_PORT"
  "$CONCH" client --log --known-hosts "$KH" --user "$ME" \
    --replay-request "$OUT/$CH/kavya-request.hex" "127.0.0.1:$SSHD_PORT" 2>&1 |
    short || true; } | $SCRUB >"$RAW/$CH-replay-key.txt"
sleep 1
{ header "grep -E 'Accepted publickey|Failed publickey' lab/sshd/sshd.log | tail -n 2"
  grep -E 'Accepted publickey|Failed publickey' lab/sshd/sshd.log | tail -n 2; } |
  $SCRUB >"$RAW/$CH-sshd.txt"
sh "$CODE/lab/lab-sshd.sh" stop >/dev/null
STARTED_SSHD=

# 6.3 and 6.4: the lab VM, its PAM sshd on 2250, the lab account lakhan
if ! vm_running; then
  sh "$CODE/lab/linux-box.sh" start >/dev/null 2>&1
  STARTED_VM=1
fi
sh "$HERE/vm-host-key.sh" >/dev/null
VMV=$("$LIMACTL" shell "$BOX" sh -c '. /etc/os-release; echo "$PRETTY_NAME, kernel $(uname -r), $(ssh -V 2>&1)"')
{ header "echo $BOX_PASSWORD | CONCH_SEED=$FIXED_SEED cargo run -q --release -- client --log --known-hosts $KH --user $BOX_USER --password --save-request lakhan-request.hex 127.0.0.1:$VM_PORT"
  echo "# the lab VM: $VMV"
  echo "$BOX_PASSWORD" | "$CONCH" client --log --known-hosts "$KH" \
    --user "$BOX_USER" --password --save-request "$OUT/$CH/lakhan-request.hex" \
    "127.0.0.1:$VM_PORT" 2>&1 | short; } | $SCRUB >"$RAW/$CH-password.txt"
{ header "CONCH_SEED=$FIXED_SEED cargo run -q --release -- client --log --known-hosts $KH --user $BOX_USER --replay-request lakhan-request.hex 127.0.0.1:$VM_PORT"
  "$CONCH" client --log --known-hosts "$KH" --user "$BOX_USER" \
    --replay-request "$OUT/$CH/lakhan-request.hex" "127.0.0.1:$VM_PORT" \
    </dev/null 2>&1 | short; } | $SCRUB >"$RAW/$CH-replay-password.txt"
sleep 1
{ header "limactl shell $BOX sudo journalctl -u conch-lab-sshd -o cat | grep -E 'Accepted|Failed' | tail -n 2"
  "$LIMACTL" shell "$BOX" sudo journalctl -u conch-lab-sshd -o cat --no-pager |
    grep -E 'Accepted|Failed' | tail -n 2; } >"$RAW/$CH-vm-log.txt"
{ header "the lab VM's versions (limactl shell $BOX ...)"; echo "$VMV"; } \
  >"$RAW/$CH-vm-version.txt"
if [ -n "$STARTED_VM" ]; then
  sh "$CODE/lab/linux-box.sh" stop >/dev/null 2>&1
  STARTED_VM=
fi

# --- the checks: the numbers the chapter quotes are still there ---
grep -q '^conch 0.6.0$' "$RAW/$CH-version.txt"
grep -q '^§6.3 sealed: 1 + 62 = 63, padding 9, packet_length 72; 4 + 72 + 16 = 92 bytes on the wire$' "$RAW/$CH-byhand.txt"
grep -q '^§6.5 file: (35 + 1) + (336 + 5) + (33 + 1) = 411 bytes$' "$RAW/$CH-byhand.txt"
grep -q 'keyfile::tests::opens_ssh_keygen_file ... ok' "$RAW/$CH-test.txt"
grep -q 'userauth::tests::signature_covers_the_session_id ... ok' "$RAW/$CH-test.txt"
! grep -q 'FAILED' "$RAW/$CH-test.txt"
grep -q '^411$' "$RAW/$CH-keyfile.txt"
grep -q 'openssh-key-v1\.' "$RAW/$CH-keyfile.txt"
grep -q 'locked with a passphrase (bcrypt, 24 rounds, then aes256-ctr)' "$RAW/$CH-locked.txt"
FP=$(awk '/^256 SHA256:/ {print $2}' "$RAW/$CH-keyfile.txt")
grep -q "public key   51 bytes: ssh-ed25519 $FP\$" "$RAW/$CH-login.txt"
grep -q 'type 20 (KEXINIT), 176 bytes' "$RAW/$CH-login.txt"
grep -q 'server-sig-algs, 9 names:' "$RAW/$CH-login.txt"
grep -q 'opened: the box takes publickey; partial success no' "$RAW/$CH-login.txt"
grep -q 'on the wire      228 bytes: 212 sealed + 16 of tag$' "$RAW/$CH-login.txt"
grep -q '^Logged in as "<you>"' "$RAW/$CH-login.txt"
grep -q 'the box said no (type 51)' "$RAW/$CH-replay-key.txt"
grep -q "^Accepted publickey for <you> from 127.0.0.1 port [0-9]* ssh2: ED25519 $FP\$" "$RAW/$CH-sshd.txt"
grep -q "^Failed publickey for <you> from 127.0.0.1 port [0-9]* ssh2: ED25519 $FP\$" "$RAW/$CH-sshd.txt"
grep -q 'opened: the box takes publickey, password, keyboard-interactive' "$RAW/$CH-password.txt"
grep -q 'on the wire      92 bytes: 76 sealed + 16 of tag$' "$RAW/$CH-password.txt"
grep -q '^Logged in as "lakhan"' "$RAW/$CH-password.txt"
grep -q '^Logged in as "lakhan"' "$RAW/$CH-replay-password.txt"
[ "$(grep -c '^Accepted password for lakhan from 127.0.0.1' "$RAW/$CH-vm-log.txt")" = 2 ]
# No home folder, login name or host name in a results file.
for f in "$RAW/$CH"-*.txt; do
  if grep -q -e "$HOME" -e "$ME" -e "$(hostname -s)" "$f"; then
    echo "$CH: $f names the home folder, the login or the host" >&2
    exit 1
  fi
done
if busy; then echo "$CH: a party is still listening" >&2; exit 1; fi
echo "$CH: all runs match the book (results/raw/$CH-*.txt)"
