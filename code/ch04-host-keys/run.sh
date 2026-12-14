#!/bin/sh
# Chapter 4: reruns every output the chapter quotes into
# results/raw/ch04-*.txt and checks the numbers it prints (from the
# ssh-book folder: sh code/ch04-host-keys/run.sh). The chapter does not ask
# you to run it. Follows code/lab/run-template.sh.
#
# conch's random bytes (its cookie, padding and X25519 key, and Nikhil's
# host key in conch mitm) come from CONCH_SEED here, so they repeat. The
# lab sshd's host key is made on this machine the first time it starts,
# and OpenSSH's cookie and X25519 key are new in every run, so the
# fingerprints of the box and the H values differ from machine to machine;
# Nikhil's fingerprint does not.
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/../lab/env.sh"
CH=ch04
RAW=$RESULTS/raw
mkdir -p "$RAW" "$OUT/$CH"
cd "$CODE"
SSHD_PORT=$LAB_SSHD_PORT
NIK=$PORT_NIKHIL
BOX="[127.0.0.1]:$SSHD_PORT"

busy() {
  lsof -nP -iTCP:"$SSHD_PORT" -sTCP:LISTEN >/dev/null 2>&1 ||
    lsof -nP -iTCP:"$NIK" -sTCP:LISTEN >/dev/null 2>&1
}
STARTED_SSHD=
cleanup() {
  pkill -f "$OUT/$CH/conch mitm $NIK" 2>/dev/null || true
  [ -n "$STARTED_SSHD" ] && sh "$CODE/lab/lab-sshd.sh" stop >/dev/null 2>&1 || true
}
trap cleanup EXIT INT TERM
for _ in 1 2 3 4 5 6 7 8 9 10; do busy || break; sleep 1; done
if busy; then echo "$CH: port $SSHD_PORT or $NIK is busy" >&2; exit 1; fi

nice -n 19 cargo build -q --release -j 2
# A private copy: the shared target/ may be rebuilt by another checkout
# while this script runs.
cp "$CARGO_TARGET_DIR/release/conch" "$OUT/$CH/conch"
"$OUT/$CH/conch" --version | grep -qx 'conch 0.4.0' || {
  echo "$CH: target/release/conch is not 0.4.0 (another checkout rebuilt it?)" >&2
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
short() { sed -e "s|$CODE/||g"; }

{ header "cargo run -q --release -- --version"; "$CONCH" --version; } \
  >"$RAW/$CH-version.txt"
{ header "python3 code/ch04-host-keys/byhand.py --answers ($(python3 --version))"
  python3 "$HERE/byhand.py" --answers; } >"$RAW/$CH-byhand.txt"

# 4.3 and 4.4: SHA-512 and Ed25519 against FIPS 180-4 and RFC 8032 7.1;
# 4.5: OpenSSH's own signature from chapter 3's golden login
{ header "cargo test --release -p conch -- --test-threads 1 sha512 ed25519 hostkey::tests::golden"
  nice -n 19 cargo test --release -j 2 -p conch -- --test-threads 1 \
    sha512 ed25519 hostkey::tests::golden 2>&1 |
    grep -E '^test |^test result|^running [1-9]'; } >"$RAW/$CH-test.txt"

sh "$CODE/lab/lab-sshd.sh" start >/dev/null
STARTED_SSHD=1
export CONCH_SEED=$FIXED_SEED
KH=lab/sshd/known_hosts

# 4.5: conch checks the box's signature over H, and known_hosts
{ header "CONCH_SEED=$FIXED_SEED cargo run -q --release -- client --log --known-hosts $KH 127.0.0.1:$SSHD_PORT"
  "$CONCH" client --log --known-hosts "$KH" "127.0.0.1:$SSHD_PORT"; } \
  >"$RAW/$CH-client.txt"

# 4.6: the same file with hashed names (ssh-keygen -H), and OpenSSH's own lookup
cp "$KH" "$OUT/$CH/known_hosts_hashed"
ssh-keygen -q -H -f "$OUT/$CH/known_hosts_hashed" >/dev/null 2>&1
rm -f "$OUT/$CH/known_hosts_hashed.old"
{ header "ssh-keygen -H -f known_hosts_hashed (a copy of $KH); sed -n 1,2p known_hosts_hashed | cut -c 1-100"
  sed -n 1,2p "$OUT/$CH/known_hosts_hashed" | cut -c 1-100
  echo "# ssh-keygen -F '$BOX' -f known_hosts_hashed"
  ssh-keygen -F "$BOX" -f "$OUT/$CH/known_hosts_hashed" | cut -c 1-100; } \
  >"$RAW/$CH-hashed.txt"
{ header "CONCH_SEED=$FIXED_SEED cargo run -q --release -- client --known-hosts known_hosts_hashed 127.0.0.1:$SSHD_PORT"
  "$CONCH" client --known-hosts "$OUT/$CH/known_hosts_hashed" "127.0.0.1:$SSHD_PORT" |
    sed -e "s|$OUT/$CH/||g" | short; } >"$RAW/$CH-client-hashed.txt"

# 4.7: the fingerprint, by ssh-keygen from the key file, and a client with
# an empty known_hosts
{ header "ssh-keygen -lf lab/sshd/host_ed25519.pub"
  ssh-keygen -lf lab/sshd/host_ed25519.pub; } >"$RAW/$CH-keygen.txt"
: >"$OUT/$CH/known_hosts_empty"
{ header "CONCH_SEED=$FIXED_SEED cargo run -q --release -- client --known-hosts known_hosts_empty 127.0.0.1:$SSHD_PORT"
  "$CONCH" client --known-hosts "$OUT/$CH/known_hosts_empty" "127.0.0.1:$SSHD_PORT" 2>&1 |
    sed -e "s|$OUT/$CH/||g" || true; } >"$RAW/$CH-unknown.txt"

# Nikhil's man in the middle, one caller at a time.
mitm() {
  "$CONCH" mitm "$NIK" "$SSHD_PORT" >"$OUT/$CH/mitm.txt" 2>&1 &
  MITM_PID=$!
  for _ in 1 2 3 4 5 6 7 8 9 10; do
    lsof -nP -iTCP:"$NIK" -sTCP:LISTEN >/dev/null 2>&1 && break
    sleep 0.2
  done
}

# 4.8: Dhruv's ssh, StrictHostKeyChecking no, his own (empty) known_hosts
rm -f "$OUT/$CH/dhruv_known_hosts"
mitm
{ header "ssh -F lab/sshd/ssh_config -p $NIK -o StrictHostKeyChecking=no -o UserKnownHostsFile=dhruv_known_hosts -o HostKeyAlias='$BOX' lab cat ch01-what-nikhil-sees/sanwer/ledger-2026-12-14.csv"
  ssh -F lab/sshd/ssh_config -p "$NIK" -o StrictHostKeyChecking=no \
    -o UserKnownHostsFile="$OUT/$CH/dhruv_known_hosts" -o HostKeyAlias="$BOX" \
    lab cat "$CODE/ch01-what-nikhil-sees/sanwer/ledger-2026-12-14.csv" 2>&1 | short ||
    true; } >"$RAW/$CH-dhruv-ssh.txt"
wait "$MITM_PID" || true
{ header "CONCH_SEED=$FIXED_SEED cargo run -q --release -- mitm $NIK $SSHD_PORT (Dhruv's ssh calls it)"
  cat "$OUT/$CH/mitm.txt"; } >"$RAW/$CH-mitm-dhruv.txt"
{ header "cut -c 1-60 dhruv_known_hosts"
  cut -c 1-60 "$OUT/$CH/dhruv_known_hosts"; } >"$RAW/$CH-dhruv-known-hosts.txt"

# 4.9: Kavya's conch, with the check on
mitm
{ header "CONCH_SEED=$FIXED_SEED cargo run -q --release -- client --known-hosts $KH --host-key-alias '$BOX' 127.0.0.1:$NIK"
  "$CONCH" client --known-hosts "$KH" --host-key-alias "$BOX" "127.0.0.1:$NIK" 2>&1 ||
    true; } >"$RAW/$CH-refused.txt"
wait "$MITM_PID" || true
{ header "CONCH_SEED=$FIXED_SEED cargo run -q --release -- mitm $NIK $SSHD_PORT (conch's client calls it)"
  cat "$OUT/$CH/mitm.txt"; } >"$RAW/$CH-mitm-kavya.txt"

# 4.9: OpenSSH's ssh with the lab's own settings (StrictHostKeyChecking yes)
mitm
{ header "ssh -F lab/sshd/ssh_config -p $NIK -o HostKeyAlias='$BOX' lab true"
  ssh -F lab/sshd/ssh_config -p "$NIK" -o HostKeyAlias="$BOX" lab true 2>&1 |
    short || true; } >"$RAW/$CH-ssh-strict.txt"
wait "$MITM_PID" || true

sh "$CODE/lab/lab-sshd.sh" stop >/dev/null
STARTED_SSHD=

# --- the checks: the numbers the chapter quotes are still there ---
grep -q '^conch 0.4.0$' "$RAW/$CH-version.txt"
grep -q '^§4.1 4 + 1 + 179 = 184 = 23 × 8, so padding 8; 184 + 8 = 192 bytes; packet_length 188$' "$RAW/$CH-byhand.txt"
grep -q '^§4.2 equal: True; the signature (R, S) = (13, 10)$' "$RAW/$CH-byhand.txt"
grep -q 'ed25519::tests::rfc8032_vectors ... ok' "$RAW/$CH-test.txt"
grep -q 'hostkey::tests::golden_reply ... ok' "$RAW/$CH-test.txt"
grep -q 'sha512::tests::abc ... ok' "$RAW/$CH-test.txt"
! grep -q 'FAILED' "$RAW/$CH-test.txt"
grep -q 'type 31 (KEX_ECDH_REPLY), 192 bytes' "$RAW/$CH-client.txt"
grep -q '^  signature  good' "$RAW/$CH-client.txt"
grep -q '^  line 1 (name in clear) has this key' "$RAW/$CH-client.txt"
grep -q '^  line 2 (hashed name) has this key' "$RAW/$CH-client-hashed.txt"
grep -q '^# Host .* found: line 2' "$RAW/$CH-hashed.txt"
grep -q '^|1|' "$RAW/$CH-hashed.txt"
FP=$(awk '/^256 SHA256:/ {print $2}' "$RAW/$CH-keygen.txt")
grep -q "host key   ssh-ed25519 $FP\$" "$RAW/$CH-client.txt"
grep -q "this server  $FP\$" "$RAW/$CH-unknown.txt"
grep -q 'is not in known_hosts_empty: conch hangs up' "$RAW/$CH-unknown.txt"
grep -q "Permanently added '\\[127.0.0.1\\]:$SSHD_PORT' (ED25519)" "$RAW/$CH-dhruv-ssh.txt"
grep -q 'the laptop accepted Nikhil' "$RAW/$CH-mitm-dhruv.txt"
grep -q "its signature over H: good" "$RAW/$CH-mitm-dhruv.txt"
NFP=$(awk '/Nikhil.s own host key/ {print $6}' "$RAW/$CH-mitm-dhruv.txt")
grep -q "line 1 has   $FP\$" "$RAW/$CH-refused.txt"
grep -q "this server  $NFP\$" "$RAW/$CH-refused.txt"
grep -q '^  signature  good' "$RAW/$CH-refused.txt"
grep -q 'someone may be in the middle' "$RAW/$CH-refused.txt"
grep -q 'did not accept Nikhil' "$RAW/$CH-mitm-kavya.txt"
grep -q 'Host key verification failed.' "$RAW/$CH-ssh-strict.txt"
# No home folder, login name or host name in a results file.
for f in "$RAW/$CH"-*.txt; do
  if grep -q -e "$HOME" -e "$(id -un)" -e "$(hostname -s)" "$f"; then
    echo "$CH: $f names the home folder, the login or the host" >&2
    exit 1
  fi
done
if busy; then echo "$CH: a party is still listening" >&2; exit 1; fi
echo "$CH: all runs match the book (results/raw/$CH-*.txt)"
