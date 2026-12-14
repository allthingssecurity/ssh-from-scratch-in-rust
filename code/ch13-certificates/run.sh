#!/bin/sh
# Chapter 13: reruns every output the chapter quotes into
# results/raw/ch13-*.txt and checks what it prints (from the ssh-book
# folder: sh code/ch13-certificates/run.sh). The chapter does not ask
# you to run it. Follows code/lab/run-template.sh.
#
# Parties, each a process on 127.0.0.1: OpenSSH's sshd with the lab's
# settings and the chapter's certificate lines (lab/out/ch13/sshd_config)
# on LAB_SSHD_PORT (2222), in place of the lab sshd; conch-server, the
# Depalpur box, on PORT_CONCH (2223); and the tap on PORT_TAP (2230).
# The Mac's ssh uses the chapter's client settings
# (-F lab/out/ch13/ssh_config) and known_hosts: never ~/.ssh.
#
# Fixed: the nonce of every certificate conch signs (CONCH_SEED) and the
# clock conch signs by (CONCH_NOW: 2026-12-14T00:00:00 UTC, env.sh's
# FIXED_NOW), so conch's certificates carry the same dates in every run.
# Not fixed: every key (conch keygen and ssh-keygen take the OS's random
# numbers), so every fingerprint and signature; the dates of the
# certificates ssh-keygen signs from the real clock; and every time of
# day in the logs. The scrub writes the login <you>, the host <host>,
# the code folder <code folder>, and cuts the ports.
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/../lab/env.sh"
CH=ch13
RAW=$RESULTS/raw
mkdir -p "$RAW" "$OUT/$CH"
cd "$CODE"
LAB=$LAB_SSHD_PORT
PORT=$PORT_CONCH
TAP=$PORT_TAP
ME=$(id -un)
HOST=$(hostname -s)
O=lab/out/$CH
SSHD_LOG=lab/sshd/sshd.log

busy() { lsof -nP -iTCP:"$1" -sTCP:LISTEN >/dev/null 2>&1; }
SERVER= TAPPID= WAS_RUNNING=
cleanup() {
  [ -n "$SERVER" ] && kill "$SERVER" 2>/dev/null || true
  [ -n "$TAPPID" ] && kill "$TAPPID" 2>/dev/null || true
  # The chapter's sshd writes the lab's pid file, so this stops it.
  sh lab/lab-sshd.sh stop >/dev/null 2>&1 || true
  [ -n "$WAS_RUNNING" ] && sh lab/lab-sshd.sh start >/dev/null 2>&1 || true
}
trap cleanup EXIT INT TERM
if sh lab/lab-sshd.sh status >/dev/null 2>&1; then WAS_RUNNING=1; fi
for p in "$PORT" "$TAP"; do
  for _ in 1 2 3 4 5 6 7 8 9 10; do busy "$p" || break; sleep 1; done
  if busy "$p"; then echo "$CH: port $p is busy" >&2; exit 1; fi
done

nice -n 19 cargo build -q --release -j 2
# A private copy: the shared target/ may be rebuilt by another checkout
# while this script runs.
rm -f "$O/conch"
cp "$CARGO_TARGET_DIR/release/conch" "$O/conch"
"$O/conch" --version | grep -qx 'conch 0.13.0' || {
  echo "$CH: target/release/conch is not 0.13.0 (another checkout rebuilt it?)" >&2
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
scrub() {
  ME=$ME HOST=$HOST CODEDIR=$CODE HOMEDIR=$HOME P1=$PORT P2=$LAB P3=$TAP \
    perl -pe 's/\Q$ENV{CODEDIR}\E/<code folder>/g; s/\Q$ENV{HOMEDIR}\E/~/g;
      s/\b\Q$ENV{ME}\E\b/<you>/g; s/\b\Q$ENV{HOST}\E\b/<host>/g;
      s/127\.0\.0\.1:\d+/127.0.0.1:.../g; s/\[127\.0\.0\.1\]:\d+/[127.0.0.1]:.../g;
      s/port \d+/port .../g; s/-p \d+/-p .../g; s/^(\s*Port) \d+$/$1 .../'
}
# conch signs by the fixed clock and the fixed seed.
sign() { CONCH_SEED=$FIXED_SEED CONCH_NOW=$FIXED_NOW "$CONCH" cert sign "$@"; }
# The Mac's ssh with the chapter's settings and someone's key.
# Its three "** WARNING" lines about the key exchange (chapters 4 and
# 9 explain them) are left out of the saved files, as in chapter 11.
macssh() {
  rc=0
  ssh -F "$O/ssh_config" "$@" >"$O/ssh.out" 2>&1 || rc=$?
  grep -v '^\*\*' "$O/ssh.out" || true
  return "$rc"
}
# conch-server, the Depalpur box, for N connections; its log to FILE.
serve() {
  n=$1 log=$2
  shift 2
  "$CONCH" server --host-key "$O/depalpur_host" \
    --host-cert "$O/depalpur_host-cert.pub" --authorized-keys /dev/null \
    --trusted-user-ca "$O/ca.pub" --principals "$O/principals" \
    --port "$PORT" --calls "$n" "$@" 2>"$log" &
  SERVER=$!
  for _ in $(seq 1 50); do busy "$PORT" && return; sleep 0.1; done
  echo "$CH: conch-server did not start" >&2
  cat "$log" >&2
  exit 1
}
served() {
  for _ in $(seq 1 50); do kill -0 "$SERVER" 2>/dev/null || break; sleep 0.1; done
  wait "$SERVER" 2>/dev/null || true
  SERVER=
}
# The sshd log from line N on (what one run added to it).
log_from() { tail -n "+$1" "$SSHD_LOG"; }
mark() { wc -l <"$SSHD_LOG" | tr -d ' ' | awk '{print $1 + 1}'; }

{ header "cargo run -q --release -- --version"; "$CONCH" --version; } \
  >"$RAW/$CH-version.txt"
{ header "python3 code/ch13-certificates/byhand.py --answers ($(python3 --version))"
  python3 "$HERE/byhand.py" --answers; } >"$RAW/$CH-byhand.txt"
{ header "cargo test --release -p conch -- --test-threads 1 cert"
  nice -n 19 cargo test --release -j 2 -p conch -- --test-threads 1 cert 2>&1 |
    grep -E '^test |^test result|^running [1-9]' |
    grep -v ' 0 passed; 0 failed'; } >"$RAW/$CH-test.txt"

# The lab sshd's keys (made on its first start), then the chapter's
# files, made fresh.
sh lab/lab-sshd.sh start >/dev/null
sh lab/lab-sshd.sh stop >/dev/null
rm -rf "$O/files"
for f in ca kavya depalpur_host dhruv sanwer_host; do
  rm -f "$O/$f" "$O/$f.pub" "$O/$f-cert.pub"
done
rm -f "$O/principals" "$O/revoked_keys" "$O/known_hosts" "$O/ssh_config" \
  "$O/sshd_config" "$O/revoked.krl" "$O/krl.spec" "$O/nikhil.cap"

# 13.3: the CA, Kavya's key, her certificate (README step 1)
{ header "cargo run -q --release -- keygen -f lab/out/ch13/ca -C coop-ca; ... keygen -f lab/out/ch13/kavya -C kavya@head-office; CONCH_SEED=$FIXED_SEED CONCH_NOW=$FIXED_NOW cargo run -q --release -- cert sign --ca lab/out/ch13/ca -I kavya@head-office -n kavya -V -5m:+13w -z 1 lab/out/ch13/kavya.pub"
  "$CONCH" keygen -f "$O/ca" -C coop-ca
  "$CONCH" keygen -f "$O/kavya" -C kavya@head-office
  sign --ca "$O/ca" -I kavya@head-office -n kavya -V -5m:+13w -z 1 "$O/kavya.pub"
  echo "# wc -c lab/out/ch13/kavya-cert.pub"
  wc -c <"$O/kavya-cert.pub" | tr -d ' '; } | scrub >"$RAW/$CH-sign.txt"
{ header "TZ=UTC ssh-keygen -L -f lab/out/ch13/kavya-cert.pub"
  TZ=UTC ssh-keygen -L -f "$O/kavya-cert.pub"
  echo "# cargo run -q --release -- cert show lab/out/ch13/kavya-cert.pub >lab/out/ch13/conch-L.txt"
  echo "# TZ=UTC ssh-keygen -L -f lab/out/ch13/kavya-cert.pub | diff - lab/out/ch13/conch-L.txt && echo same"
  "$CONCH" cert show "$O/kavya-cert.pub" >"$O/conch-L.txt"
  TZ=UTC ssh-keygen -L -f "$O/kavya-cert.pub" | diff - "$O/conch-L.txt" && echo same
} | scrub >"$RAW/$CH-keygen-L.txt"
{ header "python3 ch13-certificates/byhand.py lab/out/ch13/kavya-cert.pub"
  python3 "$HERE/byhand.py" "$O/kavya-cert.pub"; } | scrub >"$RAW/$CH-decode.txt"

# 13.4: host certificates for the two boxes, the sshd's lines, the one
# known_hosts line, the client settings (README step 2)
cp lab/sshd/host_ed25519.pub "$O/sanwer_host.pub"
"$CONCH" keygen -f "$O/depalpur_host" -C depalpur-box >/dev/null
{ header "CONCH_SEED=... CONCH_NOW=... cargo run -q --release -- cert sign --ca lab/out/ch13/ca --host -I sanwer-box -n sanwer.coop.example -V -5m:+52w -z 2 lab/out/ch13/sanwer_host.pub (then depalpur-box, -z 3)"
  sign --ca "$O/ca" --host -I sanwer-box -n sanwer.coop.example -V -5m:+52w \
    -z 2 "$O/sanwer_host.pub"
  sign --ca "$O/ca" --host -I depalpur-box -n depalpur.coop.example \
    -V -5m:+52w -z 3 "$O/depalpur_host.pub"
  printf 'kavya\ndhruv\n' >"$O/principals"
  : >"$O/revoked_keys"
  sed 's|^AuthorizedKeysFile .*|AuthorizedKeysFile none|' lab/sshd/sshd_config \
    >"$O/sshd_config"
  cat >>"$O/sshd_config" <<EOF
HostCertificate "$PWD/$O/sanwer_host-cert.pub"
TrustedUserCAKeys "$PWD/$O/ca.pub"
AuthorizedPrincipalsFile "$PWD/$O/principals"
RevokedKeys "$PWD/$O/revoked_keys"
EOF
  echo "@cert-authority *.coop.example $(cat "$O/ca.pub")" >"$O/known_hosts"
  cat >"$O/ssh_config" <<EOF
Host sanwer.coop.example
  HostName 127.0.0.1
  Port $LAB
  HostKeyAlias sanwer.coop.example
Host depalpur.coop.example
  HostName 127.0.0.1
  Port $PORT
  HostKeyAlias depalpur.coop.example
Host *
  IdentitiesOnly yes
  IdentityAgent none
  UserKnownHostsFile "$PWD/$O/known_hosts"
  GlobalKnownHostsFile /dev/null
  StrictHostKeyChecking yes
  UpdateHostKeys no
  ControlMaster no
  ControlPath none
EOF
  echo "# diff lab/sshd/sshd_config lab/out/ch13/sshd_config"
  diff lab/sshd/sshd_config "$O/sshd_config" || true
  echo "# cat lab/out/ch13/known_hosts; wc -c lab/out/ch13/known_hosts"
  cat "$O/known_hosts"
  wc -c <"$O/known_hosts" | tr -d ' '; } | scrub >"$RAW/$CH-hostcerts.txt"
/usr/sbin/sshd -t -f "$PWD/$O/sshd_config"
/usr/sbin/sshd -f "$PWD/$O/sshd_config" -E "$PWD/$SSHD_LOG"
for _ in $(seq 1 50); do busy "$LAB" && break; sleep 0.1; done

# 13.4: the Mac's ssh, to the Sanwer box (OpenSSH) (README step 3)
M=$(mark)
{ header "ssh -v -F lab/out/ch13/ssh_config -i lab/out/ch13/kavya sanwer.coop.example uname -sm 2>&1 | grep -E 'host key algorithm|Server host certificate|is known|Authenticated|^Darwin|^Linux'"
  macssh -v -i "$O/kavya" sanwer.coop.example uname -sm 2>&1 |
    grep -E 'host key algorithm|Server host certificate|is known|Authenticated|^Darwin|^Linux'
  echo "# grep -E 'Accepted certificate|Accepted publickey' lab/sshd/sshd.log | tail -n 2"
  log_from "$M" | grep -E 'Accepted certificate|Accepted publickey' | tail -n 2
} | scrub >"$RAW/$CH-mac-sanwer.txt"

# 13.4: conch-server as the Depalpur box, and the Mac's ssh to it
# (README step 4)
serve 1 "$O/depalpur.log"
{ header "ssh -v -F lab/out/ch13/ssh_config -i lab/out/ch13/kavya depalpur.coop.example uname -sm 2>&1 | grep -E 'host key algorithm|Server host certificate|is known|Authenticated|^Darwin|^Linux'"
  macssh -v -i "$O/kavya" depalpur.coop.example uname -sm 2>&1 |
    grep -E 'host key algorithm|Server host certificate|is known|Authenticated|^Darwin|^Linux'
  served
  echo "# conch-server's log (window 2)"
  cat "$O/depalpur.log"; } | scrub >"$RAW/$CH-mac-depalpur.txt"

# 13.5: conch's client, with Kavya's certificate, to the Sanwer box
# (README step 5)
M=$(mark)
{ header "CONCH_SEED=$FIXED_SEED cargo run -q --release -- exec --log --known-hosts lab/out/ch13/known_hosts --host-key-alias sanwer.coop.example -i lab/out/ch13/kavya --cert lab/out/ch13/kavya-cert.pub -p 2222 127.0.0.1 uname -sm"
  CONCH_SEED=$FIXED_SEED "$CONCH" exec --log --known-hosts "$O/known_hosts" \
    --host-key-alias sanwer.coop.example -i "$O/kavya" \
    --cert "$O/kavya-cert.pub" -p "$LAB" 127.0.0.1 uname -sm 2>&1
  echo "# grep -E 'Accepted certificate|Accepted publickey' lab/sshd/sshd.log | tail -n 2"
  log_from "$M" | grep -E 'Accepted certificate|Accepted publickey' | tail -n 2
} | scrub >"$RAW/$CH-conch-sanwer.txt"
# The same, without the certificate: the box has no authorized_keys.
M=$(mark)
{ header "cargo run -q --release -- exec --known-hosts lab/out/ch13/known_hosts --host-key-alias sanwer.coop.example -i lab/out/ch13/kavya -p 2222 127.0.0.1 uname -sm; echo \"exit \$?\""
  set +e
  "$CONCH" exec --known-hosts "$O/known_hosts" \
    --host-key-alias sanwer.coop.example -i "$O/kavya" -p "$LAB" 127.0.0.1 \
    uname -sm 2>&1
  echo "exit $?"
  set -e; } | scrub >"$RAW/$CH-conch-nocert.txt"
# conch's client to conch-server, both sides certificates.
serve 1 "$O/depalpur-conch.log"
{ header "cargo run -q --release -- exec --log --known-hosts lab/out/ch13/known_hosts --host-key-alias depalpur.coop.example -i lab/out/ch13/kavya --cert lab/out/ch13/kavya-cert.pub -p 2223 127.0.0.1 uname -sm"
  CONCH_SEED=$FIXED_SEED "$CONCH" exec --log --known-hosts "$O/known_hosts" \
    --host-key-alias depalpur.coop.example -i "$O/kavya" \
    --cert "$O/kavya-cert.pub" -p "$PORT" 127.0.0.1 uname -sm 2>&1
  served
  echo "# conch-server's log"
  grep -E 'certificate|Accepted' "$O/depalpur-conch.log"; } |
  scrub >"$RAW/$CH-conch-depalpur.txt"

# 13.6: Dhruv's certificates, made by OpenSSH's ssh-keygen: the trial
# fortnight (over), then the rest of the internship (README step 6)
ssh-keygen -q -t ed25519 -N '' -C dhruv@intern -f "$O/dhruv"
{ header "ssh-keygen -s lab/out/ch13/ca -I dhruv@intern -n dhruv -V 20261201Z:20261213Z -z 7 lab/out/ch13/dhruv.pub"
  ssh-keygen -s "$O/ca" -I dhruv@intern -n dhruv -V 20261201Z:20261213Z -z 7 \
    "$O/dhruv.pub" 2>&1 | sed 's/ valid from .*/ valid from ... to ... (in the time zone of the Mac)/'
  echo "# cargo run -q --release -- cert check --ca lab/out/ch13/ca.pub --name dhruv lab/out/ch13/dhruv-cert.pub"
  "$CONCH" cert check --ca "$O/ca.pub" --name dhruv "$O/dhruv-cert.pub" 2>&1 ||
    true; } | scrub >"$RAW/$CH-dhruv-trial.txt"
serve 1 "$O/dhruv-trial.log"
M=$(mark)
{ header "ssh -F lab/out/ch13/ssh_config -i lab/out/ch13/dhruv depalpur.coop.example uname -sm; then the same to sanwer.coop.example"
  set +e
  macssh -i "$O/dhruv" depalpur.coop.example uname -sm 2>&1
  echo "exit $?"
  echo "# conch-server's log (window 2)"
  served
  grep -E 'certificate|Accepted|USERAUTH' "$O/dhruv-trial.log"
  echo "# ssh ... sanwer.coop.example uname -sm"
  macssh -i "$O/dhruv" sanwer.coop.example uname -sm 2>&1
  echo "exit $?"
  set -e
  echo "# grep Refusing lab/sshd/sshd.log | tail -n 1"
  log_from "$M" | grep 'Refusing' | tail -n 1; } | scrub >"$RAW/$CH-dhruv-expired.txt"
{ header "ssh-keygen -s lab/out/ch13/ca -I dhruv@intern -n dhruv -V -5m:+13w -z 8 lab/out/ch13/dhruv.pub"
  ssh-keygen -s "$O/ca" -I dhruv@intern -n dhruv -V -5m:+13w -z 8 \
    "$O/dhruv.pub" 2>&1 | sed 's/ valid from .*/ valid from ... to ... (in the time zone of the Mac)/'
  echo "# cargo run -q --release -- cert show lab/out/ch13/dhruv-cert.pub >lab/out/ch13/conch-L.txt"
  echo "# TZ=UTC ssh-keygen -L -f lab/out/ch13/dhruv-cert.pub | diff - lab/out/ch13/conch-L.txt && echo same"
  "$CONCH" cert show "$O/dhruv-cert.pub" >"$O/conch-L.txt"
  TZ=UTC ssh-keygen -L -f "$O/dhruv-cert.pub" | diff - "$O/conch-L.txt" && echo same
  echo "# cargo run -q --release -- cert show lab/out/ch13/dhruv-cert.pub"
  cat "$O/conch-L.txt"; } | scrub >"$RAW/$CH-dhruv-cert.txt"
serve 1 "$O/dhruv.log"
{ header "ssh -F lab/out/ch13/ssh_config -i lab/out/ch13/dhruv depalpur.coop.example uname -sm"
  macssh -i "$O/dhruv" depalpur.coop.example uname -sm 2>&1
  served
  echo "# conch-server's log (window 2)"
  grep -E 'certificate|Accepted' "$O/dhruv.log"; } | scrub >"$RAW/$CH-dhruv-in.txt"

# 13.7: Dhruv's laptop is lost: his key on the revoked list (README
# step 7)
cat "$O/dhruv.pub" >>"$O/revoked_keys"
serve 1 "$O/revoked.log" --revoked-keys "$O/revoked_keys"
M=$(mark)
{ header "cat lab/out/ch13/dhruv.pub >>lab/out/ch13/revoked_keys; ssh -F lab/out/ch13/ssh_config -i lab/out/ch13/dhruv sanwer.coop.example uname -sm; then depalpur.coop.example"
  set +e
  macssh -i "$O/dhruv" sanwer.coop.example uname -sm 2>&1
  echo "exit $?"
  echo "# grep revoked lab/sshd/sshd.log | tail -n 1"
  log_from "$M" | grep 'revoked' | tail -n 1
  echo "# ssh ... depalpur.coop.example uname -sm (conch-server with --revoked-keys lab/out/ch13/revoked_keys)"
  macssh -i "$O/dhruv" depalpur.coop.example uname -sm 2>&1
  echo "exit $?"
  set -e
  served
  echo "# conch-server's log (window 2)"
  grep -E 'revoked|certificate|Accepted' "$O/revoked.log"; } | scrub >"$RAW/$CH-revoked.txt"
# Dhruv's fix: a certificate that never ends, on a box that missed the
# list (conch-server without --revoked-keys).
{ header "ssh-keygen -s lab/out/ch13/ca -I dhruv@intern -n dhruv -V always:forever -z 9 lab/out/ch13/dhruv.pub; TZ=UTC ssh-keygen -L -f lab/out/ch13/dhruv-cert.pub | grep Valid; ssh ... depalpur.coop.example uname -sm (conch-server without --revoked-keys)"
  ssh-keygen -s "$O/ca" -I dhruv@intern -n dhruv -V always:forever -z 9 \
    "$O/dhruv.pub" 2>&1
  TZ=UTC ssh-keygen -L -f "$O/dhruv-cert.pub" | grep Valid
  serve 1 "$O/forever.log"
  macssh -i "$O/dhruv" depalpur.coop.example uname -sm 2>&1
  served
  echo "# conch-server's log"
  grep -E 'certificate|Accepted' "$O/forever.log"; } | scrub >"$RAW/$CH-forever.txt"
# For the curious: a key revocation list by serial number
printf 'serial: 8-9\n' >"$O/krl.spec"
{ header "printf 'serial: 8-9\\n' >lab/out/ch13/krl.spec; ssh-keygen -k -f lab/out/ch13/revoked.krl -s lab/out/ch13/ca.pub lab/out/ch13/krl.spec; wc -c lab/out/ch13/revoked.krl; ssh-keygen -Q -f lab/out/ch13/revoked.krl lab/out/ch13/dhruv-cert.pub lab/out/ch13/kavya-cert.pub"
  ssh-keygen -k -f "$O/revoked.krl" -s "$O/ca.pub" "$O/krl.spec" 2>&1
  wc -c <"$O/revoked.krl" | tr -d ' '
  ssh-keygen -Q -f "$O/revoked.krl" "$O/dhruv-cert.pub" "$O/kavya-cert.pub" 2>&1 ||
    true; } | scrub >"$RAW/$CH-krl.txt"

# 13.8: what Nikhil can read: the tap between the Mac's ssh and the
# Sanwer box (README step 8)
"$CONCH" tap "$TAP" "$LAB" --capture "$O/nikhil.cap" >"$O/tap.txt" 2>&1 &
TAPPID=$!
for _ in $(seq 1 50); do busy "$TAP" && break; sleep 0.1; done
CONCH_SEED=$FIXED_SEED "$CONCH" exec --known-hosts "$O/known_hosts" \
  --host-key-alias sanwer.coop.example -i "$O/kavya" \
  --cert "$O/kavya-cert.pub" -p "$TAP" 127.0.0.1 uname -sm >/dev/null 2>&1
for _ in $(seq 1 50); do kill -0 "$TAPPID" 2>/dev/null || break; sleep 0.1; done
wait "$TAPPID" 2>/dev/null || true
TAPPID=
{ header "cargo run -q --release -- tap 2230 2222 --capture lab/out/ch13/nikhil.cap (window 3); then README step 5's conch exec, to the tap's port 2230 in place of 2222"
  grep -E 'packet [1-8],' "$O/tap.txt"
  echo "# grep -o -a -e sanwer-box -e sanwer.coop.example lab/out/ch13/nikhil.cap; grep -c -a kavya@head-office lab/out/ch13/nikhil.cap"
  grep -o -a -e sanwer-box -e sanwer.coop.example "$O/nikhil.cap" || true
  grep -c -a kavya@head-office "$O/nikhil.cap" || true; } |
  scrub >"$RAW/$CH-nikhil.txt"

# --- the checks: what the chapter quotes is still there ---
R=$RAW/$CH
grep -q '^conch 0.13.0$' "$R-version.txt"
grep -q '^§13.2 .* = 454 bytes$' "$R-byhand.txt"
! grep -q 'FAILED' "$R-test.txt"
grep -q 'cert::tests::reads_what_ssh_keygen_signed ... ok' "$R-test.txt"
grep -q '^Signed user key lab/out/ch13/kavya-cert.pub: id "kavya@head-office" serial 1 for kavya valid from 2026-12-13T23:55:00 to 2027-03-15T00:00:00$' "$R-sign.txt"
grep -qx '660' "$R-sign.txt"
grep -qx 'same' "$R-keygen-L.txt"
grep -q 'Valid: from 2026-12-13T23:55:00 to 2027-03-15T00:00:00' "$R-keygen-L.txt"
grep -q 'host key algorithm: ssh-ed25519-cert-v01@openssh.com' "$R-mac-sanwer.txt"
grep -q "Host 'sanwer.coop.example' is known and matches the ED25519-CERT host certificate" "$R-mac-sanwer.txt"
grep -q 'Accepted certificate ID "kavya@head-office" (serial 1)' "$R-mac-sanwer.txt"
grep -q "Host 'depalpur.coop.example' is known and matches the ED25519-CERT host certificate" "$R-mac-depalpur.txt"
grep -q 'Accepted certificate ID "kavya@head-office" (serial 1) for kavya' "$R-mac-depalpur.txt"
grep -q 'host certificate: ID "sanwer-box" serial 2, for sanwer.coop.example' "$R-conch-sanwer.txt"
grep -q 'Accepted certificate ID "kavya@head-office" (serial 1)' "$R-conch-sanwer.txt"
grep -q '^exit 255$' "$R-conch-nocert.txt"
grep -q 'Accepted certificate ID "kavya@head-office" (serial 1) for kavya' "$R-conch-depalpur.txt"
grep -q 'refused: expired at 2026-12-13T00:00:00' "$R-dhruv-trial.txt"
grep -q 'Refusing certificate ID "dhruv@intern" serial=7 .*expired at 2026-12-13T00:00:00' "$R-dhruv-expired.txt"
grep -q 'Certificate invalid: expired' "$R-dhruv-expired.txt"
[ "$(grep -c '^exit 255$' "$R-dhruv-expired.txt")" = 2 ]
grep -qx 'same' "$R-dhruv-cert.txt"
grep -q 'Accepted certificate ID "dhruv@intern" (serial 8) for dhruv' "$R-dhruv-in.txt"
grep -q 'ED25519-CERT .* revoked by file' "$R-revoked.txt"
[ "$(grep -c '^exit 255$' "$R-revoked.txt")" = 2 ]
grep -q 'Valid: forever' "$R-forever.txt"
grep -q 'Accepted certificate ID "dhruv@intern" (serial 9) for dhruv' "$R-forever.txt"
grep -q 'dhruv-cert.pub (dhruv@intern): REVOKED' "$R-krl.txt"
grep -q 'kavya-cert.pub (kavya@head-office): ok' "$R-krl.txt"
grep -q 'type 31 (KEX_ECDH_REPLY)' "$R-nikhil.txt"
# No home folder, login name or host name in a results file.
for f in "$RAW/$CH"-*.txt; do
  if grep -q -e "$HOME" -e "$ME" -e "$HOST" "$f"; then
    echo "$CH: $f names the home folder, the login or the host" >&2
    exit 1
  fi
done
echo "$CH: all runs match the book (results/raw/$CH-*.txt)"
