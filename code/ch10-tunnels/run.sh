#!/bin/sh
# Chapter 10: reruns every output the chapter quotes into
# results/raw/ch10-*.txt and checks what it prints (from the ssh-book
# folder: sh code/ch10-tunnels/run.sh). The chapter does not ask you to
# run it. Follows code/lab/run-template.sh.
#
# Two machines: the Mac (head office, and Kavya's laptop) and the lab VM
# conch-lab (Lakhan's box at Sanwer). It starts the VM if it is stopped,
# and stops it again at the end; a VM that was already running is left
# running. It starts and stops the lab sshd, a small web page on
# 127.0.0.1:2290 (the evening's rates), conch-server on 127.0.0.1:2298,
# and the taps. Ports: env.sh's forwarding block, 2290-2299, and the tap's
# 2230.
#
# What differs in every run: the times, the TCP ports the system picks
# (cut to "..."), OpenSSH's sealed bytes, and the host keys made in the VM
# (new on a new VM). The sizes, the verdicts and the counts do not.
#
# The lab sshd runs as you, so its log names your login: it is written
# <you>, the host name <host>, the code folder <code folder>.
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/../lab/env.sh"
CH=ch10
RAW=$RESULTS/raw
mkdir -p "$RAW" "$OUT/$CH/www"
cd "$CODE"
ME=$(id -un)
HOST=$(hostname -s)
C=lab/out/$CH
PAGE=$PORT_FWD_FIRST          # 2290: the rates page
TUN=2291                      # -R: head office's end of the box's tunnel
LPORT=2292                    # -L on Kavya's laptop
DPORT=2293                    # -D (SOCKS)
SL=2294                       # ssh -L against conch-server
SR=2295                       # ssh -R against conch-server
DHRUV=2296                    # Dhruv's 0.0.0.0
FAR=2297                      # the plain tap past the tunnel's end
SRV=2298                      # conch-server on the Mac for this chapter
KEY=lab/sshd/kavya_ed25519
KH=lab/sshd/known_hosts
BOXKH=$C/known_hosts          # the lab's known_hosts and "sanwer-box"
BOXSH="sh $HERE/sanwer-box.sh"

PIDS=
STARTED_SSHD=
STARTED_VM=
bg() { PIDS="$PIDS $1"; }
cleanup() {
  for p in $PIDS; do kill "$p" 2>/dev/null || true; done
  $BOXSH stop >/dev/null 2>&1 || true
  [ -n "$STARTED_SSHD" ] && sh "$CODE/lab/lab-sshd.sh" stop >/dev/null 2>&1 || true
  [ -n "$STARTED_VM" ] && sh "$CODE/lab/linux-box.sh" stop >/dev/null 2>&1 || true
}
trap cleanup EXIT INT TERM
listening() { lsof -nP -iTCP:"$1" -sTCP:LISTEN >/dev/null 2>&1; }
wait_port() {
  for _ in $(seq 1 50); do listening "$1" && return; sleep 0.1; done
  echo "$CH: nothing listens on $1" >&2
  exit 1
}
for p in $LAB_SSHD_PORT $PORT_TAP $PAGE $TUN $LPORT $DPORT $SL $SR $DHRUV $FAR $SRV; do
  for _ in 1 2 3 4 5 6 7 8 9 10; do listening "$p" || break; sleep 1; done
  if listening "$p"; then echo "$CH: port $p is busy" >&2; exit 1; fi
done
df -k / | awk 'NR == 2 && $4 < 5 * 1024 * 1024 { print "ch10: under 5 GiB free"; exit 1 }'

nice -n 19 cargo build -q --release -j 2
# A private copy: the shared target/ may be rebuilt by another checkout.
cp "$CARGO_TARGET_DIR/release/conch" "$C/conch"
"$C/conch" --version | grep -qx 'conch 0.10.0' || {
  echo "$CH: target/release/conch is not 0.10.0 (another checkout rebuilt it?)" >&2
  exit 1
}
CONCH=$C/conch
header() {
  echo "# $1"
  if command -v sw_vers >/dev/null; then
    OS="macOS $(sw_vers -productVersion), $(sysctl -n machdep.cpu.brand_string)"
  else
    OS="$(. /etc/os-release && echo "$PRETTY_NAME"), $(uname -m)"
  fi
  echo "# $OS, $(rustc --version), $(ssh -V 2>&1), $(date -u +%Y-%m-%d)"
}
# Names out of everything saved, and the ports the system picked (any
# outside 2200-2299); the book's own ports stay.
scrub() {
  sed -E -e "s|$CODE|<code folder>|g" -e "s|$HOME|~|g" \
    -e "s/$ME/<you>/g" -e "s/$HOST/<host>/g" |
    perl -pe 's/(\d+\.\d+\.\d+\.\d+|\]):(\d+)/($2>=2200&&$2<=2299)?"$1:$2":"$1:..."/ge;
      s/\bport (\d+)/($1>=2200&&$1<=2299)?"port $1":"port ..."/ge'
}
sshd_since() { tail -n +"$1" lab/sshd/sshd.log | scrub; }
in_vm() { nice -n 10 "$LIMACTL" shell --workdir / "$BOX" "$@"; }
as_lakhan() { in_vm sudo -u "$BOX_USER" -H sh -c "cd /home/$BOX_USER && $1"; }

{ header "cargo run -q --release -- --version"; "$CONCH" --version; } \
  >"$RAW/$CH-version.txt"
{ header "python3 code/ch10-tunnels/byhand.py --answers ($(python3 --version))"
  python3 "$HERE/byhand.py" --answers; } >"$RAW/$CH-byhand.txt"
{ header "cargo test --release -p conch -- --test-threads 1 forward socks"
  nice -n 19 cargo test --release -j 2 -p conch -- --test-threads 1 \
    forward socks 2>&1 |
    grep -E '^test [a-z_]+::|^test result: ok\. [1-9]|^running [1-9]'; } >"$RAW/$CH-test.txt"
grep -q 'test result: ok. 7 passed' "$RAW/$CH-test.txt"

sh "$CODE/lab/lab-sshd.sh" start >/dev/null
STARTED_SSHD=1
[ -f "$KEY" ] || ssh-keygen -q -t ed25519 -N '' -C kavya@head-office -f "$KEY"
grep -qF "$(cut -d ' ' -f 2 "$KEY.pub")" lab/sshd/authorized_keys ||
  cat "$KEY.pub" >>lab/sshd/authorized_keys
# The evening's rates, on a small web page only this Mac can reach.
printf 'evening rates, 14 December 2026\nfat 3.5%%: Rs 31.50 a litre\n' \
  >"$C/www/rates.txt"
(cd "$C/www" && exec python3 -m http.server --bind 127.0.0.1 "$PAGE" \
  >../http.log 2>&1) &
bg $!
wait_port "$PAGE"

# --- The lab VM: Lakhan's box ---
if ! "$LIMACTL" list "$BOX" 2>/dev/null | grep -q Running; then
  sh "$CODE/lab/linux-box.sh" start >/dev/null 2>&1
  STARTED_VM=1
fi
{ header "sh code/ch10-tunnels/sanwer-box.sh setup   (conch built inside the VM, then the keys)"
  $BOXSH setup; } | scrub >"$RAW/$CH-setup.txt"
grep -q 'permitopen="127.0.0.1:2291"' "$RAW/$CH-setup.txt"
$BOXSH server >/dev/null
VMIP=$(in_vm hostname -I | cut -d ' ' -f 1)

# 10.1: the wall. The Mac cannot call the box; the box can call the Mac.
{ header "nc -v -z -w 3 $VMIP $PORT_CONCH   (on the Mac: the box's own address)"
  nc -v -z -w 3 "$VMIP" "$PORT_CONCH" 2>&1 || echo "(exit $?)"
  echo "# conch-lab\$ ss -ltn | grep $PORT_CONCH   (in the VM: conch-server, as lakhan)"
  in_vm sh -c "ss -ltn | grep ':$PORT_CONCH '"
  echo "# conch-lab\$ getent hosts host.lima.internal"
  in_vm getent hosts host.lima.internal
  echo "# conch-lab\$ the first 22 bytes from host.lima.internal:$LAB_SSHD_PORT"
  in_vm bash -c "exec 3<>/dev/tcp/host.lima.internal/$LAB_SSHD_PORT; head -c 22 <&3 | od -c | head -2"
} 2>&1 | scrub >"$RAW/$CH-wall.txt"
grep -q 'timed out\|refused\|failed' "$RAW/$CH-wall.txt"
grep -q 'S   S   H   -   2   .   0   -   O   p   e   n   S   S   H' "$RAW/$CH-wall.txt"

# 10.3: -L, straight to the lab sshd.
EXEC="--known-hosts $KH -i $KEY -p $LAB_SSHD_PORT 127.0.0.1"
"$CONCH" exec -N --log -L "$LPORT:127.0.0.1:$PAGE" $EXEC 2>"$C/L.log" &
bg $!
wait_port "$LPORT"
{ header "curl -s http://127.0.0.1:$LPORT/rates.txt   (conch exec -N --log -L $LPORT:127.0.0.1:$PAGE --known-hosts lab/sshd/known_hosts -i lab/sshd/kavya_ed25519 -p $LAB_SSHD_PORT 127.0.0.1 2>L.log, running)"
  curl -s "http://127.0.0.1:$LPORT/rates.txt"; } | scrub >"$RAW/$CH-L.txt"
sleep 0.3
kill $! 2>/dev/null || true
{ header "L.log: the log conch wrote in that run"; cat "$C/L.log"; } |
  scrub >"$RAW/$CH-L-log.txt"
grep -q 'Rs 31.50' "$RAW/$CH-L.txt"
grep -q '"direct-tcpip"' "$RAW/$CH-L-log.txt"

# 10.3: the same through Nikhil's tap (2230), and chapter 1's plain tap
# past the tunnel's far end ($FAR, in front of the page).
"$CONCH" tap "$PORT_TAP" "$LAB_SSHD_PORT" --capture "$C/L.cap" >"$C/L-tap.out" 2>&1 &
TAP=$!
bg $TAP
"$CONCH" plain tap --port "$FAR" --to "$PAGE" --calls 1 >"$C/L-far.out" 2>&1 &
bg $!
wait_port "$PORT_TAP"
wait_port "$FAR"
"$CONCH" exec -N --log -L "$LPORT:127.0.0.1:$FAR" --known-hosts "$KH" \
  --host-key-alias "[127.0.0.1]:$LAB_SSHD_PORT" -i "$KEY" -p "$PORT_TAP" \
  127.0.0.1 2>"$C/L2.log" &
L2=$!
wait_port "$LPORT"
curl -s "http://127.0.0.1:$LPORT/rates.txt" >/dev/null
sleep 0.5
kill $L2
wait $TAP 2>/dev/null || true
{ header "conch tap $PORT_TAP $LAB_SSHD_PORT --capture L.cap   (Nikhil, between Kavya's laptop and head office; conch exec -N --log -L $LPORT:127.0.0.1:$FAR ... --host-key-alias '[127.0.0.1]:$LAB_SSHD_PORT' -p $PORT_TAP 127.0.0.1, and one curl)"
  cat "$C/L-tap.out"
  echo "# grep -c -a 'Rs 31.50' L.cap"
  grep -c -a 'Rs 31.50' "$C/L.cap" || true
  echo "# grep -c -a 'GET /rates.txt' L.cap"
  grep -c -a 'GET /rates.txt' "$C/L.cap" || true
} | scrub >"$RAW/$CH-L-tap.txt"
{ header "conch plain tap --port $FAR --to $PAGE --calls 1   (chapter 1's tap, standing past the tunnel's far end)"
  cat "$C/L-far.out"; } | scrub >"$RAW/$CH-L-far.txt"
grep -q -x '0' "$RAW/$CH-L-tap.txt"
grep -q 'Rs 31.50' "$RAW/$CH-L-far.txt"

# 10.5: -D, SOCKS5, with curl as the program.
"$CONCH" exec -N --log -D "$DPORT" $EXEC 2>"$C/D.log" &
D=$!
bg $D
wait_port "$DPORT"
{ header "curl -s --socks5-hostname 127.0.0.1:$DPORT http://localhost:$PAGE/rates.txt   (conch exec -N --log -D $DPORT ... 2>D.log, running)"
  curl -s --socks5-hostname "127.0.0.1:$DPORT" "http://localhost:$PAGE/rates.txt"; } |
  scrub >"$RAW/$CH-D.txt"
sleep 0.3
kill $D
{ header "D.log: the log conch wrote in that run"; cat "$C/D.log"; } |
  scrub >"$RAW/$CH-D-log.txt"
grep -q 'Rs 31.50' "$RAW/$CH-D.txt"
grep -q 'SOCKS5 greeting 05' "$RAW/$CH-D-log.txt"

# 10.7: Dhruv's 0.0.0.0, two ways; and the box's key asked to run a command.
mark=$(($(wc -l <lab/sshd/sshd.log) + 1))
BOXFLAGS="--known-hosts conch/known_hosts --host-key-alias '[host.lima.internal]:$LAB_SSHD_PORT' -i conch/box_ed25519 -l $ME -p $LAB_SSHD_PORT host.lima.internal"
{ header "conch-lab\$ sudo -u lakhan conch exec -N -R 0.0.0.0:$TUN:127.0.0.1:$PORT_CONCH --known-hosts conch/known_hosts -i conch/box_ed25519 -l <you> -p $LAB_SSHD_PORT host.lima.internal   (in lakhan's home folder)"
  as_lakhan "conch exec -N -R 0.0.0.0:$TUN:127.0.0.1:$PORT_CONCH $BOXFLAGS" 2>&1 || echo "(exit $?)"
  echo "# conch-lab\$ sudo -u lakhan conch exec ... host.lima.internal uname -a   (the box's key, asked to run a command)"
  as_lakhan "conch exec $BOXFLAGS uname -a" 2>&1 || echo "(exit $?)"
  echo "# conch-lab\$ sudo -u lakhan conch exec -N -L 2299:127.0.0.1:$PAGE ... host.lima.internal; curl -s -m 3 http://127.0.0.1:2299/rates.txt   (the box's key, asked for -L into head office)"
  as_lakhan "true; conch exec -N -L 2299:127.0.0.1:$PAGE $BOXFLAGS 2>conch/L.log & P=\$!; sleep 2; curl -s -m 3 http://127.0.0.1:2299/rates.txt; echo \"(curl exit \$?)\"; kill \$P 2>/dev/null; sleep 0.2; cat conch/L.log" 2>&1 || true
  sleep 0.3
  echo "# head office's sshd log (code/lab/sshd/sshd.log), the lines about it"
  sshd_since "$mark" | grep -E 'Accepted publickey|key options|permitted listen|permitted open|tcpip-forward listen|denied|forced command'
} | scrub >"$RAW/$CH-dhruv-box.txt"
grep -q 'REQUEST_FAILURE' "$RAW/$CH-dhruv-box.txt"
grep -q 'this key only opens a tunnel' "$RAW/$CH-dhruv-box.txt"
grep -q 'to connect to host 127.0.0.1 port 2290, but the request was denied' "$RAW/$CH-dhruv-box.txt"
! grep -q 'Rs 31.50' "$RAW/$CH-dhruv-box.txt"
mark=$(($(wc -l <lab/sshd/sshd.log) + 1))
"$CONCH" exec -N -R "0.0.0.0:$DHRUV:127.0.0.1:$PAGE" $EXEC 2>"$C/dhruv.log" &
DH=$!
bg $DH
for _ in $(seq 1 30); do grep -q 'said yes' "$C/dhruv.log" && break; sleep 0.1; done
sleep 0.3
{ header "conch exec -N -R 0.0.0.0:$DHRUV:127.0.0.1:$PAGE --known-hosts lab/sshd/known_hosts -i lab/sshd/kavya_ed25519 -p $LAB_SSHD_PORT 127.0.0.1   (Kavya's own key, no limits on it)"
  cat "$C/dhruv.log"
  echo "# lsof -nP -iTCP:$DHRUV -sTCP:LISTEN   (who listens, and where)"
  lsof -nP -iTCP:"$DHRUV" -sTCP:LISTEN | awk '{print $1, $8, $9, $10}'
  echo "# head office's sshd log, the lines about it"
  sshd_since "$mark" | grep -E 'tcpip-forward listen|Local forwarding listening'
} | scrub >"$RAW/$CH-dhruv-kavya.txt"
kill $DH
grep -q '127.0.0.1:2296' "$RAW/$CH-dhruv-kavya.txt"
! grep -q '\*:2296\|0\.0\.0\.0:2296 (LISTEN' "$RAW/$CH-dhruv-kavya.txt"

# 10.4: -R. The box calls head office through Nikhil's tap, and Kavya
# reaches the box through the tunnel.
"$CONCH" tap "$PORT_TAP" "$LAB_SSHD_PORT" --capture "$C/R.cap" >"$C/R-tap.out" 2>&1 &
TAP=$!
bg $TAP
wait_port "$PORT_TAP"
mark=$(($(wc -l <lab/sshd/sshd.log) + 1))
$BOXSH tunnel "$PORT_TAP" >/dev/null
wait_port "$TUN"
{ header "lsof -nP -iTCP:$TUN -sTCP:LISTEN   (on the Mac, with the box's tunnel up)"
  lsof -nP -iTCP:"$TUN" -sTCP:LISTEN | awk '{print $1, $8, $9, $10}'
} | scrub >"$RAW/$CH-R-listen.txt"
CONCH_SEED=$FIXED_SEED "$CONCH" exec --log --known-hosts "$BOXKH" \
  --host-key-alias sanwer-box -i "$KEY" -p "$TUN" lakhan@127.0.0.1 \
  'uname -sm; head -4 ledger-2026-12-14.csv' >"$C/R.out" 2>"$C/R.log"
{ header "CONCH_SEED=$FIXED_SEED conch exec --log --known-hosts lab/out/ch10/known_hosts --host-key-alias sanwer-box -i lab/sshd/kavya_ed25519 -p $TUN lakhan@127.0.0.1 'uname -sm; head -4 ledger-2026-12-14.csv' 2>R.log"
  cat "$C/R.out"; } | scrub >"$RAW/$CH-R.txt"
{ header "R.log: the log conch wrote in that run"; cat "$C/R.log"; } |
  scrub >"$RAW/$CH-R-log.txt"
sleep 0.5
{ header "head office's sshd log (code/lab/sshd/sshd.log) while the box's tunnel ran"
  sshd_since "$mark" | grep -E 'Accepted publickey|forced command|tcpip-forward listen|Local forwarding listening|connect from|port-listener|forwarded-tcpip'
} | scrub >"$RAW/$CH-R-sshd.txt"
$BOXSH stop >/dev/null
wait $TAP 2>/dev/null || true
{ header "conch-lab: ~lakhan/conch/tunnel.log   (sudo -u lakhan conch exec -N --log -R $TUN:127.0.0.1:$PORT_CONCH ... -p $PORT_TAP host.lima.internal: the box's side, through Nikhil's tap)"
  $BOXSH log tunnel; } | scrub >"$RAW/$CH-R-box-log.txt"
{ header "conch-lab: ~lakhan/conch/server.log   (conch-server on the box's 127.0.0.1:$PORT_CONCH)"
  $BOXSH log server; } | scrub >"$RAW/$CH-R-server-log.txt"
{ header "conch tap $PORT_TAP $LAB_SSHD_PORT --capture R.cap   (Nikhil, between the box and head office)"
  cat "$C/R-tap.out"
  for w in Ramkali 387.63 ledger-2026-12-14 uname; do
    echo "# grep -c -a '$w' R.cap"
    grep -c -a "$w" "$C/R.cap" || true
  done
} | scrub >"$RAW/$CH-R-tap.txt"
grep -q 'Ramkali Choudhary' "$RAW/$CH-R.txt"
grep -q '^Linux aarch64' "$RAW/$CH-R.txt"
grep -q '"forwarded-tcpip"' "$RAW/$CH-R-box-log.txt"
[ "$(grep -c -x 0 "$RAW/$CH-R-tap.txt")" = 4 ]

# 10.6: -J. Kavya at home: head office's sshd is the jump host, and the
# box's tunnel is the way on.
$BOXSH server >/dev/null
$BOXSH tunnel >/dev/null
wait_port "$TUN"
CONCH_SEED=$FIXED_SEED "$CONCH" exec --log -J "$ME@127.0.0.1:$LAB_SSHD_PORT" \
  --known-hosts "$BOXKH" --host-key-alias sanwer-box -i "$KEY" -p "$TUN" \
  lakhan@127.0.0.1 'head -4 ledger-2026-12-14.csv' >"$C/J.out" 2>"$C/J.log"
{ header "CONCH_SEED=$FIXED_SEED conch exec --log -J <you>@127.0.0.1:$LAB_SSHD_PORT --known-hosts lab/out/ch10/known_hosts --host-key-alias sanwer-box -i lab/sshd/kavya_ed25519 -p $TUN lakhan@127.0.0.1 'head -4 ledger-2026-12-14.csv' 2>J.log"
  cat "$C/J.out"; } | scrub >"$RAW/$CH-J.txt"
{ header "J.log: the log conch wrote in that run"; cat "$C/J.log"; } |
  scrub >"$RAW/$CH-J-log.txt"
{ header "ssh -F lab/sshd/ssh_config -o UserKnownHostsFile=lab/out/ch10/known_hosts -o HostKeyAlias=sanwer-box -i lab/sshd/kavya_ed25519 -J lab -p $TUN lakhan@127.0.0.1 'head -2 ledger-2026-12-14.csv'   (OpenSSH's own ssh, the same way)"
  ssh -F lab/sshd/ssh_config -o UserKnownHostsFile="$BOXKH" \
    -o HostKeyAlias=sanwer-box -i "$KEY" -J lab -p "$TUN" lakhan@127.0.0.1 \
    'head -2 ledger-2026-12-14.csv' 2>&1; } | scrub >"$RAW/$CH-J-ssh.txt"
grep -q 'Ramkali Choudhary' "$RAW/$CH-J.txt"
grep -q 'head office saw' "$RAW/$CH-J-log.txt"
grep -q 'slip,farmer' "$RAW/$CH-J-ssh.txt"
$BOXSH stop >/dev/null

# 10.8: the Mac's own ssh, -L and -R, against conch-server.
"$CONCH" keygen -f "$C/host_ed25519" -C head-office-box >/dev/null 2>&1 ||
  [ -f "$C/host_ed25519" ]
cat lab/sshd/client_ed25519.pub "$KEY.pub" >"$C/authorized_keys"
echo "[127.0.0.1]:$SRV $(cut -d ' ' -f 1,2 "$C/host_ed25519.pub")" >"$C/known_hosts_server"
"$CONCH" server --log --host-key "$C/host_ed25519" \
  --authorized-keys "$C/authorized_keys" --port "$SRV" --calls 2 \
  2>"$C/server.log" &
bg $!
wait_port "$SRV"
SSH="ssh -F lab/sshd/ssh_config -o UserKnownHostsFile=$C/known_hosts_server -p $SRV"
{ header "ssh -F lab/sshd/ssh_config -o UserKnownHostsFile=lab/out/ch10/known_hosts_server -p $SRV -f -N -o ExitOnForwardFailure=yes -L $SL:127.0.0.1:$PAGE lab; curl -s http://127.0.0.1:$SL/rates.txt"
  $SSH -f -N -o ExitOnForwardFailure=yes -L "$SL:127.0.0.1:$PAGE" lab 2>&1 | grep -v '^\*\*' || true
  wait_port "$SL"
  curl -s "http://127.0.0.1:$SL/rates.txt"
  pkill -f "L $SL:127.0.0.1:$PAGE" || true
  echo "# ssh ... -f -N -o ExitOnForwardFailure=yes -R $SR:127.0.0.1:$PAGE lab; lsof -nP -iTCP:$SR -sTCP:LISTEN; curl -s http://127.0.0.1:$SR/rates.txt"
  $SSH -f -N -o ExitOnForwardFailure=yes -R "$SR:127.0.0.1:$PAGE" lab 2>&1 | grep -v '^\*\*' || true
  wait_port "$SR"
  lsof -nP -iTCP:"$SR" -sTCP:LISTEN | awk '{print $1, $8, $9, $10}'
  curl -s "http://127.0.0.1:$SR/rates.txt"
  sleep 0.3
  pkill -f "R $SR:127.0.0.1:$PAGE" || true
  sleep 0.5
} | scrub >"$RAW/$CH-server.txt"
{ header "conch server --log --host-key lab/out/ch10/host_ed25519 --authorized-keys lab/out/ch10/authorized_keys --port $SRV --calls 2 2>server.log (its log, the lines that are not packets)"
  grep -v -E '^   Nikhil saw|^  (<-|->) ' "$C/server.log"
  echo "# the same log: the forwarding messages, with what Nikhil saw of each"
  grep -A1 -E '"direct-tcpip"|"tcpip-forward"|"forwarded-tcpip"|REQUEST_SUCCESS' "$C/server.log" | grep -v '^--'
} | scrub >"$RAW/$CH-server-log.txt"
[ "$(grep -c 'Rs 31.50' "$RAW/$CH-server.txt")" = 2 ]
grep -q 'listening on 127.0.0.1:2295 only' "$RAW/$CH-server-log.txt"
grep -q 'direct-tcpip from' "$RAW/$CH-server-log.txt"

# Nothing names the home folder, the login or the host.
if grep -l -E "/Users/|/home/|$ME|$HOST" "$RAW/$CH"-*.txt; then
  echo "$CH: a results file names the home folder, the login or the host" >&2
  exit 1
fi
echo "$CH: all checks passed; results in results/raw/$CH-*.txt"
