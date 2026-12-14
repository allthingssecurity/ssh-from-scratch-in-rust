#!/bin/sh
# Chapter 10: Lakhan's box at Sanwer, played by the lab VM conch-lab.
# Run on the Mac, from the ssh-book folder; it works inside the VM
# through limactl (sudo there only, to act as the lab account lakhan,
# whose box it is). Never on the Mac's own ~/.ssh.
#
#   sh code/ch10-tunnels/sanwer-box.sh setup
#       Builds conch inside the VM from this checkout (a Linux build:
#       simpler than building one for Linux on the Mac) and installs it
#       as /usr/local/bin/conch there. As lakhan, in ~lakhan/conch:
#       makes conch-server's host key (host_ed25519) and the box's own
#       key for the tunnel (box_ed25519), with `conch keygen`; writes
#       authorized_keys (Kavya's key, chapter 6) and known_hosts (head
#       office's key, under the name the box uses for it:
#       [host.lima.internal]:2222); copies the Sanwer ledger to
#       ~lakhan. On the Mac: adds the box's key to the lab sshd's
#       authorized_keys, allowed one thing only (see below), and writes
#       code/lab/out/ch10/known_hosts: the lab's file plus the line
#       "sanwer-box <conch-server's key>". Safe to repeat. The lab sshd
#       must be running.
#   sh code/ch10-tunnels/sanwer-box.sh server
#       conch-server as lakhan on the VM's own 127.0.0.1:2223 (Lima does
#       not bring that port to the Mac), log in ~lakhan/conch/server.log
#   sh code/ch10-tunnels/sanwer-box.sh tunnel [HEAD_OFFICE_PORT]
#       The box calls head office: conch exec -N -R 2291:127.0.0.1:2223
#       to host.lima.internal (the Mac, as the VM reaches it), port 2222
#       or the one given (the tap's 2230); log in tunnel.log
#   sh code/ch10-tunnels/sanwer-box.sh stop     stops both
#   sh code/ch10-tunnels/sanwer-box.sh log NAME prints server.log or tunnel.log
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/../lab/env.sh"
LAB=$CODE/lab
KH_MAC=$LAB/out/ch10/known_hosts
TUNNEL_PORT=${TUNNEL_PORT:-2291}           # head office's end of -R (env.sh: 2290-2299)
BOX_SERVER_PORT=${BOX_SERVER_PORT:-$PORT_CONCH}  # conch-server inside the VM
# The box's key may open one listening port at head office and nothing
# else: no terminal, and every command replaced by a sentence.
# port-forwarding gives back -L as well as -R, and authorized_keys has no
# permitopen="none" (sshd: "bad key options: invalid permission port"),
# so -L is allowed only to the tunnel's own end, a door that is there
# anyway.
OPTIONS="restrict,port-forwarding,permitlisten=\"127.0.0.1:$TUNNEL_PORT\",permitopen=\"127.0.0.1:$TUNNEL_PORT\",command=\"echo this key only opens a tunnel\""
in_vm() { nice -n 10 "$LIMACTL" shell --workdir / "$BOX" "$@"; }
as_lakhan() { in_vm sudo -u "$BOX_USER" -H sh -c "cd /home/$BOX_USER && $1"; }
say() { echo "sanwer-box: $*"; }

case ${1:-} in
  setup)
    [ -f "$LAB_SSHD_DIR/known_hosts" ] || { echo "sanwer-box: start the lab sshd first (sh code/lab/lab-sshd.sh start)" >&2; exit 1; }
    sh "$LAB/linux-box.sh" run "$BOOK" \
      "cd code && nice -n 10 cargo build -q --release -j 2 -p conch && sudo install -m 0755 ../target/release/conch /usr/local/bin/conch && conch --version"
    as_lakhan 'mkdir -p conch && cd conch &&
      { [ -f host_ed25519 ] || conch keygen -f host_ed25519 -C sanwer-box; } &&
      { [ -f box_ed25519 ] || conch keygen -f box_ed25519 -C sanwer-box-tunnel; }' >/dev/null
    KEY=$LAB_SSHD_DIR/kavya_ed25519
    [ -f "$KEY" ] || ssh-keygen -q -t ed25519 -N '' -C kavya@head-office -f "$KEY"
    in_vm sudo -u "$BOX_USER" tee "/home/$BOX_USER/conch/authorized_keys" <"$KEY.pub" >/dev/null
    echo "[host.lima.internal]:$LAB_SSHD_PORT $(cut -d ' ' -f 1,2 "$LAB_SSHD_DIR/host_ed25519.pub")" |
      in_vm sudo -u "$BOX_USER" tee "/home/$BOX_USER/conch/known_hosts" >/dev/null
    in_vm sudo -u "$BOX_USER" tee "/home/$BOX_USER/ledger-2026-12-14.csv" \
      <"$CODE/ch01-what-nikhil-sees/sanwer/ledger-2026-12-14.csv" >/dev/null
    BOXPUB=$(in_vm sudo cat "/home/$BOX_USER/conch/box_ed25519.pub" | cut -d ' ' -f 1,2)
    case $BOXPUB in ssh-ed25519\ AAAA*) ;; *) echo "sanwer-box: no box key from the VM" >&2; exit 1 ;; esac
    AK=$LAB_SSHD_DIR/authorized_keys
    # One line for the box's key, with today's options (an older line
    # for the same key is replaced).
    grep -vF "$BOXPUB" "$AK" >"$AK.new" || true
    echo "$OPTIONS $BOXPUB sanwer-box-tunnel" >>"$AK.new"
    mv "$AK.new" "$AK"
    HOSTPUB=$(in_vm sudo cat "/home/$BOX_USER/conch/host_ed25519.pub" | cut -d ' ' -f 1,2)
    mkdir -p "$(dirname "$KH_MAC")"
    { cat "$LAB_SSHD_DIR/known_hosts"; echo "sanwer-box $HOSTPUB"; } >"$KH_MAC"
    say "the box's tunnel key, in the lab sshd's authorized_keys: $OPTIONS"
    say "conch-server's key, as Kavya knows it: $(echo "$HOSTPUB" | ssh-keygen -lf - | cut -d ' ' -f 2)"
    ;;
  server)
    as_lakhan "[ -f conch/server.pid ] && kill \$(cat conch/server.pid) 2>/dev/null; sleep 0.2
      setsid nohup conch server --log --host-key conch/host_ed25519 \
        --authorized-keys conch/authorized_keys --port $BOX_SERVER_PORT \
        >conch/server.log 2>&1 </dev/null & echo \$! >conch/server.pid
      sleep 1; ss -ltn | grep -q '127.0.0.1:$BOX_SERVER_PORT ' && echo 'sanwer-box: conch-server on the box'\''s 127.0.0.1:$BOX_SERVER_PORT'"
    ;;
  tunnel)
    PORT=${2:-$LAB_SSHD_PORT}
    ME=$(id -un)
    as_lakhan "[ -f conch/tunnel.pid ] && kill \$(cat conch/tunnel.pid) 2>/dev/null; sleep 0.2
      setsid nohup conch exec -N --log -R $TUNNEL_PORT:127.0.0.1:$BOX_SERVER_PORT \
        --known-hosts conch/known_hosts --host-key-alias '[host.lima.internal]:$LAB_SSHD_PORT' \
        -i conch/box_ed25519 -l $ME -p $PORT host.lima.internal \
        >conch/tunnel.log 2>&1 </dev/null & echo \$! >conch/tunnel.pid
      for i in 1 2 3 4 5 6 7 8 9 10; do grep -q 'said yes' conch/tunnel.log && break; sleep 0.5; done
      grep 'said yes' conch/tunnel.log || { cat conch/tunnel.log; exit 1; }"
    ;;
  stop)
    as_lakhan 'for f in conch/tunnel.pid conch/server.pid; do [ -f $f ] && kill $(cat $f) 2>/dev/null; rm -f $f; done; true'
    ;;
  log)
    in_vm sudo cat "/home/$BOX_USER/conch/${2:-tunnel}.log"
    ;;
  *) sed -n 's/^#   sh /sh /p' "$0"; exit 1 ;;
esac
