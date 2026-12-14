#!/bin/sh
# Chapter 6: puts the lab VM's host key into the lab's known_hosts, the
# way Kavya would take it down over the phone: read from inside the VM
# (through Lima, not over the network), then written as one line for
# [127.0.0.1]:2250. Safe to repeat. From the ssh-book folder:
#   sh code/ch06-user-auth/vm-host-key.sh
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/../lab/env.sh"
KH=$LAB_SSHD_DIR/known_hosts
[ -f "$KH" ] || { echo "vm-host-key: start the lab sshd first (sh code/lab/lab-sshd.sh start)" >&2; exit 1; }
KEY=$("$LIMACTL" shell "$BOX" cat /etc/ssh/ssh_host_ed25519_key.pub | cut -d ' ' -f 1,2)
case $KEY in
  ssh-ed25519\ AAAA*) ;;
  *) echo "vm-host-key: no Ed25519 host key from $BOX (is it running? sh code/lab/linux-box.sh start)" >&2; exit 1 ;;
esac
NAME="[127.0.0.1]:$BOX_SSHD_PORT"
if grep -qF "$NAME $KEY" "$KH"; then
  echo "vm-host-key: $NAME is already in $(basename "$KH")"
else
  echo "$NAME $KEY" >>"$KH"
  echo "vm-host-key: added $NAME to code/lab/sshd/$(basename "$KH")"
fi
echo "$KEY" | ssh-keygen -lf - | cut -d ' ' -f 2 | sed "s/^/vm-host-key: its fingerprint, as the VM reads it: /"
