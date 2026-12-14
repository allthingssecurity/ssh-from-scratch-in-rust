#!/bin/sh
# Chapter 12: the lab files for the agent and for forwarding. Run from the
# code folder, after README steps 1 and 2 have made Kavya's two keys:
#
#   sh ch12-agent/keyring.sh setup
#
# It writes, in lab/out/ch12/ (and nowhere else, except one line each for
# Kavya's two public keys in lab/sshd/authorized_keys, the lab sshd's list):
#
#   office_host_ed25519(.pub)  head office's host key (conch keygen): the
#                              machine conch-server plays in 12.6 to 12.8
#   office_authorized_keys     Kavya's locked key, allowed on head office
#   known_hosts                head office's key, for [127.0.0.1]:2240
#   ssh_config                 two names for OpenSSH's ssh -F:
#                                office  conch-server on 127.0.0.1:2240
#                                sanwer  the lab sshd on 127.0.0.1:2222
#                              keys from the agent only (IdentityFile none),
#                              each with its own known_hosts file; nothing
#                              from ~/.ssh, and no forwarding unless -A
#
# Running it again changes nothing that is there. It never touches ~/.ssh,
# the agent your own logins use, or the keychain.
set -e
[ "$1" = setup ] || { echo "usage: sh ch12-agent/keyring.sh setup" >&2; exit 2; }
[ -d lab/sshd ] || {
  echo "keyring.sh: run it from the code folder, with the lab sshd started once" >&2
  exit 1
}
O=lab/out/ch12
PORT=${PORT_AGENT_TEST:-2240}
# The lab sshd's port, as code/lab/env.sh finds it: LAB_SSHD_PORT if set;
# else the one `lab-sshd.sh start` last used (lab/sshd/port); else 2222.
LAB_SSHD_DIR=lab/sshd
if [ -z "${LAB_SSHD_PORT:-}" ] && [ -f "$LAB_SSHD_DIR/port" ]; then
  LAB_SSHD_PORT=$(cat "$LAB_SSHD_DIR/port")
fi
LAB_SSHD_PORT=${LAB_SSHD_PORT:-2222}
SANWER=$LAB_SSHD_PORT
# CONCH may name a built conch binary (run.sh does); a function, not a
# variable holding a command, so that any shell runs it the same way.
conch() { if [ -n "${CONCH:-}" ]; then "$CONCH" "$@"; else cargo run -q --release -- "$@"; fi; }
for k in kavya_locked kavya_plain; do
  [ -f "$O/$k.pub" ] || { echo "keyring.sh: no $O/$k.pub: README steps 1 and 2 first" >&2; exit 1; }
  grep -qF "$(cut -d ' ' -f 2 "$O/$k.pub")" lab/sshd/authorized_keys ||
    cat "$O/$k.pub" >>lab/sshd/authorized_keys
done
[ -f "$O/office_host_ed25519" ] ||
  conch keygen -f "$O/office_host_ed25519" -C head-office >/dev/null
cp "$O/kavya_locked.pub" "$O/office_authorized_keys"
echo "[127.0.0.1]:$PORT $(cut -d ' ' -f 1,2 "$O/office_host_ed25519.pub")" \
  >"$O/known_hosts"
HERE=$(pwd)
cat >"$O/ssh_config" <<EOF
# Chapter 12 (written by ch12-agent/keyring.sh). Use with ssh -F.
Host office
  HostName 127.0.0.1
  Port $PORT
  UserKnownHostsFile "$HERE/$O/known_hosts"
Host sanwer
  HostName 127.0.0.1
  Port $SANWER
  UserKnownHostsFile "$HERE/lab/sshd/known_hosts"
Host *
  IdentityFile none
  IdentityAgent SSH_AUTH_SOCK
  ForwardAgent no
  GlobalKnownHostsFile /dev/null
  StrictHostKeyChecking yes
  UpdateHostKeys no
  ControlMaster no
  ControlPath none
EOF
echo "keyring.sh: $O/ssh_config, known_hosts, office_* written;" \
  "Kavya's two keys are in lab/sshd/authorized_keys"
