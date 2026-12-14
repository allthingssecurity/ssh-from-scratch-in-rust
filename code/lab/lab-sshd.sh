#!/bin/sh
# The lab's OpenSSH server: the system's own sshd (/usr/sbin/sshd on macOS
# and on Linux), run as you, with no sudo, on 127.0.0.1 port 2222. It is the
# book's referee server: OpenSSH's ssh, sftp and scp log in to it, and so
# does conch's client. research/lab-probe.md §1 measured every session type
# working this way (exec, a terminal, -L, -R, -D, sftp, scp).
#
#   sh code/lab/lab-sshd.sh start     make the lab keys and configs (first time),
#                                     check the config, start sshd
#   sh code/lab/lab-sshd.sh stop      stop it
#   sh code/lab/lab-sshd.sh status    running or not, and the port
#   sh code/lab/lab-sshd.sh config    print the client config's path, for ssh -F
#
# Another port: when 2222 is taken (by another program, or by the lab sshd
# of another copy of the code), start it once on a free one,
#   LAB_SSHD_PORT=2224 sh code/lab/lab-sshd.sh start
# start writes the port to code/lab/sshd/port, and env.sh reads it back,
# so later starts, the client config (ssh -F ... lab) and every chapter's
# scripts use it with no setting. The book's commands show 2222: type your
# port in its place. LAB_SSHD_PORT=2222 ... start goes back.
#
# Then, from the book's folder:
#   ssh -F code/lab/sshd/ssh_config lab uname -a
#   ssh -F code/lab/sshd/ssh_config -p 2222 localhost uname -a     (the same)
#
# Everything lives in code/lab/sshd/ (not in git; LAB_SSHD_DIR in env.sh):
#   host_ed25519, host_rsa, host_ecdsa   the server's host keys (TEST KEYS:
#                                        made on this machine, protect nothing)
#   client_ed25519                       the key the lab's ssh logs in with
#   authorized_keys                      the keys sshd accepts (client_ed25519;
#                                        chapters add conch's keys here)
#   known_hosts                          the three host keys, for [localhost]:2222
#                                        and [127.0.0.1]:2222, so the client
#                                        checks the server's key from the start
#   sshd_config, ssh_config              the server's and the client's settings
#   sshd.pid, sshd.log                   while it runs
#
# It never reads or writes ~/.ssh: sshd's AuthorizedKeysFile, and the
# client's IdentityFile and UserKnownHostsFile all point here, the client
# uses no agent (IdentityAgent none) and no other key (IdentitiesOnly yes).
# Settings from research/lab-probe.md §1.2 and §10, plus the one a half-built
# client needs: PerSourcePenalties no. Without it, OpenSSH 10 locks
# 127.0.0.1 out for about 20 s after four failed logins (lab-probe §1.6).
#
# A non-root sshd can log in only the user it runs as, with keys (no PAM, no
# passwords here; the lab VM has those, chapter 6). It writes no login
# records ("Attempt to write login records by non-root user (aborting)" in
# the log is expected).
#
# The checkout must sit in your home folder: start stops with an error
# when it does not (a clone under /tmp fails every login; see below).
set -e
LAB=$(cd "$(dirname "$0")" && pwd)
. "$LAB/env.sh"
D=$LAB_SSHD_DIR
PORT=$LAB_SSHD_PORT
say() { echo "lab-sshd: $*"; }
die() { echo "lab-sshd: error: $*" >&2; exit 1; }

# Never let a setting point the lab at the reader's own ~/.ssh.
case "$D/" in
  "$HOME/.ssh/"*) die "LAB_SSHD_DIR must not be inside ~/.ssh" ;;
esac
case "$PORT" in
  22) die "port 22 is the machine's own SSH port; the lab uses $PORT_FIRST-$PORT_LAST" ;;
  '' | *[!0-9]*) die "LAB_SSHD_PORT must be a port number, such as 2224 (it is '$PORT')" ;;
esac
[ "$PORT" -ge 1025 ] && [ "$PORT" -le 65535 ] ||
  die "LAB_SSHD_PORT must be from 1025 to 65535, such as 2224 (it is $PORT)"
# The ports the chapters' own programs listen on (env.sh, and chapter 11's
# conch lag on 2232).
case "$PORT" in
  "$PORT_PLAIN" | "$PORT_CONCH" | "$PORT_TAP" | "$PORT_NIKHIL" | 2232 | 2241 | 225[0-9] | 229[0-9])
    die "port $PORT is one the book's other programs use; choose one of 2224 to 2229 (LAB_SSHD_PORT=2224 sh code/lab/lab-sshd.sh start)" ;;
esac

sftp_server() {
  for p in /usr/libexec/sftp-server /usr/lib/openssh/sftp-server \
    /usr/libexec/openssh/sftp-server /usr/lib/ssh/sftp-server; do
    [ -x "$p" ] && { echo "$p"; return; }
  done
  die "no sftp-server found (Linux: apt install openssh-server)"
}

listening() {
  command -v lsof >/dev/null 2>&1 && lsof -nP -iTCP:"$1" -sTCP:LISTEN >/dev/null 2>&1
}
# The port is taken: say so, and how to choose another (a free one of
# 2224 to 2229, which no chapter uses, when lsof can tell).
busy() {
  free=2224
  for p in 2224 2225 2226 2227 2228 2229; do
    listening "$p" || { free=$p; break; }
  done
  echo "lab-sshd: error: port $PORT is busy: another program listens on 127.0.0.1:$PORT" >&2
  echo "lab-sshd: (perhaps the lab sshd of another copy of the code; its own lab-sshd.sh stop ends it)" >&2
  echo "lab-sshd: or choose another port for this lab with LAB_SSHD_PORT:" >&2
  echo "lab-sshd:   LAB_SSHD_PORT=$free sh code/lab/lab-sshd.sh start" >&2
  echo "lab-sshd: the lab remembers it (code/lab/sshd/port); type it wherever the book's commands say 2222" >&2
  exit 1
}

# The port a running sshd was started on (start writes it).
now_port() { cat "$D/port" 2>/dev/null || echo "$PORT"; }

# sshd removes its own pid file when it exits, so read it once, quietly.
pid() { cat "$D/sshd.pid" 2>/dev/null || true; }
running() {
  p=$(pid)
  [ -n "$p" ] && kill -0 "$p" 2>/dev/null
}

keys() {
  mkdir -p "$D"
  chmod 700 "$D"
  # TEST KEYS, made on this machine for the lab. -C names them as such.
  [ -f "$D/host_ed25519" ] || ssh-keygen -q -t ed25519 -N '' -C conch-lab-host -f "$D/host_ed25519"
  [ -f "$D/host_rsa" ] || ssh-keygen -q -t rsa -b 3072 -N '' -C conch-lab-host -f "$D/host_rsa"
  [ -f "$D/host_ecdsa" ] || ssh-keygen -q -t ecdsa -b 256 -N '' -C conch-lab-host -f "$D/host_ecdsa"
  [ -f "$D/client_ed25519" ] || ssh-keygen -q -t ed25519 -N '' -C conch-lab-client -f "$D/client_ed25519"
  if [ ! -f "$D/authorized_keys" ]; then
    cp "$D/client_ed25519.pub" "$D/authorized_keys"
    chmod 600 "$D/authorized_keys"
  fi
  # The server's three keys, known before the first login: the client
  # checks the host key from the first connection (StrictHostKeyChecking
  # yes), no "accept-new".
  : >"$D/known_hosts"
  for k in host_ed25519 host_rsa host_ecdsa; do
    echo "[localhost]:$PORT,[127.0.0.1]:$PORT $(cut -d ' ' -f 1,2 "$D/$k.pub")" >>"$D/known_hosts"
  done
}

configs() {
  # Paths are quoted: the checkout may sit in a folder with a space.
  cat >"$D/sshd_config" <<EOF
# The lab sshd (code/lab/lab-sshd.sh writes this file on every start).
# OpenSSH's sshd as the reader, no sudo; research/lab-probe.md §1.2 and §10.
Port $PORT
ListenAddress 127.0.0.1
HostKey "$D/host_ed25519"
HostKey "$D/host_rsa"
HostKey "$D/host_ecdsa"
PidFile "$D/sshd.pid"
AuthorizedKeysFile "$D/authorized_keys"
PubkeyAuthentication yes
PasswordAuthentication no
KbdInteractiveAuthentication no
UsePAM no
PermitRootLogin no
StrictModes yes
AllowTcpForwarding yes
AllowAgentForwarding yes
X11Forwarding no
# A half-built client fails often; OpenSSH 10 would lock 127.0.0.1 out for
# about 20 s after four failures (lab-probe §1.6).
PerSourcePenalties no
Subsystem sftp $(sftp_server)
LogLevel $LAB_SSHD_LOGLEVEL
EOF
  cat >"$D/ssh_config" <<EOF
# The lab client settings (code/lab/lab-sshd.sh writes this file on every
# start). Use with ssh -F: then ~/.ssh/config is not read at all, and these
# lines keep ~/.ssh's keys, known_hosts and the agent out of it.
Host lab
  HostName 127.0.0.1
Host *
  Port $PORT
  IdentityFile "$D/client_ed25519"
  IdentitiesOnly yes
  IdentityAgent none
  UserKnownHostsFile "$D/known_hosts"
  GlobalKnownHostsFile /dev/null
  StrictHostKeyChecking yes
  UpdateHostKeys no
  ControlMaster no
  ControlPath none
EOF
}

# sshd (StrictModes) refuses a key file if any folder above it can be
# written by other users, as /tmp can: the login then fails with
# "Permission denied (publickey)" and the log says "bad ownership or modes
# for directory /private/tmp". Stop before that, and say why.
outside_home() {
  [ -n "${HOME:-}" ] || return 1
  home_p=$(cd "$HOME" 2>/dev/null && pwd -P) || return 1
  book_p=$(cd "$BOOK" && pwd -P)
  case "$book_p/" in
    "$home_p/"*) return 1 ;;
  esac
  return 0
}

case ${1:-} in
  start)
    if outside_home; then
      echo "lab-sshd: error: the code is outside your home folder ($book_p)" >&2
      echo "lab-sshd: sshd refuses the lab's keys under a folder other users can write to, such as /tmp;" >&2
      echo "lab-sshd: clone the book's code into your home folder and start it from there" >&2
      exit 1
    fi
    if running; then
      say "already running on 127.0.0.1:$(now_port) (pid $(pid))"
      [ "$(now_port)" = "$PORT" ] ||
        say "to move it to $PORT: sh code/lab/lab-sshd.sh stop, then LAB_SSHD_PORT=$PORT sh code/lab/lab-sshd.sh start"
      exit 0
    fi
    [ -x "$SSHD" ] || die "$SSHD not found (Linux: apt install openssh-server)"
    command -v ssh-keygen >/dev/null 2>&1 || die "ssh-keygen not found"
    if listening "$PORT"; then busy; fi
    keys
    echo "$PORT" >"$D/port"
    configs
    "$SSHD" -t -f "$D/sshd_config" || die "sshd rejected $D/sshd_config"
    rm -f "$D/sshd.pid"
    # Without -D, sshd goes into the background and writes its pid file;
    # -E sends its log to a file instead of the system log.
    "$SSHD" -f "$D/sshd_config" -E "$D/sshd.log"
    for _ in 1 2 3 4 5 6 7 8 9 10; do running && break; sleep 0.2; done
    if ! running; then
      # Without lsof (some Linux machines) the busy port shows up here.
      grep -q 'Address already in use' "$D/sshd.log" 2>/dev/null && busy
      die "sshd did not start; see $D/sshd.log"
    fi
    say "running on 127.0.0.1:$PORT (pid $(pid)), $("$SSHD" -V 2>&1 | head -n 1)"
    say "try: ssh -F code/lab/sshd/ssh_config lab uname -a"
    ;;
  stop)
    if running; then
      kill "$(pid)"
      for _ in 1 2 3 4 5 6 7 8 9 10; do running || break; sleep 0.2; done
      running && die "sshd (pid $(pid)) did not stop"
      rm -f "$D/sshd.pid"
      say "stopped"
    else
      rm -f "$D/sshd.pid"
      say "not running"
    fi
    ;;
  status)
    if running; then say "running on 127.0.0.1:$(now_port) (pid $(pid))"
    else say "not running (its port: $PORT)"; exit 3; fi
    ;;
  config) echo "$D/ssh_config" ;;
  *) sed -n 's/^#   sh code\/lab\/lab-sshd.sh /usage: lab-sshd.sh /p' "$0" >&2; exit 1 ;;
esac
