#!/bin/sh
# Runs INSIDE the lab VM conch-lab (linux-box.sh create|setup, or setup.sh
# vm on the Mac). It installs what a reader on Ubuntu 26.04 installs, and
# nothing else. Safe to repeat. Parts:
#
#   base      build tools (and zlib's headers, for chapter 3's build of
#             OpenSSH), git, curl, python3 (with venv), xxd, tcpdump,
#             OpenSSH's client and server (Ubuntu's 10.2p1), and Rust
#             through rustup at $RUST
#   account   the lab account $BOX_USER ("lakhan", Lakhan bhaiya's box at
#             Sanwer) with the lab password $BOX_PASSWORD: a password
#             printed in the book, protecting nothing, never the reader's
#   sshd      a second OpenSSH sshd, as root, with PAM, on $BOX_SSHD_PORT
#             (2250): password and keyboard-interactive logins for the lab
#             account (chapter 6; research/lab-probe.md §4.2). Its own
#             config and systemd unit (conch-lab-sshd); Ubuntu's own sshd on
#             port 22 is left as it is (Lima logs in through it)
#   versions  print the versions the chapters' "Tested on" lists quote
#
#   sh inside-lab-vm-setup.sh [--dry-run] [base] [account] [sshd] [versions]
#   (no part: base account sshd versions)
#
# Every `sudo` here is inside the VM, never on the Mac. Values come from the
# environment (linux-box.sh passes RUST, BOX_USER, BOX_PASSWORD and
# BOX_SSHD_PORT from env.sh).
#
# Adapted from the VPN book's code/lab/inside-lab-vm-setup.sh (commit c4b4fab).
set -e
RUST=${RUST:-1.100.1}
BOX_USER=${BOX_USER:-lakhan}
BOX_PASSWORD=${BOX_PASSWORD:-sanwer-milk-2026}
BOX_SSHD_PORT=${BOX_SSHD_PORT:-2250}
DRY=
[ "${1:-}" = "--dry-run" ] && { DRY=1; shift; }
run() { if [ -n "$DRY" ]; then echo "would run: $*"; else "$@"; fi; }
say() { echo "lab-vm: $*"; }

part_base() {
  run sudo apt-get update -q
  run sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -q --no-install-recommends \
    ca-certificates curl build-essential pkg-config zlib1g-dev git python3 python3-venv xxd \
    iproute2 iputils-ping tcpdump netcat-openbsd openssh-client openssh-server
  if [ ! -x "$HOME/.cargo/bin/rustup" ]; then
    if [ -n "$DRY" ]; then
      echo "would run: curl https://sh.rustup.rs | sh -s -- -y -q --profile minimal --default-toolchain $RUST"
    else
      curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs |
        sh -s -- -y -q --profile minimal --default-toolchain "$RUST"
    fi
  fi
  [ -n "$DRY" ] || . "$HOME/.cargo/env"
  run rustup toolchain install "$RUST" --profile minimal -c rustfmt -c clippy
}

part_account() {
  if id "$BOX_USER" >/dev/null 2>&1; then
    say "account $BOX_USER exists"
  else
    run sudo useradd -m -s /bin/bash "$BOX_USER"
  fi
  # chpasswd reads "user:password" from stdin; the password is the book's
  # lab password (env.sh), printed in chapter 6.
  if [ -n "$DRY" ]; then
    echo "would run: echo $BOX_USER:<lab password> | sudo chpasswd"
  else
    echo "$BOX_USER:$BOX_PASSWORD" | sudo chpasswd
  fi
}

CONF_DIR=/etc/conch-lab
UNIT=/etc/systemd/system/conch-lab-sshd.service
part_sshd() {
  conf="# The lab VM's PAM sshd (code/lab/inside-lab-vm-setup.sh writes this file).
# Root, PAM, passwords and keyboard-interactive, for the lab account only.
Port $BOX_SSHD_PORT
ListenAddress 0.0.0.0
HostKey /etc/ssh/ssh_host_ed25519_key
HostKey /etc/ssh/ssh_host_rsa_key
HostKey /etc/ssh/ssh_host_ecdsa_key
PidFile /run/conch-lab-sshd.pid
UsePAM yes
PasswordAuthentication yes
KbdInteractiveAuthentication yes
PubkeyAuthentication yes
PermitRootLogin no
AllowUsers $BOX_USER
AllowTcpForwarding yes
GatewayPorts no
X11Forwarding no
PerSourcePenalties no
Subsystem sftp /usr/lib/openssh/sftp-server
LogLevel VERBOSE"
  unit="[Unit]
Description=conch lab: OpenSSH sshd with PAM on port $BOX_SSHD_PORT
After=network.target

[Service]
ExecStartPre=/usr/sbin/sshd -t -f $CONF_DIR/sshd_config
ExecStart=/usr/sbin/sshd -D -f $CONF_DIR/sshd_config
ExecReload=/bin/kill -HUP \$MAINPID
Restart=on-failure
RuntimeDirectory=sshd
RuntimeDirectoryPreserve=yes

[Install]
WantedBy=multi-user.target"
  if [ -n "$DRY" ]; then
    echo "would write $CONF_DIR/sshd_config:"; echo "$conf"
    echo "would write $UNIT:"; echo "$unit"
    echo "would run: sudo systemctl daemon-reload && sudo systemctl enable --now conch-lab-sshd"
    return
  fi
  sudo mkdir -p "$CONF_DIR"
  printf '%s\n' "$conf" | sudo tee "$CONF_DIR/sshd_config" >/dev/null
  printf '%s\n' "$unit" | sudo tee "$UNIT" >/dev/null
  sudo ssh-keygen -A >/dev/null
  # Ubuntu 26.04 starts its own sshd from a socket, so /run/sshd (the
  # privilege separation directory) is not there until a login comes in,
  # and `sshd -t` stops with "Missing privilege separation directory"
  # (the chapter 6 writer met it). The unit's RuntimeDirectory makes it
  # at every start; this makes it for the check before that.
  sudo install -d -m 0755 /run/sshd
  sudo /usr/sbin/sshd -t -f "$CONF_DIR/sshd_config"
  sudo systemctl daemon-reload
  sudo systemctl enable --now conch-lab-sshd
  sudo systemctl restart conch-lab-sshd
  say "PAM sshd listening on port $BOX_SSHD_PORT for $BOX_USER"
}

part_versions() {
  [ -n "$DRY" ] && return
  [ -f "$HOME/.cargo/env" ] && . "$HOME/.cargo/env"
  say "$(. /etc/os-release && echo "$PRETTY_NAME"), kernel $(uname -r), $(uname -m)"
  say "$(ssh -V 2>&1)"
  say "$(rustc --version 2>/dev/null || echo 'no rustc')"
  say "$(python3 --version)"
  say "conch-lab-sshd: $(systemctl is-active conch-lab-sshd 2>/dev/null || echo inactive)"
}

PARTS=${*:-base account sshd versions}
for part in $PARTS; do
  case $part in
    base) part_base ;;
    account) part_account ;;
    sshd) part_sshd ;;
    versions) part_versions ;;
    *) echo "inside-lab-vm-setup: unknown part '$part' (base account sshd versions)" >&2; exit 1 ;;
  esac
done
