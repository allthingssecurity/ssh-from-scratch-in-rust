#!/bin/sh
# The lab VM, conch-lab: one small Lima VM on the Mac (Ubuntu 26.04 arm64,
# 2 CPUs, 2 GiB, 10 GiB disk), from chapter 6 on. It gives the book what a
# Mac without sudo cannot (research/lab-probe.md §4):
#   - a second account, `lakhan`, with a lab password, behind a root sshd
#     with PAM on port 2250: real password and keyboard-interactive logins
#     (chapter 6), never with the reader's own password;
#   - a second machine for tunnels (chapter 10): Lakhan's box behind the
#     village router opens a reverse tunnel to head office (the Mac);
#   - a second OpenSSH version (Ubuntu's 10.2p1) to interoperate with;
#   - a Linux machine for the end-of-book verification (VERIFY.md).
#
#   create   make the VM, start it, install the base tools and Rust, the lab
#            account and the PAM sshd; print versions
#   setup    run the inside part again (safe to repeat)
#   run DIR CMD...
#            copy DIR (a checkout or a chapter's worktree) to the VM's own
#            disk and run CMD there, e.g.
#            linux-box.sh run ../ssh-book-ch10 sh code/ch10-tunnels/run.sh
#   shell    log in;  start | stop | delete | status
#   --dry-run (first argument) prints the commands instead of running them.
#
# The network (research/lab-probe.md §4.2): Lima forwards a guest port to the
# Mac's 127.0.0.1 by default. Here only the PAM sshd's port (BOX_SSHD_PORT,
# 2250) and the nine after it (2251-2259, for chapter 10's tunnel ends) are
# forwarded; every other guest port is ignored, TCP and UDP (the VPN book
# found that one rule per guest IP, "proto": "any", is what turns forwarding
# off). From inside the VM, the Mac is host.lima.internal. The chapter 6 and
# chapter 10 writers confirm both directions and record what they saw.
#
# limactl runs niced and the VM has 2 CPUs, so the Mac stays responsive. Stop
# the VM when you are done. It never touches any other Lima instance, and it
# refuses to act on `vmm` (BOX_NEVER in env.sh).
# Usage: linux-box.sh [--dry-run] create|setup|run DIR CMD...|shell|start|stop|delete|status
#
# Adapted from the VPN book's code/lab/linux-box.sh (pouch, commit c4b4fab).
LAB=$(cd "$(dirname "$0")" && pwd)
. "$LAB/env.sh"
DRY=
[ "${1:-}" = "--dry-run" ] && { DRY=1; shift; }
CMD=${1:-}
[ -n "$CMD" ] && shift
usage() { sed -n 's/^# Usage: //p' "$0"; exit 1; }
for never in $BOX_NEVER; do
  [ "$BOX" = "$never" ] && { echo "linux-box: refusing to touch the Lima instance '$BOX'" >&2; exit 1; }
done
run() {
  if [ -n "$DRY" ]; then echo "would run: $*"; else "$@"; fi
}
L() { run nice -n 10 "$LIMACTL" "$@"; }
# in_box PARTS: the inside script, from the read-only mount of code/lab/.
# The VM mounts the lab folder of the copy of the code that created it; from
# another copy that path is not there, so say so instead of failing later.
in_box() {
  mounted=$("$LIMACTL" list "$BOX" --format '{{range .Config.Mounts}}{{.Location}}
{{end}}' 2>/dev/null)
  if [ -n "$mounted" ] && ! printf '%s\n' "$mounted" | grep -qxF "$LAB"; then
    echo "linux-box: $BOX was made from another copy of the code: it mounts" >&2
    printf '%s\n' "$mounted" | sed 's/^/  /' >&2
    echo "linux-box: run this from that copy, or delete the VM (sh code/lab/linux-box.sh delete) and create it again from this one" >&2
    exit 1
  fi
  L shell --workdir / "$BOX" env RUST="$RUST" BOX_USER="$BOX_USER" \
    BOX_PASSWORD="$BOX_PASSWORD" BOX_SSHD_PORT="$BOX_SSHD_PORT" \
    sh "$LAB/inside-lab-vm-setup.sh" "$@"
}
exists() { "$LIMACTL" list -q 2>/dev/null | grep -qx "$BOX"; }
FWD_LAST=$((BOX_SSHD_PORT + 9))
FORWARDS=".portForwards = [\
{\"guestIP\": \"0.0.0.0\", \"guestPortRange\": [$BOX_SSHD_PORT, $FWD_LAST], \"hostIP\": \"127.0.0.1\", \"hostPortRange\": [$BOX_SSHD_PORT, $FWD_LAST], \"proto\": \"tcp\"}, \
{\"guestIP\": \"127.0.0.1\", \"guestPortRange\": [$BOX_SSHD_PORT, $FWD_LAST], \"hostIP\": \"127.0.0.1\", \"hostPortRange\": [$BOX_SSHD_PORT, $FWD_LAST], \"proto\": \"tcp\"}, \
{\"guestIP\": \"0.0.0.0\", \"guestPortRange\": [1, 65535], \"proto\": \"any\", \"ignore\": true}, \
{\"guestIP\": \"127.0.0.1\", \"guestPortRange\": [1, 65535], \"proto\": \"any\", \"ignore\": true}]"
case $CMD in
  create)
    if exists; then
      echo "$BOX exists already: linux-box.sh start, or setup to reinstall"
    else
      # Only the lab folder is mounted (read-only, for the setup script);
      # chapter code is copied in with `run`, so the VM builds on its own
      # disk. No containerd: the book never uses it.
      L create --name="$BOX" --cpus="$BOX_CPUS" --memory="$BOX_MEMORY" \
        --disk="$BOX_DISK" --mount-only "$LAB" --containerd=none \
        --set "$FORWARDS" --tty=false "$BOX_TEMPLATE" || exit 1
    fi
    L start "$BOX" || exit 1
    in_box base account sshd versions
    ;;
  setup) in_box base account sshd versions ;;
  run)
    DIR=${1:-}
    [ -n "$DIR" ] && [ -d "$DIR" ] && [ $# -ge 2 ] || usage
    shift
    # An absolute path first: `run .` would otherwise name the copy "."
    # and spill the checkout straight into ~/work (the VPN book found it).
    DIR=$(cd "$DIR" && pwd)
    NAME=$(basename "$DIR")
    L shell --workdir / "$BOX" sh -c "rm -rf \"\$HOME/work/$NAME\" && mkdir -p \"\$HOME/work\"" || exit 1
    L copy -r "$DIR" "$BOX:work/$NAME" || exit 1
    L shell --workdir / "$BOX" sh -c "cd \"\$HOME/work/$NAME\" && . \"\$HOME/.cargo/env\" && $*"
    ;;
  shell) L shell "$BOX" ;;
  start) L start "$BOX" ;;
  stop) L stop "$BOX" ;;
  delete) L delete -f "$BOX" ;;
  status) L list ;;
  *) usage ;;
esac
