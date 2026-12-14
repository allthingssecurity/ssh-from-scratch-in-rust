#!/bin/sh
# The pattern every chapter's run.sh follows (WRITERS.md, "run.sh"). Copy it
# to code/chNN-slug/run.sh, set CH, and replace the runs in the middle with
# the chapter's own. Each run.sh:
#   - builds conch (release, niced, 2 jobs, the shared ssh-book/target) so
#     the Mac stays responsive;
#   - reruns byhand.py --answers and every run the chapter quotes, with the
#     fixed seed, each into results/raw/chNN-NAME.txt under a two-line header
#     (the command as the chapter writes it; the machine, Rust, OpenSSH and
#     the date);
#   - starts the lab sshd if the chapter needs it, and stops it again;
#   - checks the referee's verdict in those files (grep -q), so a run.sh that
#     finishes means the chapter's numbers still hold;
#   - leaves nothing listening on 2200-2299, even when it fails.
# As written here it is a smoke test of the Mac side of the lab:
#   sh code/lab/run-template.sh          (writes results/raw/ch00-*.txt)
#   RESULTS=/some/scratch sh code/lab/run-template.sh
#
# Adapted from the VPN book's code/lab/run-template.sh (commit c4b4fab).
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/../lab/env.sh"
CH=${CH:-ch00}
RAW=$RESULTS/raw
mkdir -p "$RAW" "$OUT/$CH"
cd "$CODE"

busy() { lsof -nP -iTCP:"$PORT_FIRST-$PORT_LAST" -sTCP:LISTEN >/dev/null 2>&1; }
STARTED_SSHD=
cleanup() {
  pkill -f 'target/release/conch ' 2>/dev/null || true
  [ -n "$STARTED_SSHD" ] && sh "$CODE/lab/lab-sshd.sh" stop >/dev/null 2>&1 || true
}
trap cleanup EXIT INT TERM
for _ in 1 2 3 4 5 6 7 8 9 10; do busy || break; sleep 1; done
if busy; then echo "$CH: a port in $PORT_FIRST-$PORT_LAST is busy" >&2; exit 1; fi

nice -n 19 cargo build -q --release -j 2
CONCH="$CARGO_TARGET_DIR/release/conch"
header() {
  echo "# $1"
  if command -v sw_vers >/dev/null; then
    OS="macOS $(sw_vers -productVersion), $(sysctl -n machdep.cpu.brand_string)"
  else
    OS="$(. /etc/os-release && echo "$PRETTY_NAME"), $(uname -m)"
  fi
  echo "# $OS, $(rustc --version), $(ssh -V 2>&1), $(date -u +%Y-%m-%d)"
}

# --- the chapter's runs (replace these) ---
{ header "cargo run -q --release -- --version"; "$CONCH" --version; } \
  >"$RAW/$CH-version.txt"
# The lab sshd, for a chapter whose client talks to OpenSSH:
sh "$CODE/lab/lab-sshd.sh" start >/dev/null
STARTED_SSHD=1
{ header "ssh -F code/lab/sshd/ssh_config lab uname -s"
  ssh -F "$LAB_SSHD_DIR/ssh_config" lab uname -s; } >"$RAW/$CH-lab-sshd.txt"
# A chapter's byhand.py prints its answers only with --answers:
# { header "python3 code/chNN-slug/byhand.py --answers ($(python3 --version))"
#   python3 "$HERE/byhand.py" --answers; } >"$RAW/$CH-byhand.txt"

# --- the checks: the numbers the chapter quotes are still there ---
grep -q '^conch ' "$RAW/$CH-version.txt"
grep -q -e '^Darwin$' -e '^Linux$' "$RAW/$CH-lab-sshd.txt"
sh "$CODE/lab/lab-sshd.sh" stop >/dev/null
STARTED_SSHD=
# No home folder, login name or host name in a results file.
for f in "$RAW/$CH"-*.txt; do
  if grep -q -e "$HOME" -e "$(id -un)" -e "$(hostname -s)" "$f"; then
    echo "$CH: $f names the home folder, the login or the host" >&2
    exit 1
  fi
done
if busy; then echo "$CH: a party is still listening" >&2; exit 1; fi
echo "$CH: all runs match the book (results/raw/$CH-*.txt)"
