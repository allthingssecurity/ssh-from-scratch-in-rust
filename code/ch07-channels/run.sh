#!/bin/sh
# Chapter 7: reruns every output the chapter quotes into
# results/raw/ch07-*.txt and checks the numbers it prints (from the
# ssh-book folder: sh code/ch07-channels/run.sh). The chapter does not ask
# you to run it. Follows code/lab/run-template.sh.
#
# One box: the lab sshd on the Mac (OpenSSH 10.5p1, as you, keys only),
# started and stopped here. Kavya's key is chapter 6's
# (code/lab/sshd/kavya_ed25519); this script makes it if it is missing.
# No lab VM, and no network beyond 127.0.0.1: GitHub is never contacted
# (the chapter's GitHub KEXINIT is README step 9, optional, run by hand).
#
# conch's random bytes come from CONCH_SEED; OpenSSH's are new in every
# run. The lab sshd runs as you, so the runs name your login and `uname
# -a` names your machine: both are written <you> and <host> in the saved
# results, and the book's folder is written "...".
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/../lab/env.sh"
CH=ch07
RAW=$RESULTS/raw
mkdir -p "$RAW" "$OUT/$CH"
cd "$CODE"
SSHD_PORT=$LAB_SSHD_PORT
ME=$(id -un)
HOST_N=$(uname -n)
HOST_S=$(hostname -s)

busy() { lsof -nP -iTCP:"$SSHD_PORT" -sTCP:LISTEN >/dev/null 2>&1; }
STARTED_SSHD=
cleanup() {
  [ -n "$STARTED_SSHD" ] && sh "$CODE/lab/lab-sshd.sh" stop >/dev/null 2>&1 || true
}
trap cleanup EXIT INT TERM
for _ in 1 2 3 4 5 6 7 8 9 10; do busy || break; sleep 1; done
if busy; then echo "$CH: port $SSHD_PORT is busy" >&2; exit 1; fi

nice -n 19 cargo build -q --release -j 2
# A private copy: the shared target/ may be rebuilt by another checkout
# while this script runs.
cp "$CARGO_TARGET_DIR/release/conch" "$OUT/$CH/conch"
"$OUT/$CH/conch" --version | grep -qx 'conch 0.7.0' || {
  echo "$CH: target/release/conch is not 0.7.0 (another checkout rebuilt it?)" >&2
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
# The login, the machine's name and the book's folder out of every result.
scrub() {
  sed -e "s|$CODE/|.../|g" -e "s|$HOME|~|g" -e "s|$HOST_N|<host>|g" \
    -e "s|$HOST_S|<host>|g" -e "s|$ME|<you>|g"
}
# Runs a command for at most $1 seconds (vim and top never end alone).
limit() {
  secs=$1
  shift
  "$@" &
  pid=$!
  (sleep "$secs"; kill "$pid" 2>/dev/null) &
  watcher=$!
  wait "$pid" 2>/dev/null || true
  kill "$watcher" 2>/dev/null || true
}

{ header "cargo run -q --release -- --version"; "$CONCH" --version; } \
  >"$RAW/$CH-version.txt"
{ header "python3 code/ch07-channels/byhand.py --answers ($(python3 --version))"
  python3 "$HERE/byhand.py" --answers; } >"$RAW/$CH-byhand.txt"
{ header "cargo test --release -p conch channel"
  nice -n 19 cargo test --release -j 2 -p conch channel 2>&1 |
    grep -E '^test |^test result|^running [1-9]'; } >"$RAW/$CH-test.txt"

sh "$CODE/lab/lab-sshd.sh" start >/dev/null
STARTED_SSHD=1
export CONCH_SEED=$FIXED_SEED
KH=lab/sshd/known_hosts
KEY=lab/sshd/kavya_ed25519
# Chapter 6's key for Kavya, in the lab folder (never ~/.ssh).
[ -f "$KEY" ] || ssh-keygen -q -t ed25519 -N '' -C kavya@head-office -f "$KEY"
grep -qF "$(cut -d ' ' -f 2 "$KEY.pub")" lab/sshd/authorized_keys ||
  cat "$KEY.pub" >>lab/sshd/authorized_keys
EXEC="$CONCH exec --known-hosts $KH -i $KEY -p $SSHD_PORT"
SHOWN="cargo run -q --release -- exec --known-hosts $KH -i $KEY -p $SSHD_PORT"
LEDGER="$CODE/ch01-what-nikhil-sees/sanwer/ledger-2026-12-14.csv"
MISSING="$CODE/ch01-what-nikhil-sees/sanwer/ledger-2026-12-13.csv"
log_lines() { wc -l <lab/sshd/sshd.log | tr -d ' '; }

# 7.4: one command on one channel, every packet printed
before=$(log_lines)
{ header "CONCH_SEED=$FIXED_SEED $SHOWN --log 127.0.0.1 uname -a </dev/null"
  $EXEC --log 127.0.0.1 uname -a </dev/null 2>&1; } | scrub >"$RAW/$CH-uname.txt"
sleep 1
{ header "the lab sshd's log for that connection (lab/sshd/sshd.log)"
  tail -n +"$((before + 1))" lab/sshd/sshd.log |
    grep -E 'Accepted publickey|channel_req|Starting session|Received disconnect'; } |
  scrub >"$RAW/$CH-uname-sshd.txt"

# 7.5: standard output and standard error, kept apart
{ header "$SHOWN --log 127.0.0.1 cat \"\$PWD/ch01-what-nikhil-sees/sanwer/ledger-2026-12-13.csv\" </dev/null"
  $EXEC --log 127.0.0.1 cat "$MISSING" </dev/null 2>&1 || echo "(conch exited with $?)"; } |
  scrub >"$RAW/$CH-stderr.txt"
{ header "$SHOWN 127.0.0.1 cat \"\$PWD/ch01-what-nikhil-sees/sanwer/ledger-2026-12-13.csv\" >out.txt 2>err.txt; echo \"exit \$?\"; wc -c out.txt err.txt"
  set +e
  $EXEC 127.0.0.1 cat "$MISSING" </dev/null >"$OUT/$CH/out.txt" 2>"$OUT/$CH/err.txt"
  echo "exit $?"
  set -e
  (cd "$OUT/$CH" && wc -c out.txt err.txt)
  echo "# cat err.txt"
  cat "$OUT/$CH/err.txt"
  echo "# the same with the ledger that is there:"
  $EXEC 127.0.0.1 cat "$LEDGER" </dev/null >"$OUT/$CH/out.txt" 2>"$OUT/$CH/err.txt"
  echo "exit $?"
  (cd "$OUT/$CH" && wc -c out.txt err.txt)
  cmp "$OUT/$CH/out.txt" "$LEDGER" && echo "cmp: out.txt and the ledger are the same"; } |
  scrub >"$RAW/$CH-apart.txt"

# 7.6: a window of 1,000 bytes, and a slow reader
{ header "CONCH_SEED=$FIXED_SEED $SHOWN --log --window 1000 --slow 1000 127.0.0.1 cat \"\$PWD/ch01-what-nikhil-sees/sanwer/ledger-2026-12-14.csv\" </dev/null >ledger.csv"
  $EXEC --log --window 1000 --slow 1000 127.0.0.1 cat "$LEDGER" </dev/null \
    2>&1 >"$OUT/$CH/ledger.csv"
  cmp "$OUT/$CH/ledger.csv" "$LEDGER" &&
    echo "cmp: ledger.csv ($(wc -c <"$OUT/$CH/ledger.csv" | tr -d ' ') bytes) and the ledger are the same"; } |
  scrub >"$RAW/$CH-window.txt"

# 7.7: three channels at once on one connection
{ header "CONCH_SEED=$FIXED_SEED $SHOWN --log --parallel --window 1000 --slow 1000 127.0.0.1 \"cat \$PWD/.../ledger-2026-12-14.csv\" \"uname -sm\" \"cat \$PWD/.../ledger-2026-12-13.csv\" </dev/null"
  $EXEC --log --parallel --window 1000 --slow 1000 127.0.0.1 \
    "cat $LEDGER" "uname -sm" "cat $MISSING" </dev/null 2>&1 || true; } |
  scrub >"$RAW/$CH-parallel.txt"

# 7.8: 4 MiB for a busy box, with the window and (Dhruv) without it
head -c 4194304 /dev/zero >"$OUT/$CH/update.bin"
{ header "CONCH_SEED=$FIXED_SEED $SHOWN --log 127.0.0.1 'sleep 2; wc -c' <update.bin"
  $EXEC --log 127.0.0.1 'sleep 2; wc -c' <"$OUT/$CH/update.bin" 2>&1; } |
  scrub >"$RAW/$CH-upload.txt"
before=$(log_lines)
{ header "CONCH_SEED=$FIXED_SEED $SHOWN --log --ignore-window 127.0.0.1 'sleep 2; wc -c' <update.bin"
  $EXEC --log --ignore-window 127.0.0.1 'sleep 2; wc -c' <"$OUT/$CH/update.bin" 2>&1 ||
    echo "(conch exited with $?)"; } | scrub >"$RAW/$CH-dhruv.txt"
sleep 1
{ header "the lab sshd's log for that connection (lab/sshd/sshd.log)"
  tail -n +"$((before + 1))" lab/sshd/sshd.log |
    grep -E 'rcvd too much|Disconnecting|peer ignored'; } |
  scrub >"$RAW/$CH-dhruv-sshd.txt"

# 7.9: git uses conch as its SSH program: a bare repository in the lab
# folder, a clone, a commit, a push. Only the lab sshd; no GitHub.
G=$OUT/$CH/git
rm -rf "$G"
mkdir -p "$G"
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1
git init -q --bare -b main "$G/sanwer.git"
git init -q -b main "$G/seed"
cp "$LEDGER" "$G/seed/"
git -C "$G/seed" add .
git -C "$G/seed" -c user.name=Lakhan -c user.email=lakhan@sanwer.example \
  commit -q -m "ledger, 14 December"
git -C "$G/seed" push -q "$G/sanwer.git" main
{ header "GIT_SSH_VARIANT=ssh GIT_SSH_COMMAND=\"\$PWD/../target/release/conch exec --known-hosts \$PWD/$KH -i \$PWD/$KEY\" git clone ssh://127.0.0.1:$SSHD_PORT\$PWD/lab/out/$CH/git/sanwer.git kavya (git $(git --version | cut -d ' ' -f 3))"
  (cd "$G" &&
    GIT_TRACE=1 GIT_SSH_VARIANT=ssh \
      GIT_SSH_COMMAND="$CONCH exec --known-hosts $CODE/$KH -i $CODE/$KEY" \
      git clone "ssh://127.0.0.1:$SSHD_PORT$G/sanwer.git" kavya 2>&1 |
      awk '/trace:/ && !/conch exec/ {next} {print}'
    ls kavya)
  echo "# echo 'rates,2026-12-14,fat 3.5,34.20' >rates.csv; git add rates.csv; git commit -m 'evening rates'; git push origin main"
  (cd "$G/kavya" &&
    echo 'rates,2026-12-14,fat 3.5,34.20' >rates.csv &&
    git add rates.csv &&
    git -c user.name=Kavya -c user.email=kavya@head-office.example \
      commit -q -m "evening rates" &&
    GIT_SSH_VARIANT=ssh \
      GIT_SSH_COMMAND="$CONCH exec --known-hosts $CODE/$KH -i $CODE/$KEY" \
      git push origin main 2>&1)
  echo "# git -C sanwer.git log --format='%s'"
  git -C "$G/sanwer.git" log --format='%s'; } |
  sed -E 's/^[0-9:.]+ (run-command|git)/\1/' | scrub >"$RAW/$CH-git.txt"

# 7.10: the wall: programs that need a terminal
{ header "$SHOWN 127.0.0.1 vim </dev/null >vim.out 2>vim.err  (stopped after 5 s)"
  limit 5 $EXEC 127.0.0.1 vim </dev/null >"$OUT/$CH/vim.out" 2>"$OUT/$CH/vim.err"
  (cd "$OUT/$CH" && wc -c vim.out vim.err)
  echo "# cat vim.err"
  cat "$OUT/$CH/vim.err"
  echo "# head -c 60 vim.out | od -c | head -n 4"
  head -c 60 "$OUT/$CH/vim.out" | od -c | head -n 4
  echo "# $SHOWN 127.0.0.1 top </dev/null >top.out  (stopped after 3 s)"
  limit 3 $EXEC 127.0.0.1 top </dev/null >"$OUT/$CH/top.out" 2>&1
  echo "lines: $(wc -l <"$OUT/$CH/top.out" | tr -d ' ')"
  echo "samples (lines starting \"Processes:\"): $(grep -c '^Processes:' "$OUT/$CH/top.out" || true)"
  echo "escape bytes (0x1b): $(LC_ALL=C tr -cd '\033' <"$OUT/$CH/top.out" | wc -c | tr -d ' ')"; } |
  scrub >"$RAW/$CH-wall.txt"

sh "$CODE/lab/lab-sshd.sh" stop >/dev/null
STARTED_SSHD=

# --- the checks: the numbers the chapter quotes are still there ---
grep -q '^conch 0.7.0$' "$RAW/$CH-version.txt"
grep -q '^§7.3 sealed: 1 + 24 = 25, padding 7, packet_length 32; 4 + 32 + 16 = 52 bytes on the wire$' "$RAW/$CH-byhand.txt"
grep -q 'channel::tests::channel_sizes ... ok' "$RAW/$CH-test.txt"
! grep -q 'FAILED' "$RAW/$CH-test.txt"
U=$RAW/$CH-uname.txt
grep -q 'CHANNEL_OPEN): "session", Kavya.s channel 0, window 2097152, max packet 32768' "$U"
grep -q '52 bytes, sealed, packet 5,' "$U"
grep -q "CHANNEL_OPEN_CONFIRMATION): Kavya's channel 0 is the box's channel 0, window 0, max packet 32768" "$U"
grep -q 'CHANNEL_WINDOW_ADJUST): Kavya.s channel 0, add 2097152' "$U"
grep -q '"exit-status", want reply no, status 0' "$U"
grep -q '^Darwin <host> ' "$U" || grep -q '^Linux <host> ' "$U"
grep -q 'Starting session: command for <you> from 127.0.0.1' "$RAW/$CH-uname-sshd.txt"
grep -q 'type code 1, 126 bytes of standard error' "$RAW/$CH-stderr.txt" ||
  grep -q 'type code 1, [0-9]* bytes of standard error' "$RAW/$CH-stderr.txt"
grep -q '"exit-status", want reply no, status 1' "$RAW/$CH-stderr.txt"
grep -q '^exit 1$' "$RAW/$CH-apart.txt"
grep -q '^cmp: out.txt and the ledger are the same$' "$RAW/$CH-apart.txt"
W=$RAW/$CH-window.txt
grep -q '1000 bytes of standard output' "$W"
grep -q '1036 bytes, sealed' "$W"
grep -q 'the box.s channel 0, add 1000' "$W"
grep -q '832 bytes of standard output' "$W"
grep -q '868 bytes, sealed' "$W"
grep -q '^cmp: ledger.csv (1832 bytes) and the ledger are the same$' "$W"
P=$RAW/$CH-parallel.txt
grep -q 'channel 0: .*exit-status 0, 1832 bytes of standard output, 0 of standard error' "$P"
grep -q 'channel 1: "uname -sm": exit-status 0, ' "$P"
grep -q 'channel 2: .*exit-status 1, 0 bytes of standard output' "$P"
# BSD's wc (the Mac) pads the count with a space; GNU's (Linux) does not.
grep -q '^ *4194304$' "$RAW/$CH-upload.txt"
# When every byte was sent before the DISCONNECT was read (Linux, in the
# lab VM), conch prints the same reason without the time.
grep -q 'the box hung up\( at +[0-9]* ms\)\{0,1\} (reason 2): channel 0: peer ignored channel window' "$RAW/$CH-dhruv.txt"
grep -q 'rcvd too much data 32768, win 0/2097152 (excess 229376)' "$RAW/$CH-dhruv-sshd.txt"
grep -q '^Cloning into .kavya.\.\.\.$' "$RAW/$CH-git.txt"
grep -q '^   [0-9a-f]*\.\.[0-9a-f]*  main -> main$' "$RAW/$CH-git.txt"
grep -q '^evening rates$' "$RAW/$CH-git.txt"
grep -q 'Vim: Warning: Output is not to a terminal' "$RAW/$CH-wall.txt"
grep -q '^escape bytes (0x1b): 0$' "$RAW/$CH-wall.txt"
# No home folder, login name or host name in a results file.
for f in "$RAW/$CH"-*.txt; do
  if grep -q -e "$HOME" -e "$ME" -e "$HOST_S" -e "$HOST_N" "$f"; then
    echo "$CH: $f names the home folder, the login or the host" >&2
    exit 1
  fi
done
if busy; then echo "$CH: a party is still listening" >&2; exit 1; fi
echo "$CH: all runs match the book (results/raw/$CH-*.txt)"
