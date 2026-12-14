#!/bin/sh
# Chapter 12: reruns every output the chapter quotes into
# results/raw/ch12-*.txt and checks what it prints (from the ssh-book
# folder: sh code/ch12-agent/run.sh). The chapter does not ask you to run
# it. Follows code/lab/run-template.sh.
#
# Parties, each a process on this Mac: the lab sshd (OpenSSH) on
# LAB_SSHD_PORT (2222), which plays Lakhan's box at Sanwer; a lab
# ssh-agent of its own (OpenSSH's, on lab/out/ch12/agent.sock, never the
# agent your own logins use); conch's agent (lab/out/ch12/conch-agent.sock);
# and conch-server on PORT_AGENT_TEST (2240), which plays head office's
# machine and forwards agents into lab/out/ch12/office-agent/. The lab key's
# passphrase, lab-passphrase, reaches ssh-add through SSH_ASKPASS here,
# where a reader types it. Nothing touches ~/.ssh or the keychain.
#
# What differs in every run: the keys if lab/out/ch12/ is new (and so the
# fingerprints), the times, and the ports the system picks. Sizes that
# hold the login name change with its length (the text says how). The
# scrub writes the login <you>, the host <host>, the code folder
# <code folder>, and cuts the ports.
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/../lab/env.sh"
CH=ch12
RAW=$RESULTS/raw
R=$RAW/$CH
mkdir -p "$RAW" "$OUT/$CH"
cd "$CODE"
LAB=$LAB_SSHD_PORT
PORT=$PORT_AGENT_TEST
ME=$(id -un)
HOST=$(hostname -s)
O=lab/out/$CH
LEDGER=ch01-what-nikhil-sees/sanwer/ledger-2026-12-14.csv
AGENT=$O/agent.sock
OWN=$O/conch-agent.sock
CFG=$O/ssh_config

busy() { lsof -nP -iTCP:"$1" -sTCP:LISTEN >/dev/null 2>&1; }
SERVER= SSHAGENT= CONCHAGENT= STARTED_SSHD=
cleanup() {
  for p in $SERVER $SSHAGENT $CONCHAGENT; do kill "$p" 2>/dev/null || true; done
  rm -f "$AGENT" "$OWN" "$O/askpass.sh"
  [ -n "$STARTED_SSHD" ] && sh lab/lab-sshd.sh stop >/dev/null 2>&1 || true
}
trap cleanup EXIT INT TERM
for _ in 1 2 3 4 5 6 7 8 9 10; do busy "$PORT" || break; sleep 1; done
if busy "$PORT"; then echo "$CH: port $PORT is busy" >&2; exit 1; fi
for s in "$AGENT" "$OWN"; do
  if [ -S "$s" ] && nc -z -U "$s" 2>/dev/null; then
    echo "$CH: an agent already listens on $s" >&2
    exit 1
  fi
  rm -f "$s"
done

nice -n 19 cargo build -q --release -j 2
# A private copy: the shared target/ may be rebuilt by another checkout.
rm -f "$O/conch"
cp "$CARGO_TARGET_DIR/release/conch" "$O/conch"
"$O/conch" --version | grep -qx 'conch 0.12.0' || {
  echo "$CH: target/release/conch is not 0.12.0 (another checkout rebuilt it?)" >&2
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
# Names, folders and ports out of everything saved; the book's own
# ports (2200 to 2299) stay.
scrub() {
  ME=$ME HOST=$HOST CODEDIR=$CODE HOMEDIR=$HOME \
    perl -pe 's/\Q$ENV{CODEDIR}\E/<code folder>/g; s/\Q$ENV{HOMEDIR}\E/~/g;
      s/\b\Q$ENV{ME}\E\b/<you>/g; s/\b\Q$ENV{HOST}\E\b/<host>/g;
      s/(127\.0\.0\.1|\]):(\d+)/($2>=2200&&$2<=2299)?"$1:$2":"$1:..."/ge;
      s/\bport (\d+)/($1>=2200&&$1<=2299)?"port $1":"port ..."/ge;
      s/^(echo Agent pid) \d+;/$1 ...;/'
}
lines() { wc -l <"$1" | tr -d ' '; }
# A file's mode and name (BSD stat on the Mac, GNU stat on Linux).
mode() { stat -f '%Sp %N' "$@" 2>/dev/null || stat -c '%A %n' "$@"; }
since() { tail -n +"$(($2 + 1))" "$1" | scrub; }
wait_gone() {
  for _ in $(seq 1 100); do kill -0 "$1" 2>/dev/null || return 0; sleep 0.1; done
}

{ header "cargo run -q --release -- --version"; "$CONCH" --version; } \
  >"$R-version.txt"
{ header "python3 code/ch12-agent/byhand.py --answers ($(python3 --version))"
  python3 "$HERE/byhand.py" --answers; } >"$R-byhand.txt"
{ header "cargo test --release -p conch -- --nocapture agent"
  nice -n 19 cargo test --release -j 2 -p conch -- --nocapture agent 2>&1 |
    grep -E '^test |^test result: ok\. [1-9]|^running [1-9]|^SIGN_REQUEST'; } \
  >"$R-test.txt"
grep -q 'test result: ok. 4 passed' "$R-test.txt"

if ! sh lab/lab-sshd.sh status >/dev/null 2>&1 || ! busy "$LAB"; then
  sh lab/lab-sshd.sh start >/dev/null
  STARTED_SSHD=1
fi
SSHD_LOG=lab/sshd/sshd.log

# README step 1: Kavya's key, locked with the lab passphrase.
[ -f "$O/kavya_locked" ] ||
  ssh-keygen -q -t ed25519 -N lab-passphrase -C kavya@laptop -f "$O/kavya_locked"
# README step 2: a key with no passphrase, for conch's own agent (12.5).
[ -f "$O/kavya_plain" ] ||
  ssh-keygen -q -t ed25519 -N '' -C kavya@conch-agent -f "$O/kavya_plain"
# README step 3: the lab files.
CONCH=$CONCH sh "$HERE/keyring.sh" setup >/dev/null

# 12.1: the wall. The locked key, and no agent.
{ header "SSH_AUTH_SOCK= cargo run -q --release -- exec --known-hosts lab/sshd/known_hosts -i lab/out/ch12/kavya_locked -p 2222 127.0.0.1 \"head -3 \$PWD/$LEDGER\""
  SSH_AUTH_SOCK= "$CONCH" exec --known-hosts lab/sshd/known_hosts \
    -i "$O/kavya_locked" -p "$LAB" 127.0.0.1 "head -3 $PWD/$LEDGER" 2>&1 ||
    echo "(run.sh: conch exited with $?)"; } | scrub >"$R-wall.txt"
grep -q 'the key is locked with a passphrase' "$R-wall.txt"

# 12.2: the lab's own ssh-agent (README step 4), and the key added to it
# (the chapter's first prompt: the passphrase is typed once).
ssh-agent -D -a "$AGENT" >"$O/ssh-agent.out" 2>&1 &
SSHAGENT=$!
for _ in $(seq 1 50); do [ -S "$AGENT" ] && break; sleep 0.1; done
printf '#!/bin/sh\necho lab-passphrase\n' >"$O/askpass.sh"
chmod 700 "$O/askpass.sh"
askpass() {
  SSH_ASKPASS=$PWD/$O/askpass.sh SSH_ASKPASS_REQUIRE=force "$@" </dev/null
}
{ header "ssh-agent -D -a lab/out/ch12/agent.sock   (in a second window; its first lines)"
  cat "$O/ssh-agent.out"
  echo "# stat -f '%Sp %N' lab/out/ch12/agent.sock"
  mode "$AGENT"
  echo "# SSH_AUTH_SOCK=lab/out/ch12/agent.sock ssh-add lab/out/ch12/kavya_locked   (run.sh types lab-passphrase through SSH_ASKPASS)"
  SSH_AUTH_SOCK=$AGENT askpass ssh-add "$O/kavya_locked" 2>&1
  echo "# SSH_AUTH_SOCK=lab/out/ch12/agent.sock ssh-add -l"
  SSH_AUTH_SOCK=$AGENT ssh-add -l 2>&1; } | scrub >"$R-ssh-agent.txt"
grep -q '^Identity added: lab/out/ch12/kavya_locked (kavya@laptop)' "$R-ssh-agent.txt"
FP=$(ssh-keygen -lf "$O/kavya_locked.pub" | cut -d ' ' -f 2)

# 12.4: conch asks the agent to sign (the chapter's second prompt).
N=$(lines "$SSHD_LOG")
{ header "SSH_AUTH_SOCK=lab/out/ch12/agent.sock cargo run -q --release -- exec --log --known-hosts lab/sshd/known_hosts -i lab/out/ch12/kavya_locked -p 2222 127.0.0.1 \"head -3 \$PWD/$LEDGER\" 2>agent.log"
  SSH_AUTH_SOCK=$AGENT "$CONCH" exec --log --known-hosts lab/sshd/known_hosts \
    -i "$O/kavya_locked" -p "$LAB" 127.0.0.1 "head -3 $PWD/$LEDGER" \
    2>"$O/login.log"; } | scrub >"$R-login.txt"
{ header "the same run's standard error (agent.log)"; scrub <"$O/login.log"; } \
  >"$R-login-log.txt"
sleep 0.3
{ header "grep Accepted code/lab/sshd/sshd.log   (the lab sshd: Lakhan's box)"
  since "$SSHD_LOG" "$N" | grep 'Accepted publickey'; } >"$R-login-sshd.txt"
grep -q '^1,Ramkali Choudhary,7.3,5.9,53.10,387.63$' "$R-login.txt"
grep -q 'agent -> type 13 (SIGN_REQUEST)' "$R-login-log.txt"
grep -q "Accepted publickey for <you> .* ED25519 $FP" "$R-login-sshd.txt"

# 12.5: conch's own agent, used by OpenSSH's ssh-add and ssh (README
# step 5 starts it in a second window; the chapter's third prompt adds).
"$CONCH" agent -a "$OWN" --log 2>"$O/conch-agent.log" &
CONCHAGENT=$!
for _ in $(seq 1 50); do [ -S "$OWN" ] && break; sleep 0.1; done
N=$(lines "$SSHD_LOG")
OWNSOCK="SSH_AUTH_SOCK=lab/out/ch12/conch-agent.sock"
{ header "$OWNSOCK ssh-add -l; ssh-add ...; ssh ...; ssh-add -d ...   (README step 6, one command a block)"
  echo "# $OWNSOCK ssh-add -l"
  SSH_AUTH_SOCK=$OWN ssh-add -l 2>&1 || echo "(run.sh: exit $?)"
  echo "# $OWNSOCK ssh-add lab/out/ch12/kavya_plain"
  SSH_AUTH_SOCK=$OWN ssh-add "$O/kavya_plain" 2>&1
  echo "# $OWNSOCK ssh-add -l"
  SSH_AUTH_SOCK=$OWN ssh-add -l 2>&1
  echo "# $OWNSOCK ssh -F lab/out/ch12/ssh_config sanwer 'echo signed by conch agent'"
  SSH_AUTH_SOCK=$OWN ssh -F "$CFG" sanwer 'echo signed by conch agent' 2>&1
  echo "# $OWNSOCK ssh-add -d lab/out/ch12/kavya_plain.pub"
  SSH_AUTH_SOCK=$OWN ssh-add -d "$O/kavya_plain.pub" 2>&1
  echo "# $OWNSOCK ssh-add -l"
  SSH_AUTH_SOCK=$OWN ssh-add -l 2>&1 || echo "(run.sh: exit $?)"
  echo "# $OWNSOCK ssh-add lab/out/ch12/kavya_locked   (run.sh types lab-passphrase)"
  SSH_AUTH_SOCK=$OWN askpass ssh-add "$O/kavya_locked" 2>&1
  echo "# $OWNSOCK cargo run -q --release -- exec --known-hosts lab/sshd/known_hosts -i lab/out/ch12/kavya_locked -p 2222 127.0.0.1 'echo conch, signed by conch agent'"
  SSH_AUTH_SOCK=$OWN "$CONCH" exec --known-hosts lab/sshd/known_hosts \
    -i "$O/kavya_locked" -p "$LAB" 127.0.0.1 'echo conch, signed by conch agent' 2>&1
  echo "# $OWNSOCK ssh-add -D"
  SSH_AUTH_SOCK=$OWN ssh-add -D 2>&1; } | scrub >"$R-own.txt"
sleep 0.3
kill "$CONCHAGENT" 2>/dev/null || true
wait_gone "$CONCHAGENT"
CONCHAGENT=
{ header "conch agent -a lab/out/ch12/conch-agent.sock --log   (its standard error)"
  scrub <"$O/conch-agent.log"; } >"$R-own-log.txt"
{ header "grep Accepted code/lab/sshd/sshd.log"
  since "$SSHD_LOG" "$N" | grep 'Accepted publickey'; } >"$R-own-sshd.txt"
grep -q '^signed by conch agent$' "$R-own.txt"
grep -q '^conch, signed by conch agent$' "$R-own.txt"
grep -q '^The agent has no identities.$' "$R-own.txt"
grep -q 'extension "session-bind@openssh.com"' "$R-own-log.txt"
grep -q -- '-> type 14 (SIGN_RESPONSE), 92 bytes' "$R-own-log.txt"
[ "$(grep -c 'Accepted publickey' "$R-own-sshd.txt")" = 2 ]

# 12.6: head office (conch-server, README step 7, in a second window)
# and Kavya's forwarded agent (the chapter's fourth prompt).
rm -rf "$O/office-agent"
"$CONCH" server --log --port "$PORT" --host-key "$O/office_host_ed25519" \
  --authorized-keys "$O/office_authorized_keys" \
  --agent-dir "$O/office-agent" 2>"$O/office.log" &
SERVER=$!
for _ in $(seq 1 50); do busy "$PORT" && break; sleep 0.1; done
OFFICE="SSH_AUTH_SOCK=lab/out/ch12/agent.sock ssh -F lab/out/ch12/ssh_config"
N=$(lines "$SSHD_LOG")
M=$(lines "$O/office.log")
{ header "$OFFICE -A office \"echo \\\$SSH_AUTH_SOCK; ssh -F \$PWD/lab/out/ch12/ssh_config sanwer head -3 \$PWD/$LEDGER\""
  SSH_AUTH_SOCK=$AGENT ssh -F "$CFG" -A office \
    "echo \$SSH_AUTH_SOCK; ssh -F $PWD/$CFG sanwer head -3 $PWD/$LEDGER" 2>&1; } |
  scrub >"$R-forward.txt"
sleep 0.5
{ header "head office's conch-server --log (lab/out/ch12/office.log), this session"
  since "$O/office.log" "$M"; } >"$R-forward-office.txt"
{ header "grep Accepted code/lab/sshd/sshd.log"
  since "$SSHD_LOG" "$N" | grep 'Accepted publickey'; } >"$R-forward-sshd.txt"
grep -q '^<code folder>/lab/out/ch12/office-agent/agent.1$' "$R-forward.txt"
grep -q '^1,Ramkali Choudhary' "$R-forward.txt"
grep -q '"auth-agent-req@openssh.com", want reply no' "$R-forward-office.txt"
grep -q '"auth-agent@openssh.com", the box.s channel 1' "$R-forward-office.txt"
grep -q 'office-agent/agent.1 is gone' "$R-forward-office.txt"
grep -q "Accepted publickey for <you> .* ED25519 $FP" "$R-forward-sshd.txt"

# 12.7: Dhruv at head office, while Kavya's session lasts (README step 8;
# the chapter's fifth prompt is his).
N=$(lines "$SSHD_LOG")
M=$(lines "$O/office.log")
DHRUV="SSH_AUTH_SOCK=lab/out/ch12/office-agent/agent.2"
{ header "Kavya: $OFFICE -f -A office 'sleep 8'; then Dhruv, at head office:"
  SSH_AUTH_SOCK=$AGENT ssh -F "$CFG" -f -A office 'sleep 8' 2>/dev/null
  sleep 1
  echo "# stat -f '%Sp %N' lab/out/ch12/office-agent/*"
  mode "$O"/office-agent/*
  echo "# $DHRUV ssh-add -l"
  SSH_AUTH_SOCK=$O/office-agent/agent.2 ssh-add -l 2>&1
  echo "# $DHRUV ssh -F lab/out/ch12/ssh_config sanwer head -3 \$PWD/$LEDGER"
  SSH_AUTH_SOCK=$O/office-agent/agent.2 ssh -F "$CFG" sanwer \
    "head -3 $PWD/$LEDGER" 2>&1
  for _ in $(seq 1 120); do [ -S "$O/office-agent/agent.2" ] || break; sleep 0.1; done
  echo "# (Kavya's sleep 8 has ended) ls lab/out/ch12/office-agent | wc -l; $DHRUV ssh-add -l"
  ls "$O/office-agent" | wc -l | tr -d ' '
  SSH_AUTH_SOCK=$O/office-agent/agent.2 ssh-add -l 2>&1 || echo "(run.sh: exit $?)"
} | scrub >"$R-dhruv.txt"
sleep 0.5
{ header "grep Accepted code/lab/sshd/sshd.log"
  since "$SSHD_LOG" "$N" | grep 'Accepted publickey'; } >"$R-dhruv-sshd.txt"
{ header "head office's conch-server --log, this session"
  since "$O/office.log" "$M"; } >"$R-dhruv-office.txt"
grep -q '^srw------- lab/out/ch12/office-agent/agent.2$' "$R-dhruv.txt"
grep -q "^256 $FP kavya@laptop (ED25519)$" "$R-dhruv.txt"
grep -q '^1,Ramkali Choudhary' "$R-dhruv.txt"
grep -q '^Error connecting to agent: No such file or directory$' "$R-dhruv.txt"
grep -q "Accepted publickey for <you> .* ED25519 $FP" "$R-dhruv-sshd.txt"

# 12.8: the jump host instead (README step 9): no agent on head office.
N=$(lines "$SSHD_LOG")
M=$(lines "$O/office.log")
{ header "$OFFICE -J office sanwer head -3 \$PWD/$LEDGER"
  SSH_AUTH_SOCK=$AGENT ssh -F "$CFG" -J office sanwer "head -3 $PWD/$LEDGER" 2>&1
  echo "# ls lab/out/ch12/office-agent | wc -l"
  ls "$O/office-agent" | wc -l | tr -d ' '; } | scrub >"$R-jump.txt"
sleep 0.5
{ header "head office's conch-server --log, this session (not the packets)"
  since "$O/office.log" "$M" | grep -v '^   Nikhil saw'; } >"$R-jump-office.txt"
{ header "grep Accepted code/lab/sshd/sshd.log"
  since "$SSHD_LOG" "$N" | grep 'Accepted publickey'; } >"$R-jump-sshd.txt"
grep -q '^1,Ramkali Choudhary' "$R-jump.txt"
grep -q 'direct-tcpip from 127.0.0.1:... to 127.0.0.1:2222' "$R-jump-office.txt"
if grep -q 'auth-agent' "$R-jump-office.txt"; then
  echo "$CH: the jump asked for agent forwarding" >&2
  exit 1
fi
grep -q "Accepted publickey for <you> .* ED25519 $FP" "$R-jump-sshd.txt"

kill "$SERVER" 2>/dev/null || true
wait_gone "$SERVER"
SERVER=
# No home folder, login name or host name in a results file.
for f in "$R"-*.txt; do
  if grep -q -e "$HOME" -e "$ME" -e "$HOST" "$f"; then
    echo "$CH: $f names the home folder, the login or the host" >&2
    exit 1
  fi
done
if busy "$PORT"; then echo "$CH: a party still listens on $PORT" >&2; exit 1; fi
echo "$CH: all runs match the book (results/raw/$CH-*.txt)"
