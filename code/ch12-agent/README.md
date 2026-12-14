# Chapter 12: The keyring (ssh-agent)

conch at tag `ch12` (version 0.12.0) adds the agent protocol (RFC 9987, May
2026), in `conch/src/agent.rs`:

- `conch exec` and `conch sftp`: when `-i` names a key file locked with a
  passphrase, conch reads the public key from the file (it is outside the
  locked part), and asks the agent named by `SSH_AUTH_SOCK` to sign the
  login: REQUEST_IDENTITIES, then SIGN_REQUEST (`connect.rs`).
- `conch agent -a SOCKET [--log]`: a small agent of its own, on a Unix
  socket (mode 600). It holds Ed25519 keys in memory only; it answers
  REQUEST_IDENTITIES, SIGN_REQUEST, ADD_IDENTITY, REMOVE_IDENTITY and
  REMOVE_ALL_IDENTITIES, and FAILURE to everything else (locking,
  constraints, extensions). OpenSSH's `ssh-add` and `ssh` use it.
- `conch server --agent-dir DIR`: agent forwarding. A session's
  "auth-agent-req@openssh.com" makes a socket `DIR/agent.N` (mode 600),
  named in the session's `SSH_AUTH_SOCK`; each call to it becomes an
  "auth-agent@openssh.com" channel to the client. The socket goes when the
  session ends. Without `--agent-dir`, conch-server says no.

Files here:

- `byhand.py`: every number the chapter works by hand, in its order
  (`python3 code/ch12-agent/byhand.py --answers` adds the Your turn
  answers). Optional; Python's standard library only.
- `keyring.sh`: step 3's lab files (its first lines list them).
- `run.sh`: reruns every output the chapter quotes into
  `results/raw/ch12-*.txt` and checks them (from the `ssh-book` folder:
  `sh code/ch12-agent/run.sh`). It types the lab passphrase through
  `SSH_ASKPASS`, where you type it at the prompt. The chapter does not ask
  you to run it.

Nothing here touches `~/.ssh`, the agent your own logins use, or the macOS
keychain: the chapter's agents are new ones on sockets inside
`lab/out/ch12/`, and `SSH_AUTH_SOCK` is set in front of each command that
needs it, never exported. Every party runs on this Mac: the lab sshd (port
2222) plays Lakhan's box at Sanwer, conch-server (port 2240) head office's
machine.

What differs on your machine: the keys and their fingerprints (made fresh
by steps 1 to 3), the times, the ports the system picks (written `...`),
and the sizes of messages that carry your login name (211 + n bytes for a
SIGN_REQUEST, n the letters of your login). The other sizes do not.

The steps run in the `code` folder, with the lab sshd running (`sh
lab/lab-sshd.sh start`). Windows: 1 for the lab agent, 2 for conch's agent
and then head office, 3 for everything else. If your lab sshd runs on
another port (started once with `LAB_SSHD_PORT=...`, which the lab
remembers in `lab/sshd/port`), type it for every 2222 below; step 3 reads
the remembered port and writes it into `ssh_config` by itself. Head
office's 2240 moves with `PORT_AGENT_TEST` in front of step 3 and run.sh.

```
# Step 1 (12.1): Kavya's key, locked with the lab passphrase (it protects
# nothing but the lab), and the wall: no agent, so conch refuses it. The
# Mac sets SSH_AUTH_SOCK in every terminal, for its own agent; the empty
# value in front keeps conch away from that agent.
mkdir -p lab/out/ch12
ssh-keygen -t ed25519 -N lab-passphrase -C kavya@laptop -f lab/out/ch12/kavya_locked
SSH_AUTH_SOCK= cargo run -q --release -- exec --known-hosts lab/sshd/known_hosts \
  -i lab/out/ch12/kavya_locked -p 2222 127.0.0.1 "head -3 $PWD/ch01-what-nikhil-sees/sanwer/ledger-2026-12-14.csv"

# Step 2 (12.5): a second key, with no passphrase, for conch's agent.
ssh-keygen -t ed25519 -N '' -C kavya@conch-agent -f lab/out/ch12/kavya_plain

# Step 3 (12.4, 12.6): the lab files: both public keys in the lab sshd's
# authorized_keys; head office's host key, its authorized_keys and
# known_hosts; lab/out/ch12/ssh_config, with the names office and sanwer.
sh ch12-agent/keyring.sh setup

# Step 4 (12.2), window 1: the lab's own ssh-agent, in the foreground.
# Ctrl-C stops it and removes its socket. Then, in window 3, add the key
# (it asks for the passphrase: lab-passphrase), list it, and look at the
# socket (on Linux the stat line is stat -c '%A %n' lab/out/ch12/agent.sock).
ssh-agent -D -a lab/out/ch12/agent.sock
SSH_AUTH_SOCK=lab/out/ch12/agent.sock ssh-add lab/out/ch12/kavya_locked
SSH_AUTH_SOCK=lab/out/ch12/agent.sock ssh-add -l
stat -f '%Sp %N' lab/out/ch12/agent.sock

# Step 5 (12.4): conch asks the agent to sign; the log goes to agent.log
# (the grep shows its agent lines), and the lab sshd's verdict is in its log.
SSH_AUTH_SOCK=lab/out/ch12/agent.sock cargo run -q --release -- exec --log \
  --known-hosts lab/sshd/known_hosts -i lab/out/ch12/kavya_locked \
  -p 2222 127.0.0.1 "head -3 $PWD/ch01-what-nikhil-sees/sanwer/ledger-2026-12-14.csv" 2>agent.log
grep -A9 SERVICE_ACCEPT agent.log
grep 'Accepted publickey' lab/sshd/sshd.log | tail -1

# Step 6 (12.5), window 2: conch's own agent. Then, in window 3, OpenSSH's
# ssh-add and ssh use it, one command at a time. The first ssh-add -l finds
# it empty and exits with 1 (echo $? shows it). Ctrl-C in window 2 stops it.
cargo run -q --release -- agent -a lab/out/ch12/conch-agent.sock --log
SSH_AUTH_SOCK=lab/out/ch12/conch-agent.sock ssh-add -l
SSH_AUTH_SOCK=lab/out/ch12/conch-agent.sock ssh-add lab/out/ch12/kavya_plain
SSH_AUTH_SOCK=lab/out/ch12/conch-agent.sock ssh-add -l
SSH_AUTH_SOCK=lab/out/ch12/conch-agent.sock ssh -F lab/out/ch12/ssh_config sanwer 'echo signed by conch agent'
SSH_AUTH_SOCK=lab/out/ch12/conch-agent.sock ssh-add -d lab/out/ch12/kavya_plain.pub
SSH_AUTH_SOCK=lab/out/ch12/conch-agent.sock ssh-add -l
# and conch to conch: the locked key (ssh-add asks for the passphrase)
SSH_AUTH_SOCK=lab/out/ch12/conch-agent.sock ssh-add lab/out/ch12/kavya_locked
SSH_AUTH_SOCK=lab/out/ch12/conch-agent.sock cargo run -q --release -- exec \
  --known-hosts lab/sshd/known_hosts -i lab/out/ch12/kavya_locked -p 2222 127.0.0.1 'echo conch, signed by conch agent'
SSH_AUTH_SOCK=lab/out/ch12/conch-agent.sock ssh-add -D

# Step 7 (12.6), window 2 (after stopping conch's agent): head office's
# machine, conch-server on 2240, forwarding agents into office-agent/.
# Then, in window 3, Kavya logs in with -A, and from head office to Sanwer,
# and the grep picks the forwarding out of head office's log, each line
# with the "Nikhil saw" line after it (-A1; -- between the groups).
cargo run -q --release -- server --log --port 2240 \
  --host-key lab/out/ch12/office_host_ed25519 \
  --authorized-keys lab/out/ch12/office_authorized_keys \
  --agent-dir lab/out/ch12/office-agent 2>lab/out/ch12/office.log
SSH_AUTH_SOCK=lab/out/ch12/agent.sock ssh -F lab/out/ch12/ssh_config -A office \
  "echo \$SSH_AUTH_SOCK; ssh -F $PWD/lab/out/ch12/ssh_config sanwer head -3 $PWD/ch01-what-nikhil-sees/sanwer/ledger-2026-12-14.csv"
grep -A1 -E '^conch-server|auth-agent|channel 1, ' lab/out/ch12/office.log

# Step 8 (12.7), window 3: Kavya keeps a session open for 60 s (-f puts ssh
# in the background once it has logged in); Dhruv, at head office, uses the
# socket while it lasts (the commands up to the grep, within the 60 s).
# agent.2: the number counts forwarded sessions since conch-server started
# (yours may differ: use the one the stat line shows).
SSH_AUTH_SOCK=lab/out/ch12/agent.sock ssh -F lab/out/ch12/ssh_config -f -A office 'sleep 60'
stat -f '%Sp %N' lab/out/ch12/office-agent/*
SSH_AUTH_SOCK=lab/out/ch12/office-agent/agent.2 ssh-add -l
SSH_AUTH_SOCK=lab/out/ch12/office-agent/agent.2 ssh -F lab/out/ch12/ssh_config sanwer \
  head -3 $PWD/ch01-what-nikhil-sees/sanwer/ledger-2026-12-14.csv
grep 'Accepted publickey' lab/sshd/sshd.log | tail -1
# after the 60 s:
ls lab/out/ch12/office-agent | wc -l
SSH_AUTH_SOCK=lab/out/ch12/office-agent/agent.2 ssh-add -l

# Step 9 (12.8): the jump host instead: both logins from Kavya's laptop,
# no agent on head office. n holds how many lines office.log had before
# the jump (a number, not a command), so the two greps read only the
# jump's lines: the count of auth-agent lines (0), and the direct-tcpip.
n=$(wc -l < lab/out/ch12/office.log)
SSH_AUTH_SOCK=lab/out/ch12/agent.sock ssh -F lab/out/ch12/ssh_config -J office sanwer \
  head -3 $PWD/ch01-what-nikhil-sees/sanwer/ledger-2026-12-14.csv
tail -n +$((n + 1)) lab/out/ch12/office.log | grep -c 'auth-agent'
tail -n +$((n + 1)) lab/out/ch12/office.log | grep 'direct-tcpip from'

# At the end: Ctrl-C in windows 1 and 2; rm agent.log; sh lab/lab-sshd.sh stop.
```

If something goes wrong:

| What you see | Why, and what to do |
|---|---|
| `Could not open a connection to your authentication agent.` | `SSH_AUTH_SOCK=...` is missing in front of the command, or the agent in window 1 has stopped. |
| `Error connecting to agent: No such file or directory` in step 8 | Kavya's session has ended and its socket with it (the point of step 8), or the number is not yours: look at the `stat` line. |
| `the agent at SSH_AUTH_SOCK holds 0 key(s), not SHA256:...` | The key is not added yet: step 4's `ssh-add`. |
| `lab/out/ch12/agent.sock: Address already in use` | An agent from an earlier try still runs: stop it (Ctrl-C in its window), or `rm lab/out/ch12/agent.sock` if nothing runs. |
| `127.0.0.1:2240: Address already in use` | Another conch-server still runs: Ctrl-C in its window. |
