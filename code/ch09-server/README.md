# Chapter 9: conch-server

conch at tag `ch09` (version 0.9.0) adds the box's side:

- `conch keygen -f FILE [-C COMMENT]`: an Ed25519 host key from 32 bytes of
  the operating system's random numbers (`/dev/urandom`), written as
  `ssh-keygen` writes one: FILE (the private key, mode 600) and FILE.pub.
  It never overwrites a file. `--weak-pid PID` is Dhruv's way: the 32 bytes
  come from a generator whose only input is a process id from 1 to 32,767.
- `conch keysearch FILE.pub [--save FILE]`: Nikhil's search. It makes the key
  for every process id from 1 to 32,767 and stops at the one that matches;
  `--save` writes the private key it found.
- `conch server --host-key FILE --authorized-keys FILE [--port 2223]`: the
  box. It listens on 127.0.0.1 only, runs as you and logs in only you: the
  key exchange's server half, publickey logins checked against the
  authorized_keys file, and session channels with `exec`, `shell`, `pty-req`
  and `window-change`. A shell runs your own login shell on a new
  pseudo-terminal. `--log` prints every packet on standard error, with what
  Nikhil saw; `--k-as-string` hashes K as a string (chapter 3's trap, on the
  box's side); `--calls N` stops after N connections.

New modules in `conch/src/`: `keygen.rs`, `authorized.rs`, `pty_session.rs`
(the account, openpty, fork, setsid, the controlling terminal and execve; with
`term_unix.rs` and `pty_unix.rs`, the only files with `unsafe` code) and
`server.rs`. `keyfile.rs` gained the writer (`encode`), `term_unix.rs` the
function that applies a client's terminal modes (`apply`), and `main.rs` the
three commands.

Files here:

- `byhand.py`: every number the chapter works by hand, in its order
  (`python3 code/ch09-server/byhand.py --answers` adds the Your turn
  answers). Optional; Python's standard library only.
- `keys/shell.keys`: the script `conch drive` follows for the recorded shell
  session (step 7).
- `run.sh`: reruns every output the chapter quotes into
  `results/raw/ch09-*.txt` and checks them (from the `ssh-book` folder:
  `sh code/ch09-server/run.sh`). The chapter does not ask you to run it.
  Every run makes a new host key (32 new bytes from `/dev/urandom`), so the
  fingerprints in a fresh run, and the count of failed logins in step 8,
  differ from the book's saved files.

What differs on your machine: the host key and its fingerprint (32 new bytes
from the operating system each time you make one), the fingerprint of the
lab's client key in the box's `Accepted publickey` line (made on your
machine in chapter 1), K and H (OpenSSH's ephemeral key is random), how many
of step 8's 20 logins fail (OpenSSH makes a new random throwaway key for
every login, so every K is new, and K's first byte decides: 128 or more
fails), the search's time in step 3 (it depends on the machine), the times
in the logs, the pty's name and the process numbers. The sizes of the three login requests depend
on the length of your login name. conch-server runs as you, so its log names
your login: run.sh writes it `<you>`.

The steps run in the `code` folder. Nothing here needs the lab sshd running,
but its folder must exist: `lab/sshd/client_ed25519` is the key the Mac's
`ssh` uses with `-F lab/sshd/ssh_config` (made by `sh code/lab/lab-sshd.sh
start`, from the `ssh-book` folder, in chapter 1). Kavya's key is chapter 6's
(README step 6 there makes it). conch-server listens on port 2223; start it
in a second terminal window and stop it with Ctrl-C when a step is done.

```
# Step 1 (9.3): the box's host key, and ssh-keygen reading it
mkdir -p lab/out/ch09
cargo run -q --release -- keygen -f lab/out/ch09/host_ed25519 -C sanwer-box
ssh-keygen -lf lab/out/ch09/host_ed25519.pub
ssh-keygen -y -f lab/out/ch09/host_ed25519
# Step 2 (9.3, 9.6): who may log in, and the Mac's ssh's record of the box
# (steps 4 to 9 need these two files)
cat lab/sshd/client_ed25519.pub lab/sshd/kavya_ed25519.pub \
  >lab/out/ch09/authorized_keys
echo "[127.0.0.1]:2223 $(cut -d ' ' -f 1,2 lab/out/ch09/host_ed25519.pub)" \
  >lab/out/ch09/known_hosts
# Step 3 (9.4): Dhruv's key from process id 23517, and Nikhil's search
cargo run -q --release -- keygen -f lab/out/ch09/dhruv_host --weak-pid 23517 \
  -C sanwer-box
cargo run -q --release -- keysearch lab/out/ch09/dhruv_host.pub \
  --save lab/out/ch09/found
ssh-keygen -y -f lab/out/ch09/found
# Step 4 (9.4): Nikhil answers as the box. In window 2:
cargo run -q --release -- server --host-key lab/out/ch09/found \
  --authorized-keys lab/out/ch09/authorized_keys
# and in window 1, Kavya's laptop, which has Dhruv's key on record:
echo "[127.0.0.1]:2223 $(cut -d ' ' -f 1,2 lab/out/ch09/dhruv_host.pub)" \
  >lab/out/ch09/known_hosts_dhruv
ssh -v -F lab/sshd/ssh_config -o UserKnownHostsFile=lab/out/ch09/known_hosts_dhruv \
  -p 2223 lab uname -sm 2>&1 | grep -E 'Server host key|is known|Authenticated|^Darwin|^Linux'
# Step 5 (9.6): the box, with its own key. In window 2 (Ctrl-C the box that
# is running there first: step 4's, or step 8's):
cargo run -q --release -- server --log --host-key lab/out/ch09/host_ed25519 \
  --authorized-keys lab/out/ch09/authorized_keys 2>server.log
# Step 6 (9.6, 9.7): the Mac's ssh runs one command; then read both logs
ssh -v -F lab/sshd/ssh_config -o UserKnownHostsFile=lab/out/ch09/known_hosts \
  -p 2223 lab uname -sm 2>ssh-v.txt
grep -E 'remote software|kex: |Server host key|is known|WARNING|Authenticated|Exit status' ssh-v.txt
cat server.log
# Step 7 (9.8): a shell, played by conch drive (no keyboard needed)
cargo build -q --release
cargo run -q --release -- drive --size 64x12 \
  --keys ch09-server/keys/shell.keys --stderr ssh-tt.txt -- \
  ssh -tt -F lab/sshd/ssh_config -o UserKnownHostsFile=lab/out/ch09/known_hosts \
  -p 2223 lab
# Step 8 (9.5): K as a string. In window 2 (Ctrl-C the server first):
cargo run -q --release -- server --log --k-as-string \
  --host-key lab/out/ch09/host_ed25519 \
  --authorized-keys lab/out/ch09/authorized_keys 2>kstring.log
# and in window 1, 20 logins, one line each: ok, or the first line of
# ssh's complaint (its warnings and errors go to k.err)
for i in $(seq 1 20); do
  if ssh -F lab/sshd/ssh_config -o UserKnownHostsFile=lab/out/ch09/known_hosts \
    -p 2223 lab true </dev/null 2>k.err; then echo "login $i: ok"
  else echo "login $i: $(head -n 1 k.err)"; fi
done
grep 'K, first byte' kstring.log
# Step 9 (9.9): conch's client and conch's server, the box from step 5 (if
# step 8's box is running in window 2, Ctrl-C it and start step 5's again)
cargo run -q --release -- exec --log --known-hosts lab/out/ch09/known_hosts \
  -i lab/sshd/kavya_ed25519 -p 2223 127.0.0.1 \
  cat $PWD/ch01-what-nikhil-sees/sanwer/ledger-2026-12-14.csv \
  >ledger.csv 2>conch.log
cmp ledger.csv ch01-what-nikhil-sees/sanwer/ledger-2026-12-14.csv && echo same
```

`conch keygen` refuses to overwrite a key: to make a new one, delete both files
first (`rm lab/out/ch09/host_ed25519 lab/out/ch09/host_ed25519.pub`) and redo
step 2's `known_hosts` line, or the Mac's `ssh` refuses the new key, as it
should.
