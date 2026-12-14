# Chapter 7: Many calls on one line (channels)

conch at tag `ch07` (version 0.7.0) adds `conch exec`: it logs in as
chapter 6's client does (without printing every packet, and without the
"none" question), then opens one channel per command (RFC 4254), asks the
box to "exec" the command, and passes bytes both ways: your standard input
out as CHANNEL_DATA, the command's standard output back to your standard
output, its standard error (CHANNEL_EXTENDED_DATA, type code 1) back to
your standard error. It exits with the command's exit-status.

    conch exec --known-hosts FILE -i KEYFILE [-p PORT] [-l USER] [-n]
               [-o OPTION]... [--log] [--host-key-alias NAME]
               [--window BYTES] [--slow MS] [--ignore-window]
               [--parallel] [USER@]HOST COMMAND...

- `-p`, `-l`, `-i`, `-n` and `-o` are spelled as in OpenSSH's `ssh`, so git
  can call conch: `-o` is accepted and ignored (git sends
  `-o SendEnv=GIT_PROTOCOL`). The user defaults to `$USER`.
- `--log` prints the login one line a packet, then every channel packet and
  what Nikhil saw of it, on standard error.
- `--window BYTES` is the window conch offers on each channel (default
  2,097,152, OpenSSH's own); `--slow MS` holds each WINDOW_ADJUST that long,
  as a slow reader would.
- `--parallel` runs each COMMAND argument in its own channel, all at once
  on one connection, and prints what each brought back.
- `--ignore-window` is Dhruv's idea (section 7.8): send standard input
  without looking at the box's window. OpenSSH hangs up.

New modules in `conch/src/`: `channel.rs` (the channel messages, numbers
90 to 100, and the two windows), `connect.rs` (chapters 1 to 6's login in
one call, quiet) and `exec.rs` (`conch exec`). `msg.rs` and `main.rs`
changed.

Files here:

- `byhand.py`: every number the chapter works by hand, in its order
  (`python3 code/ch07-channels/byhand.py --answers` adds the Your turn
  answers). Optional; Python's standard library only.
- `run.sh`: reruns every output the chapter quotes into
  `results/raw/ch07-*.txt` and checks them (from the `ssh-book` folder:
  `sh code/ch07-channels/run.sh`). The chapter does not ask you to run it.
  It starts and stops the lab sshd; it needs no lab VM and no network
  beyond 127.0.0.1.

What differs on your machine: `uname -a` prints your machine's name (the
book's results write it `<host>`), and the box's answer is as long as
your machine's name makes it; commands that name a file carry the path of
your copy of the book, so their sizes move with it (the book's results
write that folder `...`); OpenSSH's 628-byte GLOBAL_REQUEST carries the
lab sshd's three host keys, and its 180-byte DEBUG note the path of the
lab's authorized_keys file. Times and ports are your own.

The steps. Step 1 starts in the `ssh-book` folder and step 10 ends there; the others run in
the `code` folder. The lab sshd must be running (`sh
code/lab/lab-sshd.sh start`, from the `ssh-book` folder), and Kavya's key
from chapter 6 must be in the lab's authorized_keys (step 0).

```
# Step 0 (chapter 6, if you have not made Kavya's key yet)
ssh-keygen -t ed25519 -N '' -C kavya@head-office -f lab/sshd/kavya_ed25519
cat lab/sshd/kavya_ed25519.pub >>lab/sshd/authorized_keys
# Step 1 (7.4): uname -a on one channel, every packet printed
sh code/lab/lab-sshd.sh start
cd code
cargo run -q --release -- exec --log --known-hosts lab/sshd/known_hosts \
  -i lab/sshd/kavya_ed25519 -p 2222 127.0.0.1 uname -a </dev/null
# Step 2 (7.4): what the lab sshd wrote about it
grep -E 'Accepted publickey|channel_req|Starting session|Received disconnect' \
  lab/sshd/sshd.log | tail -n 5
# Step 3 (7.5): a ledger that is not there: standard error, exit-status 1
# (echo $? right after it prints conch's own exit code, 1)
cargo run -q --release -- exec --log --known-hosts lab/sshd/known_hosts \
  -i lab/sshd/kavya_ed25519 -p 2222 127.0.0.1 \
  cat "$PWD/ch01-what-nikhil-sees/sanwer/ledger-2026-12-13.csv" </dev/null
echo $?
# ...and the two outputs in two files
cargo run -q --release -- exec --known-hosts lab/sshd/known_hosts \
  -i lab/sshd/kavya_ed25519 -p 2222 127.0.0.1 \
  cat "$PWD/ch01-what-nikhil-sees/sanwer/ledger-2026-12-13.csv" \
  >out.txt 2>err.txt; echo "exit $?"; wc -c out.txt err.txt; cat err.txt
# ...and the same for the ledger that is there; cmp prints nothing when
# the two files are equal, so echo says same
cargo run -q --release -- exec --known-hosts lab/sshd/known_hosts \
  -i lab/sshd/kavya_ed25519 -p 2222 127.0.0.1 \
  cat "$PWD/ch01-what-nikhil-sees/sanwer/ledger-2026-12-14.csv" \
  >out.txt 2>err.txt; echo "exit $?"; wc -c out.txt err.txt
cmp out.txt ch01-what-nikhil-sees/sanwer/ledger-2026-12-14.csv && echo same
rm out.txt err.txt
# Step 4 (7.6): a window of 1,000 bytes and a slow reader
cargo run -q --release -- exec --log --window 1000 --slow 1000 \
  --known-hosts lab/sshd/known_hosts -i lab/sshd/kavya_ed25519 -p 2222 \
  127.0.0.1 cat "$PWD/ch01-what-nikhil-sees/sanwer/ledger-2026-12-14.csv" \
  </dev/null >/tmp/ledger.csv
cmp /tmp/ledger.csv ch01-what-nikhil-sees/sanwer/ledger-2026-12-14.csv && echo same
# Step 5 (7.7): three channels at once on one connection
L="$PWD/ch01-what-nikhil-sees/sanwer"
cargo run -q --release -- exec --log --parallel --window 1000 --slow 1000 \
  --known-hosts lab/sshd/known_hosts -i lab/sshd/kavya_ed25519 -p 2222 \
  127.0.0.1 "cat $L/ledger-2026-12-14.csv" "uname -sm" \
  "cat $L/ledger-2026-12-13.csv" </dev/null
# Step 6 (7.8): 4 MiB for a busy box, with the window, then Dhruv's way
head -c 4194304 /dev/zero >/tmp/update.bin
cargo run -q --release -- exec --log --known-hosts lab/sshd/known_hosts \
  -i lab/sshd/kavya_ed25519 -p 2222 127.0.0.1 'sleep 2; wc -c' </tmp/update.bin
cargo run -q --release -- exec --log --ignore-window \
  --known-hosts lab/sshd/known_hosts -i lab/sshd/kavya_ed25519 -p 2222 \
  127.0.0.1 'sleep 2; wc -c' </tmp/update.bin
echo $?
grep -E 'rcvd too much|peer ignored' lab/sshd/sshd.log | tail -n 8
# Step 7 (7.9): git through conch: a bare repository in the lab folder
# (lab/out/ch07/git, not in git), a clone, a commit, a push. From the
# code folder. GIT_CONFIG_GLOBAL=/dev/null keeps your own git settings out;
# the step's last line unsets the three variables it exports.
cargo build -q --release
export GIT_CONFIG_GLOBAL=/dev/null
G=$PWD/lab/out/ch07/git
mkdir -p "$G" && git init -q --bare -b main "$G/sanwer.git"
git init -q -b main "$G/seed"
cp ch01-what-nikhil-sees/sanwer/ledger-2026-12-14.csv "$G/seed/"
git -C "$G/seed" add . && git -C "$G/seed" -c user.name=Lakhan \
  -c user.email=lakhan@sanwer.example commit -q -m "ledger, 14 December"
git -C "$G/seed" push -q "$G/sanwer.git" main
export GIT_SSH_VARIANT=ssh GIT_SSH_COMMAND="$PWD/../target/release/conch exec --known-hosts $PWD/lab/sshd/known_hosts -i $PWD/lab/sshd/kavya_ed25519"
git clone "ssh://127.0.0.1:2222$G/sanwer.git" "$G/kavya"
cd "$G/kavya"
echo 'rates,2026-12-14,fat 3.5,34.20' >rates.csv
git add rates.csv
git -c user.name=Kavya -c user.email=kavya@head-office.example commit -m "evening rates"
git push origin main
git -C "$G/sanwer.git" log --format='%s'
cd -
# Your own git settings and SSH program back, for this terminal
unset GIT_CONFIG_GLOBAL GIT_SSH_VARIANT GIT_SSH_COMMAND
# GIT_TRACE=1 before git clone prints the command line git gave conch.
# Step 8 (7.9, optional, needs the internet): GitHub's KEXINIT. conch
# sends no key and no name; it reads the menus, does the key exchange and
# stops at the host key check (no known_hosts file given).
cargo run -q --release -- client --wait 0 github.com:22
# Step 9 (7.10): programs that need a terminal (stop each with Ctrl-C)
cargo run -q --release -- exec --known-hosts lab/sshd/known_hosts \
  -i lab/sshd/kavya_ed25519 -p 2222 127.0.0.1 vim </dev/null >vim.out 2>vim.err
wc -c vim.out vim.err; cat vim.err; head -c 60 vim.out | od -c | head -n 4
cargo run -q --release -- exec --known-hosts lab/sshd/known_hosts \
  -i lab/sshd/kavya_ed25519 -p 2222 127.0.0.1 top </dev/null | head -n 3
rm vim.out vim.err
# Step 10: stop the lab sshd (from the ssh-book folder)
cd .. && sh code/lab/lab-sshd.sh stop
```

If step 1 says `no key for [127.0.0.1]:2222`, the lab's known_hosts was
made for another port: stop and start the lab sshd. If it says `the box
said no to ...'s key (type 51)`, Kavya's public line is not in
`lab/sshd/authorized_keys` (step 0). If git says `ssh variant 'simple'
does not support setting port`, `GIT_SSH_VARIANT=ssh` is missing.
