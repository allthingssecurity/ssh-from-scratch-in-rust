# Chapter 16: What goes wrong, and the close

conch at tag `ch16` (version 1.0.0) adds strict key exchange, Nikhil's
Terrapin tamperer and a deadline for the login on the box's side:

- strict KEX (OpenSSH's 9.6 answer to Terrapin, CVE-2023-48795, written down
  as draft-ietf-sshm-strict-kex-03): conch's first KEXINIT ends its key
  exchange menu with `kex-strict-c` and `kex-strict-c-v00@openssh.com`
  (`kex-strict-s...` on conch-server's), 40 bytes more on the wire. When both
  first KEXINITs ask, any packet other than the key exchange's own before the
  first NEWKEYS ends the login, and each direction's sequence number starts
  again at 0 after every NEWKEYS. On in `conch exec`, `conch sftp` and `conch
  server` unless `--no-strict`; `conch exec --reset-alone` is Dhruv's way
  (section 16.6): no markers, and conch's own counts reset anyway.
- `conch terrapin LISTEN TARGET`: Nikhil's tamperer. It passes one connection
  on, adds one 16-byte IGNORE after the box's KEXINIT (`--toward L`: after
  Kavya's instead; `--no-ignore`: none) and drops the first `--drop N` sealed
  bytes the box sends after its NEWKEYS. It prints every packet it passes,
  adds or drops, and at the end the bytes each side sent and the other
  received.
- `conch server --login-grace SECONDS` (120 if left out; 0 for none): a
  caller who has not logged in by then is disconnected, by a thread that
  waits, not by a signal.

New modules in `conch/src/`: `strict.rs` (the markers, the agreement, the
reset, the reading of the key exchange's packets) and `terrapin.rs`.
`connect.rs` and `server.rs` use them; `server.rs` has the login deadline.

Files here:

- `byhand.py`: every number the chapter works by hand, in its order (`python3
  code/ch16-what-goes-wrong/byhand.py --answers` adds the Your turn answers).
  Optional; Python's standard library only.
- `quiet.py`: a caller who connects and says nothing (section 16.7).
- `run.sh`: reruns every output the chapter quotes into
  `results/raw/ch16-*.txt` and checks them (from the `ssh-book` folder: `sh
  code/ch16-what-goes-wrong/run.sh`). The chapter does not ask you to run it.

What differs on your machine: every random byte, so the bytes Nikhil drops
and the number in Dhruv's "Bad packet length" (new in every run); conch-server's
host key; the size of two sealed packets that carry a path (the lab sshd's
DEBUG note names its authorized_keys file); every time.

The steps run in the `code` folder. The lab sshd must be running (`sh
code/lab/lab-sshd.sh start`, from the `ssh-book` folder, as in chapter 1; on
a port other than 2222, type yours wherever a step says 2222). Kavya's key is
chapter 6's (README step 6 there makes it; it must be in
`lab/sshd/authorized_keys`). Nikhil's tamperer listens on 2231, the tap on
2230, conch-server on 2223; each serves one connection and stops, except
conch-server, which you stop with Ctrl-C. Start each in a window of its own
and the client last. The Mac's `ssh` uses `-F lab/sshd/ssh_config` and a
known_hosts file of this chapter's own, never `~/.ssh`.

```
# Step 1 (16.5): conch's tests for this chapter
cargo test --release -p conch -- --test-threads 1 strict terrapin

# Step 2 (16.1): the morning login with conch's KEXINIT as chapter 15 left
# it: no strict KEX
cargo run -q --release -- exec --log --no-strict \
  --known-hosts lab/sshd/known_hosts -i lab/sshd/kavya_ed25519 \
  -p 2222 127.0.0.1 uname -sm

# Step 3 (16.3): Nikhil's tamperer between the tap and the box (window 2),
# then the tap on Kavya's side (window 3). 348 is the size of the box's
# EXT_INFO in step 2's output (the <- #3 line) from the Mac's OpenSSH
# 10.5p1; with another OpenSSH as the box, use the size step 2 printed
# (284 from Ubuntu 26.04's 10.2p1)
cargo run -q --release -- terrapin 2231 2222 --drop 348
cargo run -q --release -- tap 2230 2231

# Step 4 (16.3): Kavya's login through both (window 1), and what the lab
# sshd wrote
cargo run -q --release -- exec --log --no-strict \
  --host-key-alias '[127.0.0.1]:2222' --known-hosts lab/sshd/known_hosts \
  -i lab/sshd/kavya_ed25519 -p 2230 127.0.0.1 uname -sm
grep -E 'Accepted publickey|error|fatal|Disconnect|Bad|Corrupt' lab/sshd/sshd.log | tail -n 2

# Step 5 (16.5): the same login with strict KEX, conch's default, and the
# lab sshd's verdict
cargo run -q --release -- exec --log --known-hosts lab/sshd/known_hosts \
  -i lab/sshd/kavya_ed25519 -p 2222 127.0.0.1 uname -sm
grep 'Accepted publickey' lab/sshd/sshd.log | tail -n 1

# Step 6 (16.5): the attack again, under strict KEX: the IGNORE toward Kavya
# (window 2, then window 1), then toward the box
cargo run -q --release -- terrapin 2231 2222 --drop 348
cargo run -q --release -- exec --log --host-key-alias '[127.0.0.1]:2222' \
  --known-hosts lab/sshd/known_hosts -i lab/sshd/kavya_ed25519 \
  -p 2231 127.0.0.1 uname -sm
cargo run -q --release -- terrapin 2231 2222 --toward L
cargo run -q --release -- exec --log --host-key-alias '[127.0.0.1]:2222' \
  --known-hosts lab/sshd/known_hosts -i lab/sshd/kavya_ed25519 \
  -p 2231 127.0.0.1 uname -sm
grep 'strict KEX' lab/sshd/sshd.log | tail -n 1

# Step 7 (16.6): Dhruv's way, conch's counts reset on its side alone
cargo run -q --release -- exec --log --reset-alone \
  --known-hosts lab/sshd/known_hosts -i lab/sshd/kavya_ed25519 \
  -p 2222 127.0.0.1 uname -sm
grep -E 'Bad packet|corrupt' lab/sshd/sshd.log | tail -n 2

# Step 8 (16.5): conch-server's files, conch-server (window 2), and the
# Mac's ssh against it (window 1)
mkdir -p lab/out/ch16
cargo run -q --release -- keygen -f lab/out/ch16/host_ed25519 -C sanwer-box
cat lab/sshd/client_ed25519.pub lab/sshd/kavya_ed25519.pub \
  >lab/out/ch16/authorized_keys
echo "[127.0.0.1]:2223 $(cut -d ' ' -f 1,2 lab/out/ch16/host_ed25519.pub)" \
  >lab/out/ch16/known_hosts
cargo run -q --release -- server --log --host-key lab/out/ch16/host_ed25519 \
  --authorized-keys lab/out/ch16/authorized_keys 2>server.log
ssh -vvv -F lab/sshd/ssh_config -o UserKnownHostsFile=lab/out/ch16/known_hosts \
  -p 2223 lab uname -sm 2>ssh-vvv.txt
grep -E 'KEX algorithms' ssh-vvv.txt | head -n 2
grep -E 'strict KEX|kex: algorithm|Authenticated to' ssh-vvv.txt | head -n 3
grep -E 'strict KEX|^  (->|<-) #' server.log | head -n 16

# Step 9 (16.5): conch-server still running in window 2; Nikhil's
# tamperer in front of it (window 3), and the Mac's ssh through it
cargo run -q --release -- terrapin 2231 2223
ssh -F lab/sshd/ssh_config -o UserKnownHostsFile=lab/out/ch16/known_hosts \
  -o HostKeyAlias='[127.0.0.1]:2223' -p 2231 lab uname -sm

# Step 10 (16.7): conch's signal handlers, all of them
grep -n '^extern "C" fn' conch/src/*.rs

# Step 11 (16.7): Ctrl-C in window 2. A caller who says nothing, against
# conch-server with no deadline, then with 2 seconds
cargo run -q --release -- server --login-grace 0 --calls 1 \
  --host-key lab/out/ch16/host_ed25519 \
  --authorized-keys lab/out/ch16/authorized_keys
python3 ch16-what-goes-wrong/quiet.py 2223 5
cargo run -q --release -- server --login-grace 2 --calls 1 \
  --host-key lab/out/ch16/host_ed25519 \
  --authorized-keys lab/out/ch16/authorized_keys
python3 ch16-what-goes-wrong/quiet.py 2223 5

# Step 12 (16.8): what conch is made of
cargo tree -p conch -e normal
grep -A 3 'name = "libc"' Cargo.lock
shasum -a 256 ~/.cargo/registry/cache/*/libc-0.2.191.crate
# on the Mac
otool -L ../target/release/conch
# on Linux, instead
ldd ../target/release/conch

# Step 13 (16.8): how long one login takes here, with conch and with ssh.
# It times the program that step 2's cargo run built, ../target/release/conch,
# not cargo run, whose own start-up would be in the time.
time ../target/release/conch exec --known-hosts lab/sshd/known_hosts \
  -i lab/sshd/kavya_ed25519 -p 2222 127.0.0.1 true
time ssh -F lab/sshd/ssh_config lab true

# Step 14 (16.11): tonight's ledger through the tap (window 2): conch's
# sftp, the hybrid key exchange, strict KEX; then what Nikhil kept
cargo run -q --release -- tap 2230 2222 --capture lab/out/ch16/night.cap
cargo run -q --release -- sftp --log --host-key-alias '[127.0.0.1]:2222' \
  --known-hosts lab/sshd/known_hosts -i lab/sshd/kavya_ed25519 -p 2230 \
  127.0.0.1 get "$PWD/ch01-what-nikhil-sees/sanwer/ledger-2026-12-14.csv" \
  lab/out/ch16/ledger-night.csv
cmp lab/out/ch16/ledger-night.csv ch01-what-nikhil-sees/sanwer/ledger-2026-12-14.csv && echo same
wc -c <lab/out/ch16/night.cap
grep -c -a Ramkali lab/out/ch16/night.cap
grep -c -a 387.63 lab/out/ch16/night.cap
grep -c -a Ramkali ch01-what-nikhil-sees/sanwer/ledger-2026-12-14.csv
grep -c -a 387.63 ch01-what-nikhil-sees/sanwer/ledger-2026-12-14.csv

# Step 15 (16.4): the attack on aes256-gcm@openssh.com, no strict KEX: the
# box's EXT_INFO is 356 bytes under GCM (window 2, then window 1); with
# another OpenSSH, step 2's command with -c aes256-gcm@openssh.com prints
# its size on the <- #3 line
cargo run -q --release -- terrapin 2231 2222 --drop 356
cargo run -q --release -- exec --log --no-strict -c aes256-gcm@openssh.com \
  --host-key-alias '[127.0.0.1]:2222' --known-hosts lab/sshd/known_hosts \
  -i lab/sshd/kavya_ed25519 -p 2231 127.0.0.1 uname -sm

# Step 16 (16.9): strict KEX and new keys every MiB: 3 MiB from the lab
# sshd with conch, then from conch-server (window 2) with the Mac's ssh
head -c 3145728 /dev/urandom >lab/out/ch16/big3.bin
cargo run -q --release -- exec --log --log-rekey -o RekeyLimit=1M \
  --known-hosts lab/sshd/known_hosts -i lab/sshd/kavya_ed25519 -p 2222 \
  127.0.0.1 cat "$PWD/lab/out/ch16/big3.bin" >lab/out/ch16/copy.bin
cmp lab/out/ch16/copy.bin lab/out/ch16/big3.bin && echo same
cargo run -q --release -- server --log --log-rekey -o RekeyLimit=1M \
  --host-key lab/out/ch16/host_ed25519 \
  --authorized-keys lab/out/ch16/authorized_keys 2>server.log
ssh -F lab/sshd/ssh_config -o UserKnownHostsFile=lab/out/ch16/known_hosts \
  -p 2223 lab cat "$PWD/lab/out/ch16/big3.bin" >lab/out/ch16/copy.bin
cmp lab/out/ch16/copy.bin lab/out/ch16/big3.bin && echo same
grep -E 'strict KEX|NEWKEYS|waited|in place' server.log

# Step 17: clean up, once the last copy compared equal (cmp prints
# nothing and the rm runs); then the logs steps 8 and 16 left in the code
# folder
cmp lab/out/ch16/copy.bin lab/out/ch16/big3.bin && rm lab/out/ch16/big3.bin lab/out/ch16/copy.bin
rm -f server.log ssh-vvv.txt
```
