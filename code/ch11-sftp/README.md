# Chapter 11: The nightly ledger (SFTP)

conch at tag `ch11` (version 0.11.0) adds SFTP, version 3
(draft-ietf-secsh-filexfer-02), on both sides:

- `conch sftp --known-hosts FILE -i KEYFILE [-p PORT] [-l USER] HOST JOB`:
  logs in as `conch exec` does, opens one session channel, asks for the
  "sftp" subsystem and does one job: `ls DIR`, `stat PATH`, `realpath PATH`,
  `get REMOTE LOCAL` or `put LOCAL REMOTE`. `--requests N` (64) is how many
  READs or WRITEs may be in flight, `--chunk BYTES` (32768) how big each one
  is; `--trace` prints every SFTP packet, `--log` every sealed one.
  `--stop-after BYTES` drops the connection after that many bytes of a get
  (the dropped line of section 11.8) and `--resume` carries a get on from the
  end of the local file. A get keeps the box's mode and modification time.
- `conch sftp-server --root DIR [--log FILE]`: the box's side, on standard
  input and output. It serves DIR as `/`, refuses `..` above it and links
  that lead out of it, and answers OPEN, CLOSE, READ, WRITE, STAT, LSTAT,
  FSTAT, SETSTAT, FSETSTAT, OPENDIR, READDIR, REALPATH, REMOVE, MKDIR, RMDIR
  and RENAME (READLINK, SYMLINK and extensions: OP_UNSUPPORTED).
- `conch server ... --sftp DIR [--sftp-log FILE]`: conch-server starts
  `conch sftp-server --root DIR` when a client asks for the "sftp"
  subsystem. Without `--sftp` it says no.
- `conch lag LISTEN_PORT TARGET_PORT MS [--calls N]`: a relay on 127.0.0.1
  that holds every byte MS milliseconds each way. Delay only: no loss, no
  speed limit.

New modules in `conch/src/`: `sftp.rs` (the packets, ATTRS, STATUS),
`sftp_client.rs`, `sftp_server.rs` and `lag.rs`. `wire.rs` gained the
uint64, `server.rs` the "subsystem" request (and `piped`, chapter 9's way of
running a command without a terminal, as a function of its own), and
`main.rs` the three commands and the two server flags.

Files here:

- `byhand.py`: every number the chapter works by hand, in its order
  (`python3 code/ch11-sftp/byhand.py --answers` adds the Your turn
  answers). Optional; Python's standard library only.
- `run.sh`: reruns every output the chapter quotes into
  `results/raw/ch11-*.txt` and checks them (from the `ssh-book` folder:
  `sh code/ch11-sftp/run.sh`). The chapter does not ask you to run it. It
  makes the two big files itself and deletes them again.

What differs on your machine: conch-server's host key (new each time you
make one), every time and every speed (they depend on the machine and on
what else it is doing), the ledger's time in step 1 (when your checkout
wrote the file), the OPEN's size in step 1 (the ledger's full path is in
it) and both of step 1's totals (the lab sshd's DEBUG message names the
path of its authorized_keys), the owner and group numbers in listings, and the time on `by-cat.csv`
in step 6. Your login appears in conch-server's log; run.sh writes it
`<you>`.

The steps run in the `code` folder. The lab sshd must be running for steps 1,
8 and 9 (`sh code/lab/lab-sshd.sh start`, from the `ssh-book` folder, as in
chapter 1; on a port other than 2222, type yours wherever a step says
2222); its `/usr/libexec/sftp-server` (or wherever your OpenSSH keeps it)
answers there. Kavya's key is chapter 6's (README step 6 there makes it;
it must be in `lab/sshd/authorized_keys`). conch-server listens on port 2223:
start it in a second terminal window (step 2) and stop it with Ctrl-C when
you are done. The Mac's `sftp` and `scp` use `-F lab/sshd/ssh_config` and a
known_hosts file of this chapter's own, never `~/.ssh`.

```
# Step 1 (11.3): one ledger from OpenSSH's sftp-server, packet by packet
mkdir -p lab/out/ch11/head-office
cargo run -q --release -- sftp --trace --log --known-hosts lab/sshd/known_hosts \
  -i lab/sshd/kavya_ed25519 -p 2222 127.0.0.1 \
  get $PWD/ch01-what-nikhil-sees/sanwer/ledger-2026-12-14.csv \
  lab/out/ch11/head-office/ledger-2026-12-14.csv
cmp lab/out/ch11/head-office/ledger-2026-12-14.csv \
  ch01-what-nikhil-sees/sanwer/ledger-2026-12-14.csv && echo same

# Step 2 (11.5): the box's folder, its host key, who may log in; then the box
mkdir -p lab/out/ch11/sanwer
cp ch01-what-nikhil-sees/sanwer/ledger-2026-12-14.csv lab/out/ch11/sanwer/
chmod 600 lab/out/ch11/sanwer/ledger-2026-12-14.csv
TZ=Asia/Kolkata touch -t 202612140610 lab/out/ch11/sanwer/ledger-2026-12-14.csv
cargo run -q --release -- keygen -f lab/out/ch11/host_ed25519 -C sanwer-box
cat lab/sshd/client_ed25519.pub lab/sshd/kavya_ed25519.pub \
  >lab/out/ch11/authorized_keys
echo "[127.0.0.1]:2223 $(cut -d ' ' -f 1,2 lab/out/ch11/host_ed25519.pub)" \
  >lab/out/ch11/known_hosts
# in window 2 (leave it running for steps 3 to 7):
cargo run -q --release -- server --log --host-key lab/out/ch11/host_ed25519 \
  --authorized-keys lab/out/ch11/authorized_keys --sftp lab/out/ch11/sanwer \
  --sftp-log lab/out/ch11/sftp-server.log 2>server.log

# Step 3 (11.5, 11.9): the Mac's own sftp against conch-server
printf 'ls -l\nget ledger-2026-12-14.csv lab/out/ch11/head-office/mac.csv\nget ../../etc/passwd lab/out/ch11/passwd\nbye\n' \
  >lab/out/ch11/batch
sftp -b lab/out/ch11/batch -F lab/sshd/ssh_config \
  -o UserKnownHostsFile=lab/out/ch11/known_hosts -P 2223 lab
ls lab/out/ch11/passwd
cat lab/out/ch11/sftp-server.log
grep -E 'subsystem|Starting session' server.log

# Step 4 (11.5): scp over SFTP, then scp -O, the old protocol (a command)
printf 'date,litre_rate_cow,litre_rate_buffalo\n2026-12-15,38.50,52.00\n' \
  >lab/out/ch11/rates-2026-12-15.csv
scp -v -F lab/sshd/ssh_config -o UserKnownHostsFile=lab/out/ch11/known_hosts \
  -P 2223 lab/out/ch11/rates-2026-12-15.csv lab:rates-2026-12-15.csv \
  2>&1 | grep -E 'Sending subsystem|Exit status'
scp -O -v -F lab/sshd/ssh_config -o UserKnownHostsFile=lab/out/ch11/known_hosts \
  -P 2223 lab/out/ch11/rates-2026-12-15.csv lab:$PWD/lab/out/ch11/legacy.csv \
  2>&1 | grep -E 'Sending command|Exit status'
ls lab/out/ch11/sanwer lab/out/ch11/legacy.csv
rm lab/out/ch11/legacy.csv lab/out/ch11/sanwer/rates-2026-12-15.csv

# Step 5 (11.6): the nightly copy, each way, and the checksums.
# box is a shell function, a short name for a long command: `box get A B`
# runs conch's sftp with the login options and the host, then `get A B`
# ("$@" is whatever words follow box). It works in zsh, the Mac's own
# shell, and in bash. conch's own options go before the host, so the two
# lines in step 6 that add one are written out in full.
box() {
  cargo run -q --release -- sftp --known-hosts lab/out/ch11/known_hosts \
    -i lab/sshd/kavya_ed25519 -p 2223 127.0.0.1 "$@"
}
yes 'Sanwer,2026-12-14,Ramkali Choudhary,7.3,5.9,387.63' | head -c 67108864 \
  >lab/out/ch11/year.csv
box get ledger-2026-12-14.csv lab/out/ch11/head-office/ledger-2026-12-14.csv
# its mode, size and time, the time in Indore: -rw-------, 1832, 14 Dec 06:10
TZ=Asia/Kolkata ls -l lab/out/ch11/head-office/ledger-2026-12-14.csv
box put lab/out/ch11/head-office/ledger-2026-12-14.csv ledger-2026-12-14.checked.csv
# the local year.csv goes only once the box has it (&&: only if the put worked)
box put lab/out/ch11/year.csv year.csv && rm lab/out/ch11/year.csv
box get year.csv lab/out/ch11/head-office/year.csv
shasum -a 256 lab/out/ch11/head-office/* lab/out/ch11/sanwer/*
shasum -a 256 ch01-what-nikhil-sees/sanwer/ledger-2026-12-14.csv
# and the box's copy goes only once head office has it
cmp lab/out/ch11/head-office/year.csv lab/out/ch11/sanwer/year.csv &&
  rm lab/out/ch11/sanwer/year.csv

# Step 6 (11.8): Dhruv's cat over exec, and what SFTP does instead.
# box_exec is the same kind of function for conch exec.
box_exec() {
  cargo run -q --release -- exec --known-hosts lab/out/ch11/known_hosts \
    -i lab/sshd/kavya_ed25519 -p 2223 127.0.0.1 "$@"
}
box_exec cat $PWD/lab/out/ch11/sanwer/ledger-2026-12-15.csv \
  >lab/out/ch11/head-office/ledger-2026-12-14.csv </dev/null; echo "exit $?"
wc -c lab/out/ch11/head-office/ledger-2026-12-14.csv
cp -p lab/out/ch11/sanwer/ledger-2026-12-14.csv lab/out/ch11/head-office/
box get ledger-2026-12-15.csv lab/out/ch11/head-office/ledger-2026-12-14.csv; echo "exit $?"
shasum -a 256 lab/out/ch11/head-office/ledger-2026-12-14.csv
# step 5 deleted the box's year.csv: head office's copy goes into its folder
mv lab/out/ch11/head-office/year.csv lab/out/ch11/sanwer/year.csv
cargo run -q --release -- sftp --known-hosts lab/out/ch11/known_hosts \
  -i lab/sshd/kavya_ed25519 -p 2223 --stop-after 33554432 127.0.0.1 \
  get year.csv lab/out/ch11/head-office/year.back.csv; echo "exit $?"
wc -c lab/out/ch11/head-office/year.back.csv
cargo run -q --release -- sftp --known-hosts lab/out/ch11/known_hosts \
  -i lab/sshd/kavya_ed25519 -p 2223 --resume 127.0.0.1 \
  get year.csv lab/out/ch11/head-office/year.back.csv
shasum -a 256 lab/out/ch11/sanwer/year.csv lab/out/ch11/head-office/year.back.csv
cmp lab/out/ch11/sanwer/year.csv lab/out/ch11/head-office/year.back.csv &&
  rm lab/out/ch11/sanwer/year.csv lab/out/ch11/head-office/year.back.csv
box_exec "cat >$PWD/lab/out/ch11/sanwer/by-cat.csv" \
  <lab/out/ch11/head-office/ledger-2026-12-14.csv
box ls /
rm lab/out/ch11/sanwer/by-cat.csv

# Step 7 (11.9): out of the folder, by .. and by a link (box is step 5's
# function; in a new terminal window, type its three lines again)
box get ../../etc/passwd lab/out/ch11/passwd; echo "exit $?"
ln -s /etc lab/out/ch11/sanwer/etc-link
box get etc-link/passwd lab/out/ch11/passwd; echo "exit $?"
ls lab/out/ch11/passwd
grep -E 'passwd|outside' lab/out/ch11/sftp-server.log
rm lab/out/ch11/sanwer/etc-link
# Ctrl-C conch-server in window 2 now.

# Step 8 (11.7): how fast, from the lab sshd; 64 MiB, timed with the shell's
# time. Repeat each line a few times: the first is often slower.
# Step 5 deleted the 64 MiB file; the same yes line makes it again.
yes 'Sanwer,2026-12-14,Ramkali Choudhary,7.3,5.9,387.63' | head -c 67108864 \
  >lab/out/ch11/year.csv
printf 'get %s lab/out/ch11/year.down\n' $PWD/lab/out/ch11/year.csv \
  >lab/out/ch11/speed.batch
for n in 1 16 64; do
  time cargo run -q --release -- sftp --requests $n \
    --known-hosts lab/sshd/known_hosts -i lab/sshd/kavya_ed25519 -p 2222 \
    127.0.0.1 get $PWD/lab/out/ch11/year.csv lab/out/ch11/year.down
  time sftp -q -B 32768 -R $n -b lab/out/ch11/speed.batch \
    -F lab/sshd/ssh_config lab
done
cmp lab/out/ch11/year.csv lab/out/ch11/year.down && echo same
rm lab/out/ch11/year.down

# Step 9 (11.7): the same through conch lag, 20 ms each way, 4 MiB.
# In window 2:
cargo run -q --release -- lag 2232 2222 20
# and in window 1, the first 4 MiB of the year file, then the copies:
head -c 4194304 lab/out/ch11/year.csv >lab/out/ch11/month.csv
rm lab/out/ch11/year.csv
printf 'get %s lab/out/ch11/month.down\n' $PWD/lab/out/ch11/month.csv \
  >lab/out/ch11/lag.batch
for n in 1 16 64; do
  time cargo run -q --release -- sftp --requests $n \
    --host-key-alias '[127.0.0.1]:2222' --known-hosts lab/sshd/known_hosts \
    -i lab/sshd/kavya_ed25519 -p 2232 127.0.0.1 \
    get $PWD/lab/out/ch11/month.csv lab/out/ch11/month.down
  time sftp -q -B 32768 -R $n -o HostKeyAlias='[127.0.0.1]:2222' -P 2232 \
    -b lab/out/ch11/lag.batch -F lab/sshd/ssh_config lab
done
rm lab/out/ch11/month.csv lab/out/ch11/month.down
# Ctrl-C conch lag in window 2.
```

Disk: step 5 has at most two copies of the 64 MiB file at once (about 134
MB), and every step deletes its big files at the end. `cargo run` builds
conch the first time; the times in steps 8 and 9 include the login, not the
build, once it has been built.
