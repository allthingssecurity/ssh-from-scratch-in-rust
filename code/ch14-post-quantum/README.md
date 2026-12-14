# Chapter 14: A lock for 2040 (post-quantum key exchange)

conch at tag `ch14` (version 0.14.0) adds the hybrid key exchange
`mlkem768x25519-sha256` (RFC 10042, August 2026), on both sides, and puts it
first on conch's menu, ahead of `curve25519-sha256`:

- the client's share is ML-KEM-768's public key (1,184 bytes) and an X25519
  public key (32): 1,216 bytes in a 1,232-byte packet; the server's is an
  ML-KEM ciphertext (1,088) and its X25519 key (32): 1,120 bytes in a
  1,280-byte packet. Both sides join the two secrets with SHA-256 and hash
  the result into H as a string (RFC 10042 section 2.5), not as an mpint.
- `conch client`, `conch exec` and `conch server`: `--kex NAME` offers only
  that key exchange. `--k-as-mpint` hashes the hybrid's K as an mpint
  (Dhruv's way, section 14.7); `--k-as-string` does the same to
  curve25519-sha256's K (chapter 3's trap). With `--log`, the client prints
  both shares and both secrets.
- `conch kex-time [N]`: the arithmetic of each key exchange, timed N times
  (201 if N is left out), with no network.

New module in `conch/src/`: `pqkex.rs` (the two shares, the two secrets, K,
the reply). It calls ML-KEM from `vendor/bedrock`, copied unchanged
(vendor/NOTE.md), now a dependency of conch. `kexinit.rs` has the new menu
(conch's KEXINIT payload grows from 167 to 189 bytes) and `kex_only`;
`kex.rs`'s exchange hash takes shares of any length; `connect.rs`,
`client.rs` and `server.rs` run either key exchange; `mitm.rs` (Nikhil's
tamperer from chapter 4) still offers only curve25519-sha256.

Files here:

- `byhand.py`: every number the chapter works by hand, in its order, with
  its own X25519 and Python's hashlib (`python3
  code/ch14-post-quantum/byhand.py --answers` adds the Your turn answers).
  Optional; Python's standard library only.
- `compare.sh` and `compare.py`: chapter 3's comparison again, for the
  hybrid: OpenSSH 10.5p1 built with its key-exchange dumps (DEBUG_KEX,
  DEBUG_KEXECDH), run as you on 127.0.0.1:2241, one login at a time, and
  conch's values compared with OpenSSH's, field by field. It reuses
  chapter 3's build in `code/lab/out/ch03/` when it is there; otherwise it
  downloads 2.3 MB into `code/lab/cache/`, checks its SHA-256 against the
  release notes and builds in `code/lab/out/ch14/` (about one to two
  minutes; it needs a C compiler, which Rust's linker already needs). Nothing is installed.
- `golden.txt`: one login saved by `compare.sh` (the inputs as they crossed
  the wire, conch's three seeds, OpenSSH's results), which `cargo test`
  (`pqkex::tests::golden_login`) and `byhand.py` check again.
- `run.sh`: reruns every output the chapter quotes into
  `results/raw/ch14-*.txt` and checks them (from the `ssh-book` folder:
  `sh code/ch14-post-quantum/run.sh`). The chapter does not ask you to run
  it. conch's random bytes come from `CONCH_SEED`.

What differs on your machine: OpenSSH's half of every exchange (its X25519
key, its ML-KEM ciphertext), so K, H and the six keys in every run, and so
which of Dhruv's twenty logins fail (about half, a different half each
time); conch-server's host key (new each time you make one); rows 9 and
10 of the tap's table in step 10, and its totals (by a multiple of 8 with
the folder your copy sits in, and now and then by a few dozen bytes
between two runs); every time and every speed (they depend on the
machine and on what else it is doing).

Lines that start with `# ` in the saved outputs (`results/raw/`) are
labels that run.sh wrote; the commands below do not print them.

NIST's test values are one download of two files (`sh code/lab/setup.sh
acvp`, from the `ssh-book` folder, once; each file is checked against
`code/lab/acvp.sha256`). The steps run in the `code` folder. The lab sshd
must be running for steps 2, 9, 10 and 11 (`sh code/lab/lab-sshd.sh start`,
from the `ssh-book` folder, as in chapter 1; on a port other than 2222,
type yours wherever a step says 2222). Kavya's key is chapter 6's (README
step 6 there makes it; it must be in `lab/sshd/authorized_keys`).
conch-server listens on port 2223: start it in a second terminal window
(steps 6 to 8) and stop it with Ctrl-C before the next step starts it again.
The tap listens on 2230 (step 10, a second window too). The Mac's `ssh` uses
`-F lab/sshd/ssh_config` and a known_hosts file of this chapter's own, never
`~/.ssh`.

```
# Step 1 (14.4): NIST's ML-KEM values (all 240 cases, three sizes), then
# conch's own tests: the sizes, both sides agreeing, the golden login
cargo test --release -p bedrock --test mlkem_acvp
cargo test --release -p conch -- --test-threads 1 pqkex kexinit

# Step 2 (14.5): conch's client against the lab sshd, the whole exchange
CONCH_SEED=20261214 cargo run -q --release -- client --log \
  --known-hosts lab/sshd/known_hosts 127.0.0.1:2222

# Step 3 (14.6): conch against OpenSSH with its dumps: one login, field by
# field; then twenty; then chapter 3's key exchange for comparison
sh ch14-post-quantum/compare.sh
sh ch14-post-quantum/compare.sh 20
sh ch14-post-quantum/compare.sh 1 --kex curve25519-sha256

# Step 4 (14.7): Dhruv's way, K as an mpint, twenty logins against OpenSSH
sh ch14-post-quantum/compare.sh 20 --k-as-mpint

# Step 5 (14.7 and 14.8): conch-server's host key, who may log in, and
# the Mac's known_hosts line for it (steps 6 to 8 need them)
mkdir -p lab/out/ch14
cargo run -q --release -- keygen -f lab/out/ch14/host_ed25519 -C sanwer-box
cat lab/sshd/client_ed25519.pub lab/sshd/kavya_ed25519.pub \
  >lab/out/ch14/authorized_keys
echo "[127.0.0.1]:2223 $(cut -d ' ' -f 1,2 lab/out/ch14/host_ed25519.pub)" \
  >lab/out/ch14/known_hosts

# Step 6 (14.8): conch-server offering only curve25519-sha256 (window 2),
# then the Mac's ssh (window 1): the three WARNING lines
cargo run -q --release -- server --log --kex curve25519-sha256 \
  --host-key lab/out/ch14/host_ed25519 \
  --authorized-keys lab/out/ch14/authorized_keys 2>server.log
ssh -F lab/sshd/ssh_config -o UserKnownHostsFile=lab/out/ch14/known_hosts \
  -p 2223 lab uname -sm
ssh -v -F lab/sshd/ssh_config -o UserKnownHostsFile=lab/out/ch14/known_hosts \
  -p 2223 lab true 2>ssh-v.txt
grep -E 'kex: algorithm|WARNING|Authenticated' ssh-v.txt
grep -E 'agreed|K, first byte' server.log

# Step 7 (14.8): Ctrl-C in window 2; conch-server with its whole menu, then
# the same three commands in window 1: no warning
cargo run -q --release -- server --log \
  --host-key lab/out/ch14/host_ed25519 \
  --authorized-keys lab/out/ch14/authorized_keys 2>server.log
ssh -F lab/sshd/ssh_config -o UserKnownHostsFile=lab/out/ch14/known_hosts \
  -p 2223 lab uname -sm
ssh -v -F lab/sshd/ssh_config -o UserKnownHostsFile=lab/out/ch14/known_hosts \
  -p 2223 lab true 2>ssh-v.txt
grep -E 'kex: algorithm|WARNING|Authenticated' ssh-v.txt
grep -E 'agreed|K, first byte' server.log

# Step 8 (14.7): Ctrl-C in window 2; conch-server with Dhruv's way, then
# twenty logins with the Mac's ssh in window 1, and the box's log
cargo run -q --release -- server --log --k-as-mpint \
  --host-key lab/out/ch14/host_ed25519 \
  --authorized-keys lab/out/ch14/authorized_keys 2>dhruv.log
for i in $(seq 1 20); do
  if ssh -F lab/sshd/ssh_config -o UserKnownHostsFile=lab/out/ch14/known_hosts \
    -p 2223 lab true </dev/null 2>err.txt; then
    echo "login $i: ok"
  else
    echo "login $i: $(tail -n 1 err.txt)"
  fi
done
grep 'K, first byte' dhruv.log

# Step 9 (14.8): Ctrl-C in window 2. conch's client against the lab sshd,
# each key exchange, and what the lab sshd wrote in its log
cargo run -q --release -- exec --log --known-hosts lab/sshd/known_hosts \
  -i lab/sshd/kavya_ed25519 -p 2222 127.0.0.1 uname -sm
grep -E 'kex: algorithm|Accepted publickey' lab/sshd/sshd.log | tail -n 2
cargo run -q --release -- exec --log --kex curve25519-sha256 \
  --known-hosts lab/sshd/known_hosts \
  -i lab/sshd/kavya_ed25519 -p 2222 127.0.0.1 uname -sm
grep -E 'kex: algorithm|Accepted publickey' lab/sshd/sshd.log | tail -n 2

# Step 10 (14.9): what Nikhil sees. The tap in window 2 (it stops after one
# connection), the Mac's ssh through it in window 1, fetching the ledger;
# then the tap again, and the same with curve25519-sha256
cargo run -q --release -- tap 2230 2222
ssh -F lab/sshd/ssh_config -p 2230 -o HostKeyAlias='[127.0.0.1]:2222' \
  lab cat "$PWD/ch01-what-nikhil-sees/sanwer/ledger-2026-12-14.csv" \
  >lab/out/ch14/ledger-hybrid.csv
cmp lab/out/ch14/ledger-hybrid.csv \
  ch01-what-nikhil-sees/sanwer/ledger-2026-12-14.csv && echo same
cargo run -q --release -- tap 2230 2222
ssh -F lab/sshd/ssh_config -p 2230 -o HostKeyAlias='[127.0.0.1]:2222' \
  -o KexAlgorithms=curve25519-sha256 \
  lab cat "$PWD/ch01-what-nikhil-sees/sanwer/ledger-2026-12-14.csv" \
  >lab/out/ch14/ledger-curve.csv
cmp lab/out/ch14/ledger-curve.csv \
  ch01-what-nikhil-sees/sanwer/ledger-2026-12-14.csv && echo same

# Step 11 (14.10): the arithmetic alone, 201 exchanges each; run.sh also
# times 21 whole logins each way, interleaved, with conch and with ssh
cargo run -q --release -- kex-time

# Step 12: clean up the logs steps 6 to 8 left in the code folder
rm -f server.log ssh-v.txt dhruv.log err.txt
```
