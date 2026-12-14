# Chapter 3: A shared secret in the open

conch at tag `ch03` (version 0.3.0) adds:

- the key exchange to `conch client`: after the agreed names, it sends
  its 32-byte public key (KEX_ECDH_INIT, 48 bytes on the wire), reads the
  server's reply (KEX_ECDH_REPLY, 192 bytes), prints the host key and the
  signature as bytes (not checked: conch cannot check a signature yet),
  works out the shared secret, the exchange hash H, the session id and
  the six keys A to F, and hangs up. New flags: `--k-as-string` (Dhruv's
  way of hashing K, section 3.9), `--show-secrets` (print conch's private
  key, K and the keys in full; test sessions only) and `--transcript FILE`
  (every value of the exchange as hex).
- `conch sha256 [FILE...]`: SHA-256 of files (or of standard input), the
  way `shasum -a 256` prints it.

New modules in `conch/src/`: `sha256.rs` (SHA-256 from scratch, FIPS
180-4) and `kex.rs` (curve25519-sha256, RFC 8731: the two messages, K as
an mpint, H, the six keys). `x25519.rs` was already there, copied
unchanged (conch/NOTE.md); this chapter teaches it.

Files here:

- `byhand.py`: every number the chapter works by hand, in its order, with
  its own X25519 (from RFC 7748) and Python's hashlib (`python3
  code/ch03-shared-secret/byhand.py --answers` adds the Your turn
  answers). Optional; Python's standard library only.
- `compare.sh` and `compare.py`: build OpenSSH 10.5p1 from its release
  file with its key-exchange dumps switched on (DEBUG_KEX, DEBUG_KEXECDH),
  run that sshd as you on 127.0.0.1:2241, let conch log in, and compare
  conch's values with OpenSSH's, field by field. The first run downloads
  2.3 MB into `code/lab/cache/`, checks its SHA-256 against the release
  notes, and builds in `code/lab/out/ch03/` (about a minute; it needs a C
  compiler, which Rust's linker already needs). Nothing is installed.
- `golden.txt`: one login saved by `compare.sh` (the inputs as they crossed
  the wire, OpenSSH's results), which `cargo test` and `byhand.py` check
  again.
- `run.sh`: reruns every output the chapter quotes into
  `results/raw/ch03-*.txt` and checks them (from the `ssh-book` folder:
  `sh code/ch03-shared-secret/run.sh`). The chapter does not ask you to run
  it. conch's random bytes come from `CONCH_SEED`; OpenSSH's half of every
  exchange is new in every run, so K, H and the keys are too.

The steps. Step 1 runs in the `ssh-book` folder; the others in the `code`
folder (step 5 goes up to the `ssh-book` folder and back).

```
# Step 1 (3.5): the lab sshd, as in chapter 1 (from the ssh-book folder)
sh code/lab/lab-sshd.sh start
# Step 2 (3.3, 3.4): RFC 7748's and FIPS 180-4's values, and the golden login
cargo test -q --release -p conch -- x25519 sha256 kex
# Step 3 (3.4): the ledger's SHA-256, three ways; then Nikhil's copy, with
# Ramkali's 387.63 changed to 187.63 and the total to match, and its hash
cargo run -q --release -- sha256 ch01-what-nikhil-sees/sanwer/ledger-2026-12-14.csv
# (on Linux: sha256sum in place of shasum -a 256)
shasum -a 256 ch01-what-nikhil-sees/sanwer/ledger-2026-12-14.csv
python3 -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' ch01-what-nikhil-sees/sanwer/ledger-2026-12-14.csv
sed -e 's/387\.63/187.63/' -e 's/16573\.32/16373.32/' ch01-what-nikhil-sees/sanwer/ledger-2026-12-14.csv > ledger-changed.csv
cargo run -q --release -- sha256 ledger-changed.csv
# Step 4 (3.5 to 3.7): conch's client, the whole key exchange
cargo run -q --release -- client --log 127.0.0.1:2222
# Step 5 (3.8): the lab sshd restarted at DEBUG3 (a running lab sshd keeps
# its level until it is stopped), conch's client again, what the sshd
# logged, then the lab sshd back at its usual level, DEBUG1
cd .. && sh code/lab/lab-sshd.sh stop
LAB_SSHD_LOGLEVEL=DEBUG3 sh code/lab/lab-sshd.sh start
cd code && cargo run -q --release -- client --log 127.0.0.1:2222
grep -E 'KEX|kex: |sign|NEWKEYS' lab/sshd/sshd.log | tail -n 12
cd .. && sh code/lab/lab-sshd.sh stop && sh code/lab/lab-sshd.sh start && cd code
# Step 6 (3.10): the tap in terminal 1, then OpenSSH's ssh through it in
# terminal 2, with the key exchange conch uses
cargo run -q --release -- tap 2230 2222
ssh -F lab/sshd/ssh_config -p 2230 -o HostKeyAlias='[127.0.0.1]:2222' -o KexAlgorithms=curve25519-sha256 lab cat "$PWD/ch01-what-nikhil-sees/sanwer/ledger-2026-12-14.csv"
# Step 7 (3.8, 3.9): OpenSSH with its dumps against conch: one login, then
# twenty, then twenty of Dhruv's way
sh ch03-shared-secret/compare.sh
sh ch03-shared-secret/compare.sh 20
sh ch03-shared-secret/compare.sh 20 --k-as-string
# Step 8: remove step 3's file (in the code folder), then stop the lab
# sshd from the ssh-book folder
rm -f ledger-changed.csv
cd .. && sh code/lab/lab-sshd.sh stop
```

Nothing here listens beyond 127.0.0.1, and nothing needs sudo. The lab
sshd's keys and settings live in `code/lab/sshd/`, the debug sshd's in
`code/lab/out/ch03/debug-sshd/` (its host key is a TEST key made there);
your own `~/.ssh` is not read.
