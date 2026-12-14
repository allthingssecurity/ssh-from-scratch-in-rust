# Chapter 4: Recognising the voice (Ed25519 host keys)

conch at tag `ch04` (version 0.4.0) adds:

- to `conch client`: after working out H, it checks the server's
  signature over H with the server's host key (Ed25519, RFC 8032 and RFC
  8709), prints the key's `SHA256:` fingerprint, and looks the key up in
  a known_hosts file (`--known-hosts FILE`). A key that is missing, or
  different from the one on file, ends the call before any of the six
  keys is made. `--host-key-alias NAME` looks the key up under NAME
  instead of `[host]:port` (like OpenSSH's HostKeyAlias): the lab's
  stand-in for Nikhil sitting on the wire.
- `conch mitm LISTEN_PORT TARGET_PORT`: Nikhil's man in the middle. It
  runs one key exchange with the caller (signing H with its own host key)
  and another with the box, prints what it holds from each, and stops
  after the caller's type 21. Lab use only: it listens on 127.0.0.1, for
  one caller.

New modules in `conch/src/`: `sha512.rs` (FIPS 180-4), `ed25519.rs`
(checking and signing, RFC 8032 section 5.1; test vectors in
`ed25519_vectors.rs`, taken from RFC 8032 section 7.1), `sha1.rs` and
`hmac.rs` (only for hashed known_hosts names), `base64.rs` (RFC 4648),
`hostkey.rs` (the 51-byte key and 83-byte signature, the fingerprint),
`known_hosts.rs` and `mitm.rs`. `client.rs` and `main.rs` changed.

Files here:

- `byhand.py`: every number the chapter works by hand, in its order
  (`python3 code/ch04-host-keys/byhand.py --answers` adds the Your turn
  answers). Optional; Python's standard library only.
- `run.sh`: reruns every output the chapter quotes into
  `results/raw/ch04-*.txt` and checks them (from the `ssh-book` folder:
  `sh code/ch04-host-keys/run.sh`). The chapter does not ask you to run
  it. conch's random bytes, and Nikhil's host key, come from `CONCH_SEED`;
  the lab sshd's host key was made on your machine, so the box's
  fingerprint and every H differ from the book's.

The steps. Step 1 runs in the `ssh-book` folder; the others in the
`code` folder, until step 10 goes back up. Steps 6 to 8 need two
terminals: Nikhil's shop in terminal 2, the callers in terminal 1.

```
# Step 1 (4.5): the lab sshd, as in chapter 1 (from the ssh-book folder)
sh code/lab/lab-sshd.sh start
# Step 2 (4.3, 4.4): FIPS 180-4's and RFC 8032's values, and the golden login
cargo test --release -p conch -- --test-threads 1 sha512 ed25519 hostkey::tests::golden
# Step 3 (4.5, 4.6): conch's client checks the signature and the lab's known_hosts
cargo run -q --release -- client --known-hosts lab/sshd/known_hosts 127.0.0.1:2222
# Step 4 (4.6): the same file with hashed names, found by OpenSSH and by conch
cp lab/sshd/known_hosts known_hosts_hashed
ssh-keygen -H -f known_hosts_hashed
ssh-keygen -F '[127.0.0.1]:2222' -f known_hosts_hashed
cargo run -q --release -- client --known-hosts known_hosts_hashed 127.0.0.1:2222
# Step 5 (4.7): the fingerprint, by OpenSSH from the key file; then conch
# with an empty known_hosts, as for a box never seen before
ssh-keygen -lf lab/sshd/host_ed25519.pub
touch known_hosts_empty
cargo run -q --release -- client --known-hosts known_hosts_empty 127.0.0.1:2222
# Step 6 (4.8), terminal 2: Nikhil's shop on port 2231, in front of the box
CONCH_SEED=20261214 cargo run -q --release -- mitm 2231 2222
# Step 7 (4.8), terminal 1: Dhruv's ssh, StrictHostKeyChecking no, and his
# own known_hosts (dhruv_known_hosts, new and empty, in the code folder)
ssh -F lab/sshd/ssh_config -p 2231 -o StrictHostKeyChecking=no \
  -o UserKnownHostsFile=dhruv_known_hosts \
  -o HostKeyAlias='[127.0.0.1]:2222' \
  lab cat ch01-what-nikhil-sees/sanwer/ledger-2026-12-14.csv
# and then what Dhruv's file holds
cut -c 1-60 dhruv_known_hosts
# Step 8 (4.9): step 6 again in terminal 2, then in terminal 1 conch with the check on
cargo run -q --release -- client --known-hosts lab/sshd/known_hosts \
  --host-key-alias '[127.0.0.1]:2222' 127.0.0.1:2231
# Step 9 (4.9): step 6 again, then OpenSSH's own ssh with the lab's settings
ssh -F lab/sshd/ssh_config -p 2231 -o HostKeyAlias='[127.0.0.1]:2222' lab true
# Step 10: remove steps 4, 5 and 7's files (in the code folder), then stop
# the lab sshd from the ssh-book folder
rm -f known_hosts_hashed known_hosts_hashed.old known_hosts_empty dhruv_known_hosts
cd .. && sh code/lab/lab-sshd.sh stop
```

What to expect:

- Step 2: ten `test ... ok` lines in a fixed order, then `test result: ok.
  10 passed` (the first of three `test result:` lines; the other two say
  `0 passed`).
- Step 3: `signature  good`, then `line 1 (name in clear) has this key`.
- Step 4: `ssh-keygen -H` says it kept the original as
  `known_hosts_hashed.old` and warns that the `.old` file holds the names
  in clear (step 10 deletes it). OpenSSH finds lines 2, 4 and 6, one for
  each of the lab's three host keys (`ssh-keygen -H` writes one line per
  name, and the lab's line 1 names two), and conch, which reads only the
  `ssh-ed25519` line, prints `line 2 (hashed name) has this key`.
- Step 5: the same `SHA256:` fingerprint conch printed in step 3; then,
  with the empty file, `no line for [127.0.0.1]:2222`, the fingerprint
  again, and `conch hangs up`.
- Steps 6 and 7: `Warning: Permanently added '[127.0.0.1]:2222' (ED25519)`
  from ssh; in terminal 2, `the laptop accepted Nikhil's key`. With
  `CONCH_SEED=20261214`, Dhruv's file then starts
  `[127.0.0.1]:2222 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMcF6c+`: Nikhil's
  key under the box's name.
- Step 8: conch prints two fingerprints and `conch hangs up`; terminal 2
  prints `K hung up after Nikhil's reply`.
- Step 9: `REMOTE HOST IDENTIFICATION HAS CHANGED!` and `Host key
  verification failed.`

Without `CONCH_SEED`, Nikhil's key is new in every run (`from the OS`),
and so is his fingerprint.
