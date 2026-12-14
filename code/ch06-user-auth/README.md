# Chapter 6: Who are you? (user authentication)

conch at tag `ch06` (version 0.6.0) adds:

- to `conch client`: after the SERVICE_ACCEPT, it logs in (RFC 4252).
  `--user NAME` names the account; conch first asks with the method
  "none" and prints the methods the box lists back, then sends one of:
  `--identity KEYFILE` (the method "publickey": a signature with an
  Ed25519 key from an unencrypted OpenSSH key file, over the session id
  and the request), `--password` (the method "password": it reads one
  line from standard input, and the letters show as you type, so use the
  lab password only) or `--replay-request FILE` (a request saved from
  another connection with `--save-request FILE`, sent unchanged:
  sections 6.4 and 6.8). On USERAUTH_SUCCESS it hangs up with a
  DISCONNECT: nothing runs yet.
- `ext-info-c` at the end of its key exchange menu (RFC 8308), so the box
  sends an EXT_INFO after its NEWKEYS; conch prints it and checks that
  `server-sig-algs` names `ssh-ed25519` before it signs.

New modules in `conch/src/`: `keyfile.rs` (OpenSSH's `openssh-key-v1`
file: the 15-byte magic, the two checkints, the padding; a key locked
with a passphrase is refused with its kdf, rounds and cipher) and
`userauth.rs` (the three requests, what a publickey signature covers,
the replies). `client.rs`, `kexinit.rs`, `msg.rs` and `main.rs` changed.

Files here:

- `byhand.py`: every number the chapter works by hand, in its order
  (`python3 code/ch06-user-auth/byhand.py --answers` adds the Your turn
  answers). Optional; Python's standard library only.
- `vm-host-key.sh`: reads the lab VM's host key from inside the VM
  (through Lima, not over the network) and adds it to
  `code/lab/sshd/known_hosts` as `[127.0.0.1]:2250`. Safe to repeat.
- `scrub.py`: used by `run.sh` only; writes your login name as `<you>`
  (and its bytes in the hex dumps as `??`) in the saved results.
- `run.sh`: reruns every output the chapter quotes into
  `results/raw/ch06-*.txt` and checks them (from the `ssh-book` folder:
  `sh code/ch06-user-auth/run.sh`). The chapter does not ask you to run
  it. It needs the lab VM (step 1); it starts and stops the lab sshd, and
  starts the VM if it is stopped and stops it again. conch's random
  bytes come from `CONCH_SEED`; OpenSSH's are new in every run, so every
  session id, signature and sealed byte differs from the book's; the
  sizes and the verdicts do not.

What differs on your machine: Kavya's key is made by your `ssh-keygen`,
so its fingerprint, checkint and every byte of the signature are yours;
the publickey runs log in as your own login name (the lab sshd runs as
you), so the sizes in section 6.8 grow or shrink with its length; the
ports and times are your own. The lab VM's OpenSSH (10.2p1 on Ubuntu
26.04) and its host key are made when you create it.

The steps. Steps 1 and 2 run in the `ssh-book` folder; the others in the
`code` folder. The lab sshd must be running for steps 2 and 7 to 10 (`sh
code/lab/lab-sshd.sh start`, from the `ssh-book` folder).

```
# Step 1 (6.2): the lab VM conch-lab, once (about 4 GiB of disk; check
# df -h / first). Ubuntu 26.04, the lab account lakhan with the lab
# password sanwer-milk-2026, and a PAM sshd on port 2250, which Lima
# forwards to the Mac's 127.0.0.1:2250. If it exists but is stopped:
# sh code/lab/linux-box.sh start
sh code/lab/setup.sh vm
# Step 2 (6.2): the VM's host key into the lab's known_hosts
sh code/ch06-user-auth/vm-host-key.sh
# Step 3 (6.2, 6.3): log in to the VM as lakhan with the lab password
cargo run -q --release -- client --log --known-hosts lab/sshd/known_hosts \
  --user lakhan --password 127.0.0.1:2250
# Step 4 (6.4): the same, keeping the password request in lab/out/ch06
# (inside your copy of the code, not in git)...
mkdir -p lab/out/ch06
echo sanwer-milk-2026 | cargo run -q --release -- client \
  --known-hosts lab/sshd/known_hosts --user lakhan --password \
  --save-request lab/out/ch06/lakhan-request.hex 127.0.0.1:2250
# ...and sending it again, unchanged, in a new connection
cargo run -q --release -- client --log --known-hosts lab/sshd/known_hosts \
  --user lakhan --replay-request lab/out/ch06/lakhan-request.hex 127.0.0.1:2250
# Step 5 (6.4): the VM's own log of those logins
limactl shell conch-lab sudo journalctl -u conch-lab-sshd -o cat |
  grep -E 'Accepted|Failed' | tail -n 3
# Step 6 (6.5): Kavya's key, in the lab folder, and its public line in
# the lab's authorized_keys (never in ~/.ssh)
ssh-keygen -t ed25519 -N '' -C kavya@head-office -f lab/sshd/kavya_ed25519
cat lab/sshd/kavya_ed25519.pub >>lab/sshd/authorized_keys
sed '1d;$d' lab/sshd/kavya_ed25519 | base64 -d | xxd | head -n 4
# Step 7 (6.5): a key with a passphrase; conch refuses it
mkdir -p lab/out/ch06
ssh-keygen -q -t ed25519 -N lab-passphrase -f lab/out/ch06/locked_ed25519
cargo run -q --release -- client --user kavya \
  --identity lab/out/ch06/locked_ed25519 127.0.0.1:2222
time ssh-keygen -y -P lab-passphrase -f lab/out/ch06/locked_ed25519
# Step 8 (6.7, 6.8): log in to the lab sshd with Kavya's key, keeping the request
cargo run -q --release -- client --log --known-hosts lab/sshd/known_hosts \
  --user "$USER" --identity lab/sshd/kavya_ed25519 \
  --save-request lab/out/ch06/kavya-request.hex 127.0.0.1:2222
# Step 9 (6.8): the signed request again, unchanged, in a new connection
cargo run -q --release -- client --log --known-hosts lab/sshd/known_hosts \
  --user "$USER" --replay-request lab/out/ch06/kavya-request.hex 127.0.0.1:2222
# Step 10 (6.8): what the lab sshd wrote about the last two logins
grep -E 'Accepted publickey|Failed publickey' lab/sshd/sshd.log | tail -n 2
# Step 11: stop both boxes (from the ssh-book folder). The VM keeps its
# disk; sh code/lab/linux-box.sh start brings it back.
sh code/lab/lab-sshd.sh stop
sh code/lab/linux-box.sh stop
```

If step 3 says the host key for `[127.0.0.1]:2250` is not known, run
step 2 (the VM was made again, or the lab sshd's `known_hosts` is new).
If step 8 gets `the box said no (type 51)`, the key's public line is not
in `lab/sshd/authorized_keys` (step 6).
If step 1 says `linux-box: conch-lab was made from another copy of the
code`, the VM was created from another folder (an earlier clone) and
mounts that folder's `code/lab`. Run step 1 from that copy, or delete the
VM with `sh code/lab/linux-box.sh delete` and run step 1 again here; then
step 2, because the new VM has a new host key.
