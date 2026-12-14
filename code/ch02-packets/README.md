# Chapter 2: Packets and the wire format

conch at tag `ch02` (version 0.2.0) adds two subcommands:

- `conch client HOST:PORT`: Kavya's side. It sends conch's version line,
  reads the server's, reads the server's first packet (its KEXINIT) and
  prints its ten menus, sends conch's own KEXINIT, prints the names both
  sides agree on, then listens for 3 s and hangs up. `--log` prints every
  packet with its size taken apart and a line `Nikhil saw: ...`;
  `--no-padding` is Dhruv's fix from section 2.6 (a packet with no
  padding); `--wait MS` changes the 3 s.
- `conch tap LISTEN_PORT TARGET_PORT`: Nikhil's shop for SSH. It passes one
  connection on unchanged and prints each version line and packet it can
  find (number, time, direction, size on the wire, message type), then the
  login table, added up against its own byte count.

New modules in `conch/src/`: `wire.rs` (the five data types), `packet.rs`
(the binary packet), `msg.rs` (message type numbers), `kexinit.rs` (the
menus and the rule for agreeing), `random.rs` (random bytes from the OS,
or from `CONCH_SEED` for repeatable runs), `version.rs` (the version
lines), `client.rs`, `tap.rs`.

Files here:

- `byhand.py`: every number the chapter works by hand, in its order
  (`python3 code/ch02-packets/byhand.py --answers` adds the Your turn
  answers). Optional; Python's standard library only.
- `run.sh`: reruns every output the chapter quotes into
  `results/raw/ch02-*.txt` and checks them (from the `ssh-book` folder:
  `sh code/ch02-packets/run.sh`). The chapter does not ask you to run it.
  It sets `CONCH_SEED`, so conch's cookie and padding repeat; OpenSSH's
  cookie, the client's port and the times are new in every run.

The steps. Step 1 runs in the `ssh-book` folder; the others in the `code`
folder.

```
# Step 1 (2.4): the lab sshd, as in chapter 1 (from the ssh-book folder)
sh code/lab/lab-sshd.sh start
# Step 2 (2.4, 2.5, 2.6): conch's client; then Dhruv's packet without padding
cargo run -q --release -- client --log 127.0.0.1:2222
cargo run -q --release -- client --log --no-padding 127.0.0.1:2222
# Step 3 (2.5, 2.6): what the lab sshd wrote about those connections
grep -E 'kex: |expecting|Connection closed|padding|fatal' lab/sshd/sshd.log | tail -n 8
# Step 4 (2.7): the tap in terminal 1, then OpenSSH's ssh through it in
# terminal 2, fetching chapter 1's ledger. HostKeyAlias names the lab's
# real port, so ssh accepts the detour through 2230.
cargo run -q --release -- tap 2230 2222
ssh -F lab/sshd/ssh_config -p 2230 -o HostKeyAlias='[127.0.0.1]:2222' lab cat "$PWD/ch01-what-nikhil-sees/sanwer/ledger-2026-12-14.csv"
# Step 5: stop the lab sshd (from the ssh-book folder)
sh code/lab/lab-sshd.sh stop
```

Nothing here listens beyond 127.0.0.1, and nothing needs sudo. The lab
sshd's keys and settings live in `code/lab/sshd/`; your own `~/.ssh` is
not read.
