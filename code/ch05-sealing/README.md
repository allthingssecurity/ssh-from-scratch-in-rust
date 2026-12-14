# Chapter 5: Sealing the packets (chacha20-poly1305@openssh.com)

conch at tag `ch05` (version 0.5.0) adds:

- to `conch client`: after the six keys, it sends NEWKEYS (16 bytes, in
  clear), reads the box's, and from then on seals every packet with
  OpenSSH's chacha20-poly1305@openssh.com (key C one way, key D the
  other; the nonce is the packet's sequence number). It sends its first
  sealed packet, a SERVICE_REQUEST for "ssh-userauth" (44 bytes on the
  wire), opens the box's sealed SERVICE_ACCEPT, waits three seconds to
  show that the box says nothing more, and hangs up with a sealed
  DISCONNECT (68 bytes). `--seq-from-zero` is Dhruv's way (section 5.11):
  count the sealed packets from 0.
- to `conch tap`: it prints the sealed bytes of each read, which is all
  Nikhil has of them; `--flip N` changes the lowest bit of the Nth sealed
  byte from Kavya's side (Nikhil testing the seal, section 5.10), and
  `--capture FILE` keeps every byte that passed both ways.

New modules in `conch/src/`: `chachapoly.rs` (OpenSSH's construction on
the copied `chacha20.rs` and `poly1305.rs`, with the draft's Appendix A
packet and RFC 8439's 2.4.2 and 2.6.2 values as tests) and
`transport.rs` (one direction of the connection: its sequence number,
and its seal from NEWKEYS on). `client.rs`, `tap.rs`, `msg.rs` and
`main.rs` changed. `chacha20.rs` and `poly1305.rs` were already there,
copied unchanged (conch/NOTE.md); this chapter teaches them.

Files here:

- `byhand.py`: every number the chapter works by hand, in its order,
  with its own ChaCha20 and Poly1305 written again from the draft, which
  recompute the draft's whole sealed packet (`python3
  code/ch05-sealing/byhand.py --answers` adds the Your turn answers).
  Optional; Python's standard library only.
- `run.sh`: reruns every output the chapter quotes into
  `results/raw/ch05-*.txt` and checks them (from the `ssh-book` folder:
  `sh code/ch05-sealing/run.sh`). The chapter does not ask you to run it.
  conch's random bytes come from `CONCH_SEED`; OpenSSH's half of every
  exchange is new in every run, so the keys C and D and every sealed byte
  are new too. The sizes and the verdicts do not change.

The steps. Step 1 runs in the `ssh-book` folder; the others in the `code`
folder. Steps 4 to 6 need two terminals: Nikhil's tap in terminal 2, the
callers in terminal 1. The tap passes one connection, then prints its
table and stops, so start it again before each of those steps.

```
# Step 1 (5.8): the lab sshd, as in chapter 1 (from the ssh-book folder)
sh code/lab/lab-sshd.sh start
# Step 2 (5.3 to 5.6): RFC 8439's values and the draft's worked packet
cargo test -q --release -p conch -- chacha20 poly1305 chachapoly
# Step 3 (5.7, 5.8, 5.12): conch's client, NEWKEYS and the first sealed packets
cargo run -q --release -- client --log --known-hosts lab/sshd/known_hosts 127.0.0.1:2222
grep -E 'NEWKEYS|KEX done|isconnect|audit_event' lab/sshd/sshd.log | tail -n 7
# Step 4 (5.9): terminal 2, the tap, keeping every byte; terminal 1, conch through it
cargo run -q --release -- tap 2230 2222 --capture /tmp/conch-capture.bin
cargo run -q --release -- client --known-hosts lab/sshd/known_hosts \
  --host-key-alias '[127.0.0.1]:2222' 127.0.0.1:2230
grep -c -a ssh-userauth /tmp/conch-capture.bin
# Step 5 (5.9): the tap again; OpenSSH's own ssh fetches the ledger through it
cargo run -q --release -- tap 2230 2222 --capture /tmp/conch-capture.bin
ssh -F lab/sshd/ssh_config -p 2230 -o HostKeyAlias='[127.0.0.1]:2222' \
  -o KexAlgorithms=curve25519-sha256 \
  lab cat "$PWD/ch01-what-nikhil-sees/sanwer/ledger-2026-12-14.csv"
grep -c -a Ramkali /tmp/conch-capture.bin
# Step 6 (5.10): the tap flips one bit; conch through it; what the box said
cargo run -q --release -- tap 2230 2222 --flip 21
cargo run -q --release -- client --log --known-hosts lab/sshd/known_hosts \
  --host-key-alias '[127.0.0.1]:2222' 127.0.0.1:2230
grep -E 'fatal' lab/sshd/sshd.log | tail -n 1
# Step 7 (5.11): Dhruv's count from zero, and what the box said
cargo run -q --release -- client --seq-from-zero --known-hosts lab/sshd/known_hosts 127.0.0.1:2222
grep -E 'Bad packet' lab/sshd/sshd.log | tail -n 1
# Step 8: stop the lab sshd (from the ssh-book folder)
sh code/lab/lab-sshd.sh stop
```

What to expect:

- Step 2: `test result: ok. 23 passed` (the first of three `test result:`
  lines; the other two say `0 passed`).
- Step 3: `sequence number 2` on both NEWKEYS lines, `sequence number 3`
  on the SERVICE_REQUEST and the SERVICE_ACCEPT, `44 bytes: 28 sealed +
  16 of tag; tag good, opened`, `service "ssh-userauth"`, then after
  three seconds `In 3000 ms the server sent nothing more` (or 3001). The
  sshd log ends with `Received disconnect from 127.0.0.1 port ...:11:
  conch has no name to give yet [preauth]` and `connection closed without
  authentication`.
- Step 4: the tap prints rows 1 to 8 and then only sealed bytes: 44 and
  68 from K, 44 from L; `grep -c` prints `0`.
- Step 5: the ledger arrives (1,832 bytes) and `grep -c` prints `0`.
- Step 6: `Nikhil changed: sealed byte 21 from K`; conch prints `the
  server closed the connection`; the log says `message authentication
  code incorrect`.
- Step 7: conch prints `the box counts this packet as number 3; ... a
  length of N`, and the log says `Bad packet length N.` with the same N.
  N is a new large number in every run: the 4 length bytes sealed with
  nonce 0 and opened with nonce 3 are noise, and key C is new every run.

Without `CONCH_SEED`, conch's padding bytes are new in every run (`from
the OS`), so the 6 bytes after `ssh-userauth` differ from the book's.
Nothing here listens beyond 127.0.0.1, and nothing needs sudo; your own
`~/.ssh` is not read.
