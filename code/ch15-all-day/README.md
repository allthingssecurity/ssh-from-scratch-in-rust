# Chapter 15: Sessions that run all day

conch at tag `ch15` (version 0.15.0) keeps a connection going for a whole
day, on both sides:

- **New keys mid-session** (RFC 4253 section 9). Either side may send a
  fresh KEXINIT at any time; conch answers one from OpenSSH, and starts one
  itself after `RekeyLimit` bytes (default 1 GiB) or seconds (default one
  hour, the RFC's advice; OpenSSH's own default has no time limit). The
  session id stays the first H; sequence numbers keep counting. Packets
  the program sends during the exchange wait, and go out under the new keys.
- **Keepalives**: `-o ServerAliveInterval=S -o ServerAliveCountMax=N` on
  `conch exec` and `conch sftp`, `-o ClientAliveInterval=S
  -o ClientAliveCountMax=N` on `conch server`: after S seconds without a
  packet, a `keepalive@openssh.com` global request asking for a reply;
  after N unanswered, the connection is closed.
- **aes256-gcm@openssh.com** (RFC 5647, with OpenSSH's rules): AES-256
  (FIPS 197) and GCM (NIST SP 800-38D) built from scratch, byte by byte,
  so slow. `-c aes256-gcm@openssh.com` on the client, `-o Ciphers=LIST` on
  either side.
- `--log-rekey` prints every rekey and keepalive.
- `conch fuzz [--cases N] [--seed S] [--dhruv]`: a mutation fuzzer on
  every parser that reads the other end's bytes (200,000 cases by
  default); `--dhruv` runs it on Dhruv's parser instead.
- `conch speed [--mib N]`: seal and open N MiB with each cipher, in
  memory.

New modules in `conch/src/`: `aes.rs`, `aesgcm.rs`, `rekey.rs`, `fuzz.rs`.
`transport.rs` seals with either cipher, `connect.rs` and `server.rs`
share the connection between its reader and writer so either can start a
rekey, and `main.rs` has the new flags and commands.

Files here:

- `byhand.py`: every number the chapter works by hand, in its order
  (`python3 code/ch15-all-day/byhand.py --answers` adds the Your turn
  answers). It builds its own small AES and GCM in Python and checks them
  against NIST's numbers.
- `run.sh`: reruns every output the chapter quotes into
  `results/raw/ch15-*.txt` and checks them (about ten minutes; the chapter
  does not ask you to run it).

## Steps

Run them in the `code` folder of the checkout, at tag `ch15`, with the lab
sshd from chapter 1 running (`sh lab/lab-sshd.sh start`). If your lab sshd
uses a port other than 2222, type yours wherever a step says 2222. Kavya's
key is chapter 6's (`lab/sshd/kavya_ed25519`, in `lab/sshd/authorized_keys`).

What differs on your machine: the random file and its SHA-256, every key
and every H, how many key changes a copy goes through and a few bytes of
each count (window adjustments and other small packets fall into one
stretch or the next), every time and every speed, and the ports (written
`...` in the saved outputs). Lines that start with `# ` in the saved
outputs (`results/raw/`), and the lines `SHA-256 of the copy: ..., the same`,
are labels and checks that run.sh wrote; the commands below print
`shasum`'s two sums instead, which must be equal.

1. AES and GCM against NIST, and the rekey and keepalive messages, one
   test at a time so they print in the book's order:

   ```
   cargo test --release -p conch -- --test-threads 1 aes gcm rekey fuzz
   ```

2. Make a 5 MiB file, start a second lab sshd that changes keys after
   1 MiB (port 2242), copy the file from it with conch, compare, find the
   limit in that sshd's log, and stop it:

   ```
   mkdir -p lab/out/ch15
   head -c 5242880 /dev/urandom > lab/out/ch15/big5.bin
   /usr/sbin/sshd -f "$PWD/lab/sshd/sshd_config" -o Port=2242 -o PidFile="$PWD/lab/out/ch15/box-sshd.pid" -o RekeyLimit=1M -E "$PWD/lab/out/ch15/box-sshd.log"
   cargo run -q --release -- exec --log-rekey --known-hosts lab/sshd/known_hosts -i lab/sshd/kavya_ed25519 --host-key-alias '[127.0.0.1]:2222' -p 2242 127.0.0.1 cat "$PWD/lab/out/ch15/big5.bin" > lab/out/ch15/copy.bin
   shasum -a 256 lab/out/ch15/big5.bin lab/out/ch15/copy.bin
   grep -m 1 'rekey out after' lab/out/ch15/box-sshd.log
   kill $(cat lab/out/ch15/box-sshd.pid)
   ```

   On Linux, sshd may be at another path: `command -v sshd`. The `grep`
   prints `debug1: rekey out after 131072 blocks [preauth]`.

3. conch starts the key changes itself, with aes256-gcm, against the lab
   sshd; then the two sums, and the cipher the lab sshd logged:

   ```
   cargo run -q --release -- exec --log-rekey -o RekeyLimit=1M -c aes256-gcm@openssh.com --known-hosts lab/sshd/known_hosts -i lab/sshd/kavya_ed25519 -p 2222 127.0.0.1 cat "$PWD/lab/out/ch15/big5.bin" > lab/out/ch15/copy.bin
   shasum -a 256 lab/out/ch15/big5.bin lab/out/ch15/copy.bin
   grep 'kex: client->server cipher' lab/sshd/sshd.log | tail -n 1
   ```

4. The Mac's ssh against conch-server, aes256-gcm, conch-server starting
   the key changes. First conch-server's host key, who may log in, and the
   Mac's known_hosts line for it (as in chapter 14's step 5):

   ```
   cargo run -q --release -- keygen -f lab/out/ch15/host_ed25519 -C sanwer-box
   cat lab/sshd/client_ed25519.pub lab/sshd/kavya_ed25519.pub > lab/out/ch15/authorized_keys
   echo "[127.0.0.1]:2223 $(cut -d ' ' -f 1,2 lab/out/ch15/host_ed25519.pub)" > lab/out/ch15/known_hosts
   ```

   Then conch-server in a second terminal (it listens on 2223; its log
   goes to `server.log`), and the copy in the first; stop conch-server with
   Ctrl-C afterwards:

   ```
   cargo run -q --release -- server --log-rekey -o Ciphers=chacha20-poly1305@openssh.com,aes256-gcm@openssh.com -o RekeyLimit=1M --host-key lab/out/ch15/host_ed25519 --authorized-keys lab/out/ch15/authorized_keys 2>server.log
   ssh -F lab/sshd/ssh_config -o UserKnownHostsFile="$PWD/lab/out/ch15/known_hosts" -p 2223 -c aes256-gcm@openssh.com lab cat "$PWD/lab/out/ch15/big5.bin" > lab/out/ch15/copy.bin
   shasum -a 256 lab/out/ch15/big5.bin lab/out/ch15/copy.bin
   grep -E '^-- new keys|waited' server.log
   ```

5. Speed: seal and open in memory, then one copy of the 5 MiB file with
   each program, timed (run.sh timed a 32 MiB file five times each; the
   chapter quotes those). The copy times the program cargo built,
   `../target/release/conch`, not `cargo run`, whose own start-up would be
   in the time:

   ```
   cargo run -q --release -- speed
   time ../target/release/conch exec -c aes256-gcm@openssh.com --known-hosts lab/sshd/known_hosts -i lab/sshd/kavya_ed25519 -p 2222 127.0.0.1 cat "$PWD/lab/out/ch15/big5.bin" > /dev/null
   time ssh -F lab/sshd/ssh_config -c aes256-gcm@openssh.com lab cat "$PWD/lab/out/ch15/big5.bin" > /dev/null
   ```

6. The fuzzer, on conch's parsers and then on Dhruv's:

   ```
   cargo run -q --release -- fuzz
   cargo run -q --release -- fuzz --dhruv --cases 20000
   ```

7. A dropped link. In one terminal, the tap; in a second, a session that
   sends keepalives every 5 seconds and then waits; about three seconds
   after its login, pause the tap from a third terminal, and wait about 20
   seconds:

   ```
   cargo run -q --release -- tap 2230 2222
   cargo run -q --release -- exec --log-rekey -o ServerAliveInterval=5 -o ServerAliveCountMax=3 --known-hosts lab/sshd/known_hosts -i lab/sshd/kavya_ed25519 --host-key-alias '[127.0.0.1]:2222' -p 2230 127.0.0.1 sleep 45
   pkill -STOP -f 'conch tap 2230'
   ```

   The second terminal prints three keepalive lines and then the
   `Timeout` error; the `+... ms` times depend on when you paused the tap.
   Afterwards: `pkill -KILL -f 'conch tap 2230'`. Without the two `-o`
   settings, nothing notices.

8. What Nikhil sees: the tap between the Mac's ssh and the lab sshd, the
   ledger fetched with each cipher (the tap prints the login table when the
   connection ends), then ten quiet seconds with a keepalive every 2:

   ```
   cargo run -q --release -- tap 2230 2222
   ssh -F lab/sshd/ssh_config -p 2230 -o HostKeyAlias='[127.0.0.1]:2222' -c aes256-gcm@openssh.com lab cat "$PWD/ch01-what-nikhil-sees/sanwer/ledger-2026-12-14.csv"
   ssh -F lab/sshd/ssh_config -p 2230 -o HostKeyAlias='[127.0.0.1]:2222' -c chacha20-poly1305@openssh.com lab cat "$PWD/ch01-what-nikhil-sees/sanwer/ledger-2026-12-14.csv"
   ssh -F lab/sshd/ssh_config -p 2230 -o HostKeyAlias='[127.0.0.1]:2222' -o ServerAliveInterval=2 lab sleep 10
   ```

   The tap serves one connection; start it again before each `ssh`. The
   `ssh` lines print the ledger itself (run.sh compared it with `cmp`). Rows
   9 and 10 of the table, and its totals, can differ from the book's with
   the folder your copy sits in (as in chapter 14).

9. Clean up: the big file and its copy, only once the last copy compared
   equal (`cmp` prints nothing and the `rm` runs):

   ```
   cmp lab/out/ch15/big5.bin lab/out/ch15/copy.bin && rm lab/out/ch15/big5.bin lab/out/ch15/copy.bin
   ```
