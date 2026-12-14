# Chapter 10: Tunnels (port forwarding)

conch at tag `ch10` (version 0.10.0) adds tunnels to `conch exec`:

- `-N` with one or more of:
  - `-L [127.0.0.1:]PORT:HOST:HOSTPORT`: conch listens on 127.0.0.1:PORT;
    each call there becomes a "direct-tcpip" channel, and the server connects
    to HOST:HOSTPORT from its side.
  - `-R [BIND:]PORT:HOST:HOSTPORT`: conch asks the server to listen on
    BIND:PORT ("tcpip-forward"; BIND defaults to 127.0.0.1); each call there
    comes back as a "forwarded-tcpip" channel, and conch connects to
    HOST:HOSTPORT on its own side. conch refuses a forwarded-tcpip for a port
    it did not ask for.
  - `-D [127.0.0.1:]PORT`: a small SOCKS5 server on 127.0.0.1:PORT (version
    5, no password, CONNECT only); each program's request becomes a
    direct-tcpip channel.
- `-J [USER@]HOST[:PORT]`: the jump host. conch logs in to HOST, opens one
  direct-tcpip channel to the target, and runs the target's whole login
  inside that channel. The same `-i` key and `--known-hosts` file serve both
  logins.

conch listens on 127.0.0.1 only. `conch server` (chapter 9) now answers
"tcpip-forward" (it too listens on 127.0.0.1 only) and "direct-tcpip" (to
127.0.0.1 or localhost only), so the Mac's own `ssh -L` and `ssh -R` work
against it.

New modules in `conch/src/`: `forward.rs` (the messages and the -L/-R/-J
parsers), `socks.rs` (SOCKS5) and `tunnel.rs` (the loop that carries calls).
`connect.rs` gained `login_over`, a login over any pair of byte streams (the
jump uses it), and its log a `watcher` name; `server.rs` gained the two
forwarding requests and channels that carry a TCP connection; `main.rs` the
new options.

Files here:

- `byhand.py`: every number the chapter works by hand, in its order
  (`python3 code/ch10-tunnels/byhand.py --answers` adds the Your turn
  answers). Optional; Python's standard library only.
- `sanwer-box.sh`: Lakhan's box, played by the lab VM `conch-lab`. Run on the
  Mac; it works inside the VM through `limactl` (`sudo` there only, to act
  as the lab account `lakhan`). `setup`, `server`, `tunnel [PORT]`, `stop`,
  `log NAME`: its first lines say what each does.
- `run.sh`: reruns every output the chapter quotes into
  `results/raw/ch10-*.txt` and checks them (from the `ssh-book` folder:
  `sh code/ch10-tunnels/run.sh`). It starts the VM if it is stopped and stops
  it again at the end. The chapter does not ask you to run it.

conch for the box is built **inside the VM**: `setup` copies this checkout
into the VM (`sh code/lab/linux-box.sh run`, chapter 6's script) and builds
it there, a Linux build for the VM's own processor with the VM's own Rust. `setup` does it
and installs `/usr/local/bin/conch` there. The first build takes a few
minutes.

The two machines. The Mac is head office (and, in the story, Kavya's
laptop too: both run on the one Mac). The lab VM is Lakhan's box. From
inside the VM the Mac is `host.lima.internal`; from the Mac, the VM's own
address cannot be called (step 2). Lima brings the VM's ports 2250 to 2259
to the Mac; this chapter uses none of them: the tunnel is the way in.

What differs on your machine: the host keys made in the VM and their
fingerprints, the VM's own address, the times, and the TCP ports the system
picks (written `...`; the jump's, in step 8, is always 0). The sizes do
not, except that the page in step 4 sometimes comes in one piece (241
bytes, 276 on the wire) instead of two (182 and 59). Ports: the page 2290, head office's
end of the box's tunnel 2291, -L 2292, -D 2293, the Mac's `ssh -L` and `-R`
2294 and 2295, Dhruv's 2296, the plain tap 2297, a second conch-server 2298,
Nikhil's tap 2230.

The steps run in the `code` folder, with the lab sshd running (`sh
lab/lab-sshd.sh start`; on a port other than 2222, type yours wherever a
step says 2222) and the VM running (`sh lab/linux-box.sh start`;
`sh lab/linux-box.sh status` shows whether it runs). The VM is needed for
steps 2 to 9 and stopped after step 9. Kavya's key is chapter 6's
(`lab/sshd/kavya_ed25519`, in the lab sshd's authorized_keys).

Three terminal windows: the page (step 1) in one of its own, open all
chapter; "the first window" for the commands that keep running (`conch
exec -N`, the box's tunnel in the VM); "the second window" for `curl`,
`lsof` and the commands that end by themselves. Type your own login on the
Mac (`whoami` prints it) wherever `<you>` stands.

```
# Step 1 (10.2): the evening's rates, a page only this Mac can reach
mkdir -p lab/out/ch10/www
printf 'evening rates, 14 December 2026\nfat 3.5%%: Rs 31.50 a litre\n' \
  >lab/out/ch10/www/rates.txt
(cd lab/out/ch10/www && python3 -m http.server --bind 127.0.0.1 2290)
#   (in the page's own window; Ctrl-C stops it at the end)

# Step 2 (10.1): the wall. From the Mac, the box's address does not answer;
# from the box, the Mac does.
limactl shell conch-lab hostname -I
# 192.168.5.15: the first address hostname -I printed
nc -v -z -w 3 192.168.5.15 2223
limactl shell conch-lab sh -c 'getent hosts host.lima.internal'
# the lab sshd's first 22 bytes
limactl shell conch-lab bash -c 'exec 3<>/dev/tcp/host.lima.internal/2222;
  head -c 22 <&3 | od -c | head -2'

# Step 3 (10.2): the box: conch built in the VM, keys, conch-server
sh ch10-tunnels/sanwer-box.sh setup
sh ch10-tunnels/sanwer-box.sh server

# Step 4 (10.3): -L in the first window, and curl through it in the second
cargo run -q --release -- exec -N --log -L 2292:127.0.0.1:2290 \
  --known-hosts lab/sshd/known_hosts -i lab/sshd/kavya_ed25519 \
  -p 2222 127.0.0.1 2>L.log
curl -s http://127.0.0.1:2292/rates.txt
#   (Ctrl-C stops conch; L.log holds its log)

# Step 5 (10.4): the box calls head office. In the first window, Ctrl-C
# stops step 4's conch; `limactl shell conch-lab` opens a shell in the VM;
# there, from any folder:
sudo -u lakhan -H sh -c 'cd && conch exec -N --log \
  -R 2291:127.0.0.1:2223 --known-hosts conch/known_hosts \
  --host-key-alias "[host.lima.internal]:2222" -i conch/box_ed25519 \
  -l <you> -p 2222 host.lima.internal 2>conch/tunnel.log'
#   (<you> is your login on the Mac. It runs until Ctrl-C. Leave it up
#   for step 6, then: Ctrl-C, `exit` to leave the VM, and on the Mac
#   `sh ch10-tunnels/sanwer-box.sh tunnel`, which runs the same command
#   in the VM in the background, for steps 7 and 8)

# Step 6 (10.4): Kavya reaches the box through head office's 2291
# (in the second window, while step 5's tunnel runs)
cargo run -q --release -- exec --known-hosts lab/out/ch10/known_hosts \
  --host-key-alias sanwer-box -i lab/sshd/kavya_ed25519 -p 2291 \
  lakhan@127.0.0.1 'uname -sm; head -4 ledger-2026-12-14.csv'
# the box's log, head office's, and who listens on 2291
sh ch10-tunnels/sanwer-box.sh log tunnel
grep -E 'tcpip-forward|forwarded-tcpip|forwarding' lab/sshd/sshd.log
lsof -nP -iTCP:2291 -sTCP:LISTEN

# Step 7 (10.5): -D in the first window, and curl through it in the second
cargo run -q --release -- exec -N --log -D 2293 \
  --known-hosts lab/sshd/known_hosts -i lab/sshd/kavya_ed25519 \
  -p 2222 127.0.0.1 2>D.log
curl -s --socks5-hostname 127.0.0.1:2293 http://localhost:2290/rates.txt

# Step 8 (10.6): -J, head office's sshd as the jump host (first window,
# after Ctrl-C has stopped step 7's conch); then OpenSSH's ssh
cargo run -q --release -- exec --log -J <you>@127.0.0.1:2222 \
  --known-hosts lab/out/ch10/known_hosts --host-key-alias sanwer-box \
  -i lab/sshd/kavya_ed25519 -p 2291 lakhan@127.0.0.1 \
  'head -4 ledger-2026-12-14.csv' 2>J.log
ssh -F lab/sshd/ssh_config -o UserKnownHostsFile=lab/out/ch10/known_hosts \
  -o HostKeyAlias=sanwer-box -i lab/sshd/kavya_ed25519 -J lab -p 2291 \
  lakhan@127.0.0.1 'head -2 ledger-2026-12-14.csv'

# Step 9 (10.7): Dhruv's 0.0.0.0, with the box's key (refused) and with
# Kavya's (only 127.0.0.1 and ::1 listen)
# the box's tunnel holds 2291; this stops it, and conch-server in the VM
sh ch10-tunnels/sanwer-box.sh stop
limactl shell conch-lab sudo -u lakhan -H sh -c 'cd && conch exec -N \
  -R 0.0.0.0:2291:127.0.0.1:2223 --known-hosts conch/known_hosts \
  --host-key-alias "[host.lima.internal]:2222" -i conch/box_ed25519 \
  -l <you> -p 2222 host.lima.internal'
cargo run -q --release -- exec -N -R 0.0.0.0:2296:127.0.0.1:2290 \
  --known-hosts lab/sshd/known_hosts -i lab/sshd/kavya_ed25519 \
  -p 2222 127.0.0.1
# in a second window:
lsof -nP -iTCP:2296 -sTCP:LISTEN
# (Ctrl-C stops it after lsof.) The box's key asked to run a command
# (its forced command answers instead):
limactl shell conch-lab sudo -u lakhan -H sh -c 'cd && conch exec \
  --known-hosts conch/known_hosts \
  --host-key-alias "[host.lima.internal]:2222" -i conch/box_ed25519 \
  -l <you> -p 2222 host.lima.internal uname -a'
# The box's key asked for -L into head office (refused: permitopen;
# conch in the first window, curl in the second, then Ctrl-C)
limactl shell conch-lab sudo -u lakhan -H sh -c 'cd && conch exec -N \
  -L 2299:127.0.0.1:2290 --known-hosts conch/known_hosts \
  --host-key-alias "[host.lima.internal]:2222" -i conch/box_ed25519 \
  -l <you> -p 2222 host.lima.internal'
limactl shell conch-lab curl -s -m 3 http://127.0.0.1:2299/rates.txt
# head office's side
grep -E 'authorized_keys|denied' lab/sshd/sshd.log

# After step 9 the box is not needed: stop its programs and the VM
sh ch10-tunnels/sanwer-box.sh stop
sh lab/linux-box.sh stop

# Step 10 (10.8): the Mac's own ssh against conch-server, -L and -R.
# Three commands make a host key and two files for a second conch-server
# on 2298 (keygen refuses to write over a key file that is already there;
# the second time, that message is harmless):
cargo run -q --release -- keygen -f lab/out/ch10/host_ed25519 \
  -C head-office-box
cat lab/sshd/client_ed25519.pub lab/sshd/kavya_ed25519.pub \
  >lab/out/ch10/authorized_keys
echo "[127.0.0.1]:2298 $(cut -d ' ' -f 1,2 lab/out/ch10/host_ed25519.pub)" \
  >lab/out/ch10/known_hosts_server
# the server, in the first window (it ends after two logins):
cargo run -q --release -- server --log --host-key lab/out/ch10/host_ed25519 \
  --authorized-keys lab/out/ch10/authorized_keys --port 2298 --calls 2 \
  2>server.log
# in the second window:
ssh -F lab/sshd/ssh_config -o UserKnownHostsFile=lab/out/ch10/known_hosts_server \
  -p 2298 -f -N -o ExitOnForwardFailure=yes -L 2294:127.0.0.1:2290 lab
curl -s http://127.0.0.1:2294/rates.txt
pkill -f 'L 2294:127.0.0.1:2290'
ssh -F lab/sshd/ssh_config -o UserKnownHostsFile=lab/out/ch10/known_hosts_server \
  -p 2298 -f -N -o ExitOnForwardFailure=yes -R 2295:127.0.0.1:2290 lab
lsof -nP -iTCP:2295 -sTCP:LISTEN
curl -s http://127.0.0.1:2295/rates.txt
pkill -f 'R 2295:127.0.0.1:2290'

# At the end: Ctrl-C in the page's window stops the page; then
sh lab/lab-sshd.sh stop
```

Nikhil's view: `run.sh` puts `conch tap 2230 2222 --capture FILE` between
Kavya's laptop and head office for step 4, and between the box and head
office for steps 5 and 6 (`sanwer-box.sh tunnel 2230`), then counts the
ledger's and the page's words in the capture: 0 each time.
