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
picks (written `...`). The sizes do not. Ports: the page 2290, head office's
end of the box's tunnel 2291, -L 2292, -D 2293, the Mac's `ssh -L` and `-R`
2294 and 2295, Dhruv's 2296, the plain tap 2297, a second conch-server 2298,
Nikhil's tap 2230.

The steps run in the `code` folder, with the lab sshd running (`sh
lab/lab-sshd.sh start`) and the VM running (`sh lab/linux-box.sh start`).
Kavya's key is chapter 6's (`lab/sshd/kavya_ed25519`, in the lab sshd's
authorized_keys).

```
# Step 1 (10.2): the evening's rates, a page only this Mac can reach
mkdir -p lab/out/ch10/www
printf 'evening rates, 14 December 2026\nfat 3.5%%: Rs 31.50 a litre\n' \
  >lab/out/ch10/www/rates.txt
(cd lab/out/ch10/www && python3 -m http.server --bind 127.0.0.1 2290)
#   (in a second window; Ctrl-C stops it at the end)

# Step 2 (10.1): the wall. From the Mac, the box's address does not answer;
# from the box, the Mac does.
limactl shell conch-lab hostname -I
nc -v -z -w 3 192.168.5.15 2223        # the first address hostname -I printed
limactl shell conch-lab sh -c 'getent hosts host.lima.internal'

# Step 3 (10.2): the box: conch built in the VM, keys, conch-server
sh ch10-tunnels/sanwer-box.sh setup
sh ch10-tunnels/sanwer-box.sh server

# Step 4 (10.3): -L, and curl through it (curl in a second window)
cargo run -q --release -- exec -N --log -L 2292:127.0.0.1:2290 \
  --known-hosts lab/sshd/known_hosts -i lab/sshd/kavya_ed25519 \
  -p 2222 127.0.0.1 2>L.log
curl -s http://127.0.0.1:2292/rates.txt
#   (Ctrl-C stops conch; L.log holds its log)

# Step 5 (10.4): the box calls head office. In the VM (limactl shell
# conch-lab), from any folder:
sudo -u lakhan -H sh -c 'cd && conch exec -N --log \
  -R 2291:127.0.0.1:2223 --known-hosts conch/known_hosts \
  --host-key-alias "[host.lima.internal]:2222" -i conch/box_ed25519 \
  -l <you> -p 2222 host.lima.internal 2>conch/tunnel.log'
#   (<you> is your login on the Mac; `sh ch10-tunnels/sanwer-box.sh tunnel`
#   does the same in the background)

# Step 6 (10.4): Kavya reaches the box through head office's 2291
cargo run -q --release -- exec --known-hosts lab/out/ch10/known_hosts \
  --host-key-alias sanwer-box -i lab/sshd/kavya_ed25519 -p 2291 \
  lakhan@127.0.0.1 'uname -sm; head -4 ledger-2026-12-14.csv'

# Step 7 (10.5): -D, and curl asking for localhost:2290 through it
cargo run -q --release -- exec -N --log -D 2293 \
  --known-hosts lab/sshd/known_hosts -i lab/sshd/kavya_ed25519 \
  -p 2222 127.0.0.1 2>D.log
curl -s --socks5-hostname 127.0.0.1:2293 http://localhost:2290/rates.txt

# Step 8 (10.6): -J, head office's sshd as the jump host; then OpenSSH's ssh
cargo run -q --release -- exec --log -J <you>@127.0.0.1:2222 \
  --known-hosts lab/out/ch10/known_hosts --host-key-alias sanwer-box \
  -i lab/sshd/kavya_ed25519 -p 2291 lakhan@127.0.0.1 \
  'head -4 ledger-2026-12-14.csv' 2>J.log
ssh -F lab/sshd/ssh_config -o UserKnownHostsFile=lab/out/ch10/known_hosts \
  -o HostKeyAlias=sanwer-box -i lab/sshd/kavya_ed25519 -J lab -p 2291 \
  lakhan@127.0.0.1 'head -2 ledger-2026-12-14.csv'

# Step 9 (10.7): Dhruv's 0.0.0.0, with the box's key (refused) and with
# Kavya's (only 127.0.0.1 and ::1 listen)
sh ch10-tunnels/sanwer-box.sh stop      # the box's tunnel holds 2291
limactl shell conch-lab sudo -u lakhan -H sh -c 'cd && conch exec -N \
  -R 0.0.0.0:2291:127.0.0.1:2223 --known-hosts conch/known_hosts \
  --host-key-alias "[host.lima.internal]:2222" -i conch/box_ed25519 \
  -l <you> -p 2222 host.lima.internal'
cargo run -q --release -- exec -N -R 0.0.0.0:2296:127.0.0.1:2290 \
  --known-hosts lab/sshd/known_hosts -i lab/sshd/kavya_ed25519 \
  -p 2222 127.0.0.1
lsof -nP -iTCP:2296 -sTCP:LISTEN        # in a second window
# The box's key asked for -L into head office (refused: permitopen)
limactl shell conch-lab sudo -u lakhan -H sh -c 'cd && conch exec -N \
  -L 2299:127.0.0.1:2290 --known-hosts conch/known_hosts \
  --host-key-alias "[host.lima.internal]:2222" -i conch/box_ed25519 \
  -l <you> -p 2222 host.lima.internal'
limactl shell conch-lab curl -s -m 3 http://127.0.0.1:2299/rates.txt

# Step 10 (10.8): the Mac's own ssh against conch-server, -L and -R
# (run.sh makes lab/out/ch10/host_ed25519, authorized_keys and
# known_hosts_server for a conch-server on 2298 and runs both)

# At the end
sh ch10-tunnels/sanwer-box.sh stop
sh lab/linux-box.sh stop
sh lab/lab-sshd.sh stop
```

Nikhil's view: `run.sh` puts `conch tap 2230 2222 --capture FILE` between
Kavya's laptop and head office for step 4, and between the box and head
office for steps 5 and 6 (`sanwer-box.sh tunnel 2230`), then counts the
ledger's and the page's words in the capture: 0 each time.
