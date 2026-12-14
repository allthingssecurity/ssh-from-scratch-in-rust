# Chapter 13: Forty boxes, one signature (certificates)

conch at tag `ch13` (version 0.13.0) adds certificates
(draft-ietf-sshm-cert-03; OpenSSH's name for the Ed25519 one is
`ssh-ed25519-cert-v01@openssh.com`), on both sides:

- `conch cert sign --ca CAKEY -I KEY_ID [-n NAME,...] [--host] [-V VALIDITY]
  [-z SERIAL] [-O OPTION]... FILE.pub`: signs FILE.pub with the CA's key,
  as `ssh-keygen -s` does, and writes FILE-cert.pub. VALIDITY is
  ssh-keygen's: `-5m:+13w` (from five minutes ago to 13 weeks from now),
  `20261201Z:20261213Z` (dates in UTC; conch reads no other time zone),
  `always:forever`. A user certificate gets ssh-keygen's five extensions;
  `-O clear` drops them, `-O permit-pty` adds one back, and
  `-O force-command=CMD` and `-O source-address=LIST` add the two critical
  options. The nonce comes from `CONCH_SEED` when it is set, and "now" from
  `CONCH_NOW` (seconds since 1970) when it is set.
- `conch cert show FILE`: prints the same lines as
  `TZ=UTC ssh-keygen -L -f FILE` (step 1 compares the two with `diff`).
- `conch cert check --ca CA.pub [--host] --name NAME [--from ADDR] FILE`:
  the checks a box makes, in the draft's order (section 3.1).
- `conch exec` and `conch sftp`: `--cert FILE` shows the certificate in
  place of the bare key. With an `@cert-authority` line for the box in the
  known_hosts file, conch asks the box for its host certificate first and
  checks it.
- `conch server`: `--host-cert FILE`, `--trusted-user-ca FILE`,
  `--principals FILE` and `--revoked-keys FILE`, OpenSSH's
  HostCertificate, TrustedUserCAKeys, AuthorizedPrincipalsFile and
  RevokedKeys (a plain list of public keys). conch-server refuses a user
  certificate with force-command (it does not run forced commands) and
  reads none of the extensions.

New module in `conch/src/`: `cert.rs`. `known_hosts.rs` reads
`@cert-authority` lines, `userauth.rs` signs a request for any key name,
`connect.rs` and `server.rs` show and check certificates, and `main.rs`
has the new command and flags.

Files here:

- `byhand.py`: every number the chapter works by hand, in its order
  (`python3 code/ch13-certificates/byhand.py --answers` adds the Your turn
  answers), and, given a `-cert.pub` file, that certificate field by field.
  Optional; Python's standard library only.
- `run.sh`: reruns every output the chapter quotes into
  `results/raw/ch13-*.txt` and checks them (from the `ssh-book` folder:
  `sh code/ch13-certificates/run.sh`). The chapter does not ask you to run
  it. It sets `CONCH_SEED` and `CONCH_NOW` (2026-12-14T00:00:00 UTC), so
  conch's certificates carry the book's dates.

What differs on your machine: every key (`conch keygen` and `ssh-keygen`
take the operating system's random numbers), so every fingerprint and
signature; the nonce of each certificate conch signs (unless you set
`CONCH_SEED`); every date in a certificate, which counts from your clock;
the times in the logs, in `--log` and in the tap's lines; the dates
`ssh -v` prints, which are in your Mac's time zone; and the size of a
login request, which holds your login name (8 bytes more or less, in
steps of 8).

The steps run in the `code` folder. Stop the lab sshd before step 2 (step 2
starts OpenSSH's sshd with the lab's settings and four more lines, in its
place, on the lab's port: 2222, or the one you chose with `LAB_SSHD_PORT`
in chapter 1; on another port, type yours wherever a step says 2222);
conch-server listens on port 2223 (step 4, in a second terminal window)
and the tap on 2230 (step 8, a third window). Every key and setting lives
in `lab/out/ch13/`; `~/.ssh` is never read.

```
# Step 1 (13.3): the cooperative's CA, Kavya's key and her certificate;
# OpenSSH reads it, and conch prints the same lines
mkdir -p lab/out/ch13
cargo run -q --release -- keygen -f lab/out/ch13/ca -C coop-ca
cargo run -q --release -- keygen -f lab/out/ch13/kavya -C kavya@head-office
cargo run -q --release -- cert sign --ca lab/out/ch13/ca -I kavya@head-office \
  -n kavya -V -5m:+13w -z 1 lab/out/ch13/kavya.pub
wc -c lab/out/ch13/kavya-cert.pub
TZ=UTC ssh-keygen -L -f lab/out/ch13/kavya-cert.pub
cargo run -q --release -- cert show lab/out/ch13/kavya-cert.pub \
  >lab/out/ch13/conch-L.txt
TZ=UTC ssh-keygen -L -f lab/out/ch13/kavya-cert.pub |
  diff - lab/out/ch13/conch-L.txt && echo same
python3 ch13-certificates/byhand.py lab/out/ch13/kavya-cert.pub

# Step 2 (13.4): host certificates for the Sanwer box (the lab sshd's own
# host key) and the Depalpur box (conch-server, a key of its own); the
# box's settings; the one known_hosts line; the Mac's ssh settings
# (the first start makes the lab's keys; the stop frees its port)
sh lab/lab-sshd.sh start && sh lab/lab-sshd.sh stop
cp lab/sshd/host_ed25519.pub lab/out/ch13/sanwer_host.pub
cargo run -q --release -- cert sign --ca lab/out/ch13/ca --host \
  -I sanwer-box -n sanwer.coop.example -V -5m:+52w -z 2 \
  lab/out/ch13/sanwer_host.pub
cargo run -q --release -- keygen -f lab/out/ch13/depalpur_host -C depalpur-box
cargo run -q --release -- cert sign --ca lab/out/ch13/ca --host \
  -I depalpur-box -n depalpur.coop.example -V -5m:+52w -z 3 \
  lab/out/ch13/depalpur_host.pub
printf 'kavya\ndhruv\n' >lab/out/ch13/principals
: >lab/out/ch13/revoked_keys
sed 's|^AuthorizedKeysFile .*|AuthorizedKeysFile none|' lab/sshd/sshd_config \
  >lab/out/ch13/sshd_config
cat >>lab/out/ch13/sshd_config <<EOF
HostCertificate "$PWD/lab/out/ch13/sanwer_host-cert.pub"
TrustedUserCAKeys "$PWD/lab/out/ch13/ca.pub"
AuthorizedPrincipalsFile "$PWD/lab/out/ch13/principals"
RevokedKeys "$PWD/lab/out/ch13/revoked_keys"
EOF
diff lab/sshd/sshd_config lab/out/ch13/sshd_config
echo "@cert-authority *.coop.example $(cat lab/out/ch13/ca.pub)" \
  >lab/out/ch13/known_hosts
cat lab/out/ch13/known_hosts
wc -c <lab/out/ch13/known_hosts
cat >lab/out/ch13/ssh_config <<EOF
Host sanwer.coop.example
  HostName 127.0.0.1
  Port $(cat lab/sshd/port 2>/dev/null || echo 2222)
  HostKeyAlias sanwer.coop.example
Host depalpur.coop.example
  HostName 127.0.0.1
  Port 2223
  HostKeyAlias depalpur.coop.example
Host *
  IdentitiesOnly yes
  IdentityAgent none
  UserKnownHostsFile "$PWD/lab/out/ch13/known_hosts"
  GlobalKnownHostsFile /dev/null
  StrictHostKeyChecking yes
  UpdateHostKeys no
  ControlMaster no
  ControlPath none
EOF
/usr/sbin/sshd -f "$PWD/lab/out/ch13/sshd_config" -E "$PWD/lab/sshd/sshd.log"

# Step 3 (13.4): the Mac's ssh to the Sanwer box. ssh finds
# kavya-cert.pub next to kavya by itself.
ssh -v -F lab/out/ch13/ssh_config -i lab/out/ch13/kavya sanwer.coop.example \
  uname -sm 2>&1 | grep -E \
  'host key algorithm|Server host certificate|is known|Authenticated|^Darwin|^Linux'
grep -E 'Accepted certificate|Accepted publickey' lab/sshd/sshd.log | tail -n 2

# Step 4 (13.4): conch-server as the Depalpur box, in window 2 (leave it
# running for steps 5 to 7; Ctrl-C stops it)
cargo run -q --release -- server --host-key lab/out/ch13/depalpur_host \
  --host-cert lab/out/ch13/depalpur_host-cert.pub \
  --authorized-keys /dev/null --trusted-user-ca lab/out/ch13/ca.pub \
  --principals lab/out/ch13/principals
# back in window 1:
ssh -v -F lab/out/ch13/ssh_config -i lab/out/ch13/kavya depalpur.coop.example \
  uname -sm 2>&1 | grep -E \
  'host key algorithm|Server host certificate|is known|Authenticated|^Darwin|^Linux'

# Step 5 (13.5): conch's client with Kavya's certificate, to the Sanwer box,
# then without it (the box has no authorized_keys: refused), then to the
# Depalpur box
cargo run -q --release -- exec --log --known-hosts lab/out/ch13/known_hosts \
  --host-key-alias sanwer.coop.example -i lab/out/ch13/kavya \
  --cert lab/out/ch13/kavya-cert.pub -p 2222 127.0.0.1 uname -sm
grep -E 'Accepted certificate|Accepted publickey' lab/sshd/sshd.log | tail -n 2
cargo run -q --release -- exec --known-hosts lab/out/ch13/known_hosts \
  --host-key-alias sanwer.coop.example -i lab/out/ch13/kavya \
  -p 2222 127.0.0.1 uname -sm; echo "exit $?"
cargo run -q --release -- exec --log --known-hosts lab/out/ch13/known_hosts \
  --host-key-alias depalpur.coop.example -i lab/out/ch13/kavya \
  --cert lab/out/ch13/kavya-cert.pub -p 2223 127.0.0.1 uname -sm

# Step 6 (13.6): Dhruv's key and his certificates, signed by OpenSSH's
# ssh-keygen with the same CA key: the trial fortnight (over), then 13 weeks
ssh-keygen -q -t ed25519 -N '' -C dhruv@intern -f lab/out/ch13/dhruv
ssh-keygen -s lab/out/ch13/ca -I dhruv@intern -n dhruv \
  -V 20261201Z:20261213Z -z 7 lab/out/ch13/dhruv.pub
cargo run -q --release -- cert check --ca lab/out/ch13/ca.pub --name dhruv \
  lab/out/ch13/dhruv-cert.pub
ssh -F lab/out/ch13/ssh_config -i lab/out/ch13/dhruv depalpur.coop.example \
  uname -sm; echo "exit $?"
ssh -F lab/out/ch13/ssh_config -i lab/out/ch13/dhruv sanwer.coop.example \
  uname -sm; echo "exit $?"
grep Refusing lab/sshd/sshd.log | tail -n 1
ssh-keygen -s lab/out/ch13/ca -I dhruv@intern -n dhruv -V -5m:+13w -z 8 \
  lab/out/ch13/dhruv.pub
cargo run -q --release -- cert show lab/out/ch13/dhruv-cert.pub \
  >lab/out/ch13/conch-L.txt
TZ=UTC ssh-keygen -L -f lab/out/ch13/dhruv-cert.pub |
  diff - lab/out/ch13/conch-L.txt && echo same
ssh -F lab/out/ch13/ssh_config -i lab/out/ch13/dhruv depalpur.coop.example \
  uname -sm

# Step 7 (13.7): Dhruv's laptop is lost. His key goes on the revoked list.
cat lab/out/ch13/dhruv.pub >>lab/out/ch13/revoked_keys
# In window 2, Ctrl-C conch-server and start it again with the list:
cargo run -q --release -- server --host-key lab/out/ch13/depalpur_host \
  --host-cert lab/out/ch13/depalpur_host-cert.pub \
  --authorized-keys /dev/null --trusted-user-ca lab/out/ch13/ca.pub \
  --principals lab/out/ch13/principals \
  --revoked-keys lab/out/ch13/revoked_keys
# back in window 1:
ssh -F lab/out/ch13/ssh_config -i lab/out/ch13/dhruv sanwer.coop.example \
  uname -sm; echo "exit $?"
grep revoked lab/sshd/sshd.log | tail -n 1
ssh -F lab/out/ch13/ssh_config -i lab/out/ch13/dhruv depalpur.coop.example \
  uname -sm; echo "exit $?"
# Dhruv's way: a certificate that never ends, at a box that missed the
# list. In window 2, Ctrl-C conch-server and start it again with step 4's
# command, which has no --revoked-keys; then, in window 1:
ssh-keygen -s lab/out/ch13/ca -I dhruv@intern -n dhruv -V always:forever \
  -z 9 lab/out/ch13/dhruv.pub
TZ=UTC ssh-keygen -L -f lab/out/ch13/dhruv-cert.pub | grep Valid
ssh -F lab/out/ch13/ssh_config -i lab/out/ch13/dhruv depalpur.coop.example \
  uname -sm
# For the curious: a key revocation list (KRL), by serial number
printf 'serial: 8-9\n' >lab/out/ch13/krl.spec
ssh-keygen -k -f lab/out/ch13/revoked.krl -s lab/out/ch13/ca.pub \
  lab/out/ch13/krl.spec
wc -c lab/out/ch13/revoked.krl
ssh-keygen -Q -f lab/out/ch13/revoked.krl lab/out/ch13/dhruv-cert.pub \
  lab/out/ch13/kavya-cert.pub

# Step 8 (13.8): what Nikhil can read. In window 3:
cargo run -q --release -- tap 2230 2222 --capture lab/out/ch13/nikhil.cap
# in window 1, step 5's first command with -p 2230:
cargo run -q --release -- exec --known-hosts lab/out/ch13/known_hosts \
  --host-key-alias sanwer.coop.example -i lab/out/ch13/kavya \
  --cert lab/out/ch13/kavya-cert.pub -p 2230 127.0.0.1 uname -sm
grep -o -a -e sanwer-box -e sanwer.coop.example lab/out/ch13/nikhil.cap
grep -c -a kavya@head-office lab/out/ch13/nikhil.cap

# Step 9: put the lab back. Ctrl-C the tap in window 3 and conch-server
# in window 2. This stops the chapter's sshd (it uses the lab sshd's pid
# file); the next start writes the lab's own settings again.
sh lab/lab-sshd.sh stop
```

If something goes wrong:

| What you see | Why, and what to do |
|---|---|
| `lab-sshd: error: port 2222 is busy` or sshd's `Bind to port 2222 ... failed` in step 2 | The lab sshd is still running: `sh lab/lab-sshd.sh stop`, then step 2's last line again. |
| `Permission denied (publickey)` in step 3 | Look at `tail lab/sshd/sshd.log`. `Authentication refused: bad ownership or modes` means a folder above `lab/out/ch13` can be written by others (StrictModes); `Certificate invalid: not yet valid` means the box's clock is behind the CA's (the `-5m` in `-V` allows five minutes). |
| `conch: error: the host certificate of sanwer.coop.example: names ...` | The certificate does not carry the name conch was given in `--host-key-alias`. |
| `keygen: lab/out/ch13/ca: File exists` | conch keygen never writes over a key. To start again: `rm -f lab/out/ch13/*` (then step 1). |
