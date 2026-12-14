# War stories, chapter 6

## The lab VM's sshd would not start: "Missing privilege separation directory"

What happened: the first `sh code/lab/setup.sh vm` (2026-12-14) made the VM, installed the tools and the account,
then stopped in its `sshd` part with exit status 255. `sshd -t`, the config check run before the service starts,
printed `Missing privilege separation directory: /run/sshd`.

The cause, proved: Ubuntu 26.04 starts its own sshd from a systemd socket, so `/run/sshd` (the empty folder
OpenSSH's unprivileged half is locked into) is made only when the first connection arrives. On a VM that nobody has
logged in to over SSH, it does not exist yet. `ls -d /run/sshd` inside the VM: no such file; after `install -d -m
0755 /run/sshd`, `sshd -t` printed nothing and the `conch-lab-sshd` unit started.

The fix: `code/lab/inside-lab-vm-setup.sh`, part `sshd`, makes the folder before the check. The parts `account sshd
versions` were then run again; the VM's sshd answered on the Mac's 127.0.0.1:2250 with
`SSH-2.0-OpenSSH_10.2p1 Ubuntu-2ubuntu3.8`.

## The research said 32 rounds; the Mac's file says 24

`research/demand-and-facts.md` gives bcrypt's default as 32 rounds, from `sshkey.c` at V_10_6_P2. A key made with a
passphrase by the Mac's own `ssh-keygen` (OpenSSH_10.5p1) carries 24 in its kdfoptions, and conch's refusal prints
the 24 it read (`results/raw/ch06-locked.txt`). The chapter quotes only the measured 24, for the Mac's 10.5p1.

## The login name in the hex

The lab sshd runs as the reader, so a publickey login to it must name the reader's own account. The first saved
run had the login in the text and again, as bytes, in the hex dump of the request. `scrub.py` writes the name as
`<you>` and its bytes as `??`, keeping each hex line as long as it was; `run.sh` refuses any results file that still
names the login.
