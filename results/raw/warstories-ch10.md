# Chapter 10: what went wrong while writing it

## The box's key could open -L into head office

The first authorized_keys line for the box's key was
`restrict,port-forwarding,permitlisten="127.0.0.1:2291",command="echo this key only opens a tunnel"`.
The test: as lakhan in the VM, `conch exec -N -L 2299:127.0.0.1:2290 ... -i conch/box_ed25519 ... host.lima.internal`,
then `curl -s -m 3 http://127.0.0.1:2299/rates.txt` in the VM. It printed:

```
evening rates, 14 December 2026
fat 3.5%: Rs 31.50 a litre
curl rc=0
```

Cause: `port-forwarding` undoes `restrict` for forwarding in both directions; `permitlisten` limits only `-R`.
A copy of the box's key could have reached any port on head office's machine, and any machine head office reaches.

## permitopen="none" is not an authorized_keys option

Adding `permitopen="none"` made sshd refuse the box's key entirely. conch printed
`conch: error: the box said no to <you>'s key (type 51); methods that can continue: publickey`, and the lab sshd's
log said:

```
debug1: <code folder>/lab/sshd/authorized_keys:3: bad key options: invalid permission port
```

(`PermitOpen none` exists in sshd_config, not in authorized_keys.) The fix in `sanwer-box.sh`:
`permitopen="127.0.0.1:2291"`, the tunnel's own end. The same test then gave `curl rc=56`, conch printed
`the box would not connect -L, to 127.0.0.1:2290 (reason 1): open failed`, and sshd logged
`Received request from 127.0.0.1 port ... to connect to host 127.0.0.1 port 2290, but the request was denied.`
run.sh now checks that line (`results/raw/ch10-dhruv-box.txt`). `setup` replaces an older line for the same key.

## "the box" in the log, when the box is the client

conch's client log called the server "the box" in every chapter. In `-R`, Lakhan's box is the client and head office
the server, and the box's own log read "the box said yes" about head office. The tunnel messages now say "the
server" ("the server said yes to 127.0.0.1:2291").

## pkill -f killed its own shell

`sanwer-box.sh stop` first used `pkill -f "conch exec -N"` inside `sh -c "..."`; the pattern matched the `sh -c`
command line itself, so the stop killed its own shell and left the tunnel running. It now uses pidfiles.

## timed out, not refused

From the Mac, `nc -v -z -w 3 192.168.5.15 2223` waited the full 3 seconds ("Operation timed out"): no machine
answered at all. A refusal would have come back at once. conch-server in the VM listens on 127.0.0.1 only, so even
a route to the VM would have ended in a refusal.
