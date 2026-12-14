# Chapter 8: A real terminal (PTY)

conch at tag `ch08` (version 0.8.0) adds:

- to `conch exec`: `-t`, a terminal at the box. conch opens a "session"
  channel, sends a pty-req (RFC 4254 6.2) with your `TERM`, your
  window's size and your terminal's settings as 49 encoded terminal
  modes (RFC 4254 8), then "exec" with the command, or "shell" when no
  command is given (as `ssh` does). It puts your own terminal into raw
  mode and puts it back on every way out: a return, an error, a panic,
  and SIGTERM, SIGHUP, SIGINT and SIGQUIT. When the window changes size
  it sends a window-change (6.7). With `--log`, send the log to a file
  (`2>conch.log`), so it does not draw over the screen.
- three flags for the chapter's experiments: `--cooked` (Dhruv's idea:
  no raw mode), `--ctrl-c-as-signal` (Ctrl-C sent as RFC 4254 6.9's
  "signal" request instead of the byte 3) and `--panic-after MS` (a
  deliberate panic, to test the way out).
- `conch drive`: a person at a terminal, played by a program. It opens a
  pseudo-terminal of its own, starts a program on it, types the keys a
  script names, changes the window's size and prints the screen. Every
  terminal session in the chapter was recorded with it.

New modules in `conch/src/`: `pty.rs` (the pty-req, shell, window-change
and signal requests and the terminal-mode encoding: bytes only),
`term_unix.rs` (your terminal: termios, raw mode and the way back, the
window size, SIGWINCH), `terminal.rs` (the session), `pty_unix.rs`
(openpty and a program started on it), `screen.rs` (a small screen that
applies escape sequences) and `drive.rs`. `term_unix.rs` and
`pty_unix.rs` are the only files with `unsafe` code, each block with a
`// SAFETY:` comment. conch now depends on one crate, `libc`.
`main.rs` changed.

Files here:

- `byhand.py`: every number the chapter works by hand, in its order
  (`python3 code/ch08-terminal/byhand.py --answers` adds the Your turn
  answers). Optional; Python's standard library only.
- `keys/*.keys`: the scripts `conch drive` follows, one per recorded
  session.
- `run.sh`: reruns every output the chapter quotes into
  `results/raw/ch08-*.txt` and checks them (from the `ssh-book` folder:
  `sh code/ch08-terminal/run.sh`). The chapter does not ask you to run
  it. It starts and stops the lab sshd.

What differs on your machine: the numbers `top` prints, the times in the
logs, the pty's name (`/dev/ttys016` in the book), the process numbers,
and every sealed byte; the sizes, the screens of `vi` and the verdicts do
not. The lab sshd runs as you, so its log names your login; run.sh
writes it `<you>`.

The steps run in the `code` folder, with the lab sshd running (`sh
code/lab/lab-sshd.sh start`, from the `ssh-book` folder). Steps 1 to 7
need a terminal window: type them yourself. Kavya's key is chapter 6's
(README step 6 there makes it).

```
# Step 1 (8.4): the box's terminal, seen from inside; conch's log goes to stty.log
cargo run -q --release -- exec -t --log --known-hosts lab/sshd/known_hosts \
    -i lab/sshd/kavya_ed25519 -p 2222 127.0.0.1 \
    'tty; stty size; echo TERM=$TERM; stty -a | grep -o -E "speed [0-9]+ baud|'\
'intr = [^;]*|; erase = [^;]*|-?icanon|-?isig|-?echo "' 2>stty.log
# Step 2 (8.4): read conch's log from step 1: the pty-req and the box's yes
cat stty.log
# Step 3 (8.5): Dhruv's way: type q, then Ctrl-C. On a Linux box, top's
# options are -d 1 -p $$ in place of -s 1 -pid $$ (steps 3 to 5).
cargo run -q --release -- exec -t --cooked --log --known-hosts lab/sshd/known_hosts \
    -i lab/sshd/kavya_ed25519 -p 2222 127.0.0.1 'top -s 1 -pid $$' 2>top.log
# Step 4 (8.5): top through conch in raw mode; q quits it
cargo run -q --release -- exec -t --log --known-hosts lab/sshd/known_hosts \
    -i lab/sshd/kavya_ed25519 -p 2222 127.0.0.1 'top -s 1 -pid $$' 2>top.log
# Step 5 (8.6): a deliberate panic after 1.5 s; the terminal comes back
cargo run -q --release -- exec -t --panic-after 1500 --known-hosts lab/sshd/known_hosts \
    -i lab/sshd/kavya_ed25519 -p 2222 127.0.0.1 'top -s 1 -pid $$'
# Step 6 (8.7): a shell with a fixed prompt; type sleep 30, then Ctrl-C.
# Again with --ctrl-c-as-signal before --known-hosts: Ctrl-C does not
# stop the sleep. Wait for it: within 30 s the prompt comes back, and exit
# ends the session. Or close the window, or from a second window:
# kill $(pgrep -n conch)
cargo run -q --release -- exec -t --log --known-hosts lab/sshd/known_hosts \
    -i lab/sshd/kavya_ed25519 -p 2222 127.0.0.1 "env PS1='sanwer\$ ' /bin/sh -i" \
    2>byte.log
# Step 7 (8.8): vi on the ledger; drag the window's corner, then G, then :q
cargo run -q --release -- exec -t --log --known-hosts lab/sshd/known_hosts \
    -i lab/sshd/kavya_ed25519 -p 2222 127.0.0.1 \
    "cd $PWD/ch01-what-nikhil-sees/sanwer && vi --clean -n ledger-2026-12-14.csv" \
    2>vi.log
# Step 8 (8.3): the same vi run, played by conch drive (no keyboard)
cargo build -q --release
cargo run -q --release -- drive --size 48x12 \
  --keys ch08-terminal/keys/vi.keys --stderr vi.log -- \
  ../target/release/conch exec -t --log --known-hosts lab/sshd/known_hosts \
  -i lab/sshd/kavya_ed25519 -p 2222 127.0.0.1 \
  "cd $PWD/ch01-what-nikhil-sees/sanwer && vi --clean -n ledger-2026-12-14.csv"
# Step 9 (8.4, 8.7, 8.8): what the lab sshd wrote about the terminals
grep -E 'request pty-req|session_pty_req|request window-change|killpg' \
  lab/sshd/sshd.log | tail -n 6
```

If the terminal is left odd after a run (no echo, Enter shows nothing),
type `stty sane` and Enter, even though the letters do not show. Only
`kill -9` on conch leaves it so (section 8.6).
