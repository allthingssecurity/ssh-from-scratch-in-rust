# Chapter 1: What Nikhil sees

conch at tag `ch01` (version 0.1.0) has one subcommand, `conch plain`: a
remote shell with no lock, the way telnet and rsh worked. Three programs,
each in its own terminal, all on 127.0.0.1:

- `plain serve`: the Sanwer box on port 2201. It asks for a name and a
  password, runs one command in the folder `sanwer/`, sends back what it
  printed and hangs up.
- `plain run`: Kavya's side. It answers the two questions, sends the
  command and prints the reply.
- `plain tap`: Nikhil's shop on port 2230. It passes every call on to 2201
  and prints each piece that went by (`Nikhil saw: ...`); `--change OLD=NEW`
  edits what the box sends back.

Files:

- `sanwer/ledger-2026-12-14.csv`: the morning's milk ledger (41 farmers,
  1,832 bytes). The names are made up for the book.
- `byhand.py`: every number the chapter works by hand, in its order
  (`python3 ch01-what-nikhil-sees/byhand.py --answers` adds the Your turn
  answers). Optional; Python's standard library only.
- `run.sh`: reruns every output the chapter quotes into
  `results/raw/ch01-*.txt` and checks them (from the `ssh-book` folder:
  `sh code/ch01-what-nikhil-sees/run.sh`). The chapter does not ask you to
  run it. It passes `--calls 1` to the box and the tap so that each exits
  after one call.

The steps, from the `code` folder unless a step says otherwise:

```
# Step 1 (1.4): the Sanwer box, in terminal 1 (Ctrl-C stops it)
cargo run -q --release -- plain serve --password doodh-2026
# Step 2 (1.4): Kavya fetches the ledger straight from the box, in terminal 2
cargo run -q --release -- plain run --user kavya --password doodh-2026 cat ledger-2026-12-14.csv
# Step 3 (1.5): Nikhil's tap, in terminal 3 (Ctrl-C stops it)
cargo run -q --release -- plain tap
# Step 4 (1.5): Kavya again, through the tap, in terminal 2
cargo run -q --release -- plain run --port 2230 --user kavya --password doodh-2026 cat ledger-2026-12-14.csv
# Step 5 (1.5): Dhruv's fix: in terminal 1, Ctrl-C, then restart the box
# with Tuesday's password; run step 4 with --password doodh-1512, and
# once more with doodh-2026 (refused). Then Ctrl-C in terminal 1 again
# and start the box as in step 1, with Monday's password.
cargo run -q --release -- plain serve --password doodh-1512
# Step 6 (1.6): in terminal 3, Ctrl-C stops step 3's tap (it holds port
# 2230); start this one there, then run step 4 again
cargo run -q --release -- plain tap --change 387.63=187.63 --change 16573.32=16373.32
# Step 7 (1.8): the lab sshd (from the ssh-book folder), then OpenSSH's first line
sh code/lab/lab-sshd.sh start
nc -w 2 127.0.0.1 2222 </dev/null | xxd
# Step 8 (1.9): send our own line, and see what follows OpenSSH's
printf 'SSH-2.0-conch_0.1\r\n' | nc -w 2 127.0.0.1 2222 | xxd | head -n 3
printf 'SSH-2.0-conch_0.1\r\n' | nc -w 2 127.0.0.1 2222 | wc -c
# Step 9 (1.8, 1.9): what the lab sshd wrote about those three calls
# (ssh-book folder; the last 8 matching lines are steps 7 and 8)
grep -E '^Connection|Remote protocol' code/lab/sshd/sshd.log | tail -n 8
sh code/lab/lab-sshd.sh stop
```

Nothing here listens beyond 127.0.0.1, and nothing needs sudo. The
password `doodh-2026` is printed in the book and protects nothing.
