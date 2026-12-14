#!/usr/bin/env python3
"""Chapter 1, "What Nikhil sees": every number the chapter works by hand,
recomputed with nothing but Python's standard library. A second, independent
calculator: a bug in conch's Rust cannot both make a number and confirm it.
One line per worked step, in the chapter's order, each labelled with its
section. The "Your turn" answers print only with --answers.

    python3 ch01-what-nikhil-sees/byhand.py [--answers]     (from code/)
"""
import os
import sys
from decimal import Decimal

HERE = os.path.dirname(os.path.abspath(__file__))
LEDGER = os.path.join(HERE, "sanwer", "ledger-2026-12-14.csv")


def show(section, text):
    print(f"{section} {text}")


def two_bytes(n):
    hi, lo = divmod(n, 256)
    return f"{n} = {hi} × 256 + {lo}, bytes {hi:02x} {lo:02x}"


rows = [line.split(",") for line in open(LEDGER).read().splitlines()]
farmers = [r for r in rows if r[0].isdigit()]
total = [r for r in rows if r[0] == "total"][0]

# 1.1 The morning ledger
show("§1.1", f"farmers in the ledger: {len(farmers)}")
first = farmers[0]
fat, rate = Decimal(first[3]), Decimal(first[4])
litres, amount = Decimal(first[2]), Decimal(first[5])
show("§1.1", f"{first[1]}: rate {fat} × 9.00 = {fat * Decimal('9.00'):.2f}")
show("§1.1", f"{first[1]}: {litres} × {rate} = {litres * rate:.3f}, "
     f"to the paisa {amount}")
sum_litres = sum(Decimal(r[2]) for r in farmers)
sum_amount = sum(Decimal(r[5]) for r in farmers)
show("§1.1", f"total litres {sum_litres}, total ₹{sum_amount} "
     f"(the total line says {total[2]} and {total[5]})")
size = os.path.getsize(LEDGER)
show("§1.1", f"the ledger file is {size} bytes")

# 1.2 Addresses and ports
show("§1.2", "127.0.0.1 as bytes = " + " ".join(f"{b:02x}" for b in
                                              (127, 0, 0, 1)))
show("§1.2", f"a port is 2 bytes: 256 × 256 = {256 * 256} ports, 0 to 65535")
show("§1.2", two_bytes(2201))

# 1.4 The call, message by message
msgs = [
    ("L to K", "Sanwer collection centre\n" "login: "),
    ("K to L", "kavya\n"),
    ("L to K", "password: "),
    ("K to L", "doodh-2026\n"),
    ("L to K", "$ "),
    ("K to L", "cat ledger-2026-12-14.csv\n"),
]
show("§1.4", "greeting: 'Sanwer collection centre' 24 + newline 1 + "
     f"'login: ' 7 = {24 + 1 + 7}")
for who, text in msgs[1:]:
    show("§1.4", f"{who}: {text!r} = {len(text.encode())} bytes")
k_to_l = sum(len(t) for w, t in msgs if w == "K to L")
l_to_k = sum(len(t) for w, t in msgs if w == "L to K") + size
show("§1.5", f"K to L: 6 + 11 + 26 = {k_to_l} bytes")
show("§1.5", f"L to K: 32 + 10 + 2 + {size} = {l_to_k} bytes")
show("§1.5", f"the whole call: {k_to_l} + {l_to_k} = {k_to_l + l_to_k} bytes")
show("§1.5", "the password is K's bytes 7 to 16 (after 'kavya\\n', 6 bytes)")
show("§1.5", two_bytes(2230))

# 1.6 Nikhil changes one number
new_amount = Decimal("187.63")
show("§1.6", f"Ramkali: {amount} - {new_amount} = {amount - new_amount}")
new_total = sum_amount - (amount - new_amount)
show("§1.6", f"total: {sum_amount} - {amount - new_amount} = {new_total}")
show("§1.6", f"sizes unchanged: len('387.63') = {len('387.63')}, "
     f"len('187.63') = {len('187.63')}; len('16573.32') = "
     f"{len('16573.32')}, len('16373.32') = {len('16373.32')}")

# 1.8 OpenSSH's first line
line = "SSH-2.0-OpenSSH_10.5\r\n"
show("§1.8", f"'SSH-2.0-' 8 + 'OpenSSH_10.5' 12 + CR LF 2 = {len(line)}")
show("§1.8", f"xxd: 16 bytes on the first line + 6 on the second = {16 + 6}; "
     f"hex 0x16 = 1 × 16 + 6 = {0x16}")
show("§1.8", "CR = 0x0d = 13, LF = 0x0a = 10")
show("§1.8", two_bytes(2222))
show("§1.8", "port 22 sits between ftp's 21 and telnet's 23")

# 1.9 After the line
ours = "SSH-2.0-conch_0.1\r\n"
show("§1.9", f"our line: 'SSH-2.0-' 8 + 'conch_0.1' 9 + CR LF 2 = {len(ours)}")
show("§1.9", f"everything the box sent: 22 + 1040 = {22 + 1040} bytes")

if "--answers" in sys.argv:
    print("-- answers --")
    ubuntu = "SSH-2.0-OpenSSH_10.2p1 Ubuntu-2ubuntu3.5\r\n"
    show("§1.10", f"Ubuntu's line: 22 + space 1 + 17 + CR LF 2 = {len(ubuntu)}")
    show("§1.10", two_bytes(2250))
    ls = "ls\n"
    show("§1.10", f"Kavya's 'ls' call, K to L: 6 + 11 + {len(ls)} = "
         f"{6 + 11 + len(ls)}")
