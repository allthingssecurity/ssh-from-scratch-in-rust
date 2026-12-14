#!/usr/bin/env python3
"""Chapter 11, "The nightly ledger (SFTP)": every number the chapter works by
hand, recomputed with nothing but Python's standard library (Python 3.9 or
newer). A second, independent calculator: it shares no code with conch. One
line per worked step, in the chapter's order, each labelled with its section.
The "Your turn" answers print only with --answers.

    python3 code/ch11-sftp/byhand.py [--answers]
"""
import sys


def show(section, text):
    print(f"{section} {text}")


def u32(n):
    return n.to_bytes(4, "big")


def u64(n):
    return n.to_bytes(8, "big")


def string(b):
    if isinstance(b, str):
        b = b.encode()
    return u32(len(b)) + b


def sealed(payload_len):
    """chacha20-poly1305@openssh.com (chapter 5): 1 + payload + padding is a
    multiple of 8, padding at least 4; then 4 sealed length bytes in front
    and a 16-byte tag behind."""
    unpadded = 1 + payload_len
    pad = 8 - unpadded % 8
    if pad < 4:
        pad += 8
    plen = unpadded + pad
    return pad, plen, 4 + plen + 16


def sealed_line(section, name, payload_len):
    pad, plen, wire = sealed(payload_len)
    show(section, f"{name} sealed: 1 + {payload_len} = {1 + payload_len}, padding {pad}, "
         f"packet_length {plen}; 4 + {plen} + 16 = {wire} bytes on the wire")
    return wire


def frame(t, body):
    """An SFTP packet: uint32 length (type and body), the type, the body."""
    return u32(1 + len(body)) + bytes([t]) + body


def on_channel(section, name, sftp_len):
    """An SFTP packet inside one CHANNEL_DATA (chapter 7): type 94, the
    recipient channel, then the SFTP bytes as a string."""
    payload = 1 + 4 + 4 + sftp_len
    show(section, f"{name} in CHANNEL_DATA: 1 + 4 + (4 + {sftp_len}) = {payload} bytes of payload")
    return sealed_line(section, name, payload)


# the opening: a copy that stopped after 1,024 bytes
import os
here = os.path.dirname(os.path.abspath(__file__))
ledger = open(os.path.join(here, "..", "ch01-what-nikhil-sees", "sanwer",
                           "ledger-2026-12-14.csv")).read()
cut = ledger[:1024]
show("§11.0", f"the ledger: {len(ledger.encode()):,} bytes; the first 1,024 end in \"{cut.splitlines()[-1]}\"")
rows = [r.split(",") for r in ledger.splitlines()[2:] if r[:1].isdigit()]
kept = [r for r in rows if int(r[0]) < 23]
lost = [r for r in rows if int(r[0]) >= 23]
show("§11.0", f"slips 1 to 22 whole: ₹{sum(float(r[5]) for r in kept):,.2f}; slips 23 to 41 "
     f"({len(lost)} farmers): ₹{sum(float(r[5]) for r in lost):,.2f}; together ₹16,573.32")

# §11.2 the subsystem request, INIT and VERSION
sub = 1 + 4 + (4 + len("subsystem")) + 1 + (4 + len("sftp"))
show("§11.2", f"\"subsystem\" request: 1 + 4 + (4 + 9) + 1 + (4 + 4) = {sub} bytes of payload")
sealed_line("§11.2", "the subsystem request", sub)
init = frame(1, u32(3))
show("§11.2", f"INIT: 4 + 1 + 4 = {len(init)} bytes: {init.hex(' ')}")
on_channel("§11.2", "INIT", len(init))
show("§11.2", "VERSION from conch's server: 9 bytes, 00 00 00 05 02 00 00 00 03")

# §11.3 one ledger, packet by packet
path = "/ledger-2026-12-14.csv"
open_pkt = frame(3, u32(8) + string(path) + u32(0x01) + u32(0))
show("§11.3", f"\"{path}\" is {len(path)} characters")
show("§11.3", f"OPEN: 4 + 1 + 4 + (4 + {len(path)}) + 4 + 4 = {len(open_pkt)} bytes")
show("§11.3", f"OPEN, length field: {len(open_pkt) - 4} = 00 00 00 {len(open_pkt) - 4:02x}")
show("§11.3", f"OPEN bytes: {open_pkt.hex(' ')}")
on_channel("§11.3", "OPEN (figure 11.1)", len(open_pkt))
handle = frame(102, u32(1) + string(u32(0)))
show("§11.3", f"HANDLE: 4 + 1 + 4 + (4 + 4) = {len(handle)} bytes")
fstat = frame(8, u32(2) + string(u32(0)))
show("§11.3", f"FSTAT: 4 + 1 + 4 + (4 + 4) = {len(fstat)} bytes")
flags = 0x01 | 0x02 | 0x04 | 0x08
show("§11.3", f"ATTRS flags: 1 + 2 + 4 + 8 = {flags} = 0x{flags:08x}")
attrs = u32(flags) + u64(1832) + u32(501) + u32(20) + u32(0o100644) + u32(0) + u32(0)
attrs_pkt = frame(105, u32(2) + attrs)
show("§11.3", f"ATTRS: 4 + 1 + 4 + (4 + 8 + 4 + 4 + 4 + 4 + 4) = {len(attrs_pkt)} bytes")
show("§11.3", f"size 1,832 as a uint64: {u64(1832).hex(' ')}")
show("§11.3", f"07 28: hex 28 = 2 × 16 + 8 = {0x28}; 7 × 256 + 40 = {7 * 256 + 40:,}")
show("§11.3", f"mode 100644 (octal) = {0o100644} = 0x{0o100644:08x}; "
     f"the last three digits 6, 4, 4 = rw-, r--, r--")
show("§11.3", f"mode 100600 (octal) = {0o100600} = 0x{0o100600:08x}: rw-, ---, ---")
read = frame(5, u32(3) + string(u32(0)) + u64(0) + u32(1832))
show("§11.3", f"READ: 4 + 1 + 4 + (4 + 4) + 8 + 4 = {len(read)} bytes")
data = frame(103, u32(3) + string(b"x" * 1832))
show("§11.3", f"DATA: 4 + 1 + 4 + (4 + 1,832) = {len(data):,} bytes")
on_channel("§11.3", "DATA", len(data))
close = frame(4, u32(4) + string(u32(0)))
show("§11.3", f"CLOSE: {len(close)} bytes")
st_openssh = frame(101, u32(4) + u32(0) + string("Success") + string(""))
show("§11.3", f"STATUS OK from OpenSSH: 4 + 1 + 4 + 4 + (4 + 7) + (4 + 0) = {len(st_openssh)} bytes")
st_conch = frame(101, u32(4) + u32(0) + string("Success") + string("en"))
show("§11.3", f"STATUS OK from conch: ... + (4 + 2) = {len(st_conch)} bytes")
for name, n in (("READ", len(read)), ("DATA", len(data))):
    w = sealed(1 + 4 + 4 + n)[2]
    show("§11.3", f"{name}: {n:,} bytes of SFTP, {w:,} on the wire, {w - n} more")
show("§11.3", "on the wire, an SFTP packet gains 9 (CHANNEL_DATA) + 1 + padding (4 to 11) + 4 + 16 = "
     f"{9 + 1 + 4 + 4 + 16} to {9 + 1 + 11 + 4 + 16} bytes")
show("§11.3", f"the ledger's DATA on the wire: 1,884 - 1,832 = {1884 - 1832} bytes more than the ledger")
small = [len(init), len(fstat), len(read), len(close)]
for n, name in zip(small, ["INIT", "FSTAT", "READ", "CLOSE"]):
    on_channel("§11.3", name, n)
on_channel("§11.3", "HANDLE", len(handle))
on_channel("§11.3", "ATTRS", len(attrs_pkt))
on_channel("§11.3", "STATUS (OpenSSH)", len(st_openssh))

# §11.4 requests in flight
big = 64 * 1024 * 1024
chunk = 32768
show("§11.4", f"64 MiB = 64 × 1,048,576 = {big:,} bytes; / {chunk:,} = {big // chunk:,} READ requests")
show("§11.4", f"64 in flight × 32,768 = {64 * chunk:,} bytes = the 2,097,152-byte window")
data32 = 4 + 1 + 4 + 4 + chunk
show("§11.4", f"one full DATA: 4 + 1 + 4 + (4 + 32,768) = {data32:,} bytes, "
     f"more than one 32,768-byte channel packet: {chunk:,} + {data32 - chunk}")

line = "Sanwer,2026-12-14,Ramkali Choudhary,7.3,5.9,387.63\n"
show("§11.4", f"one line of year.csv: {len(line)} bytes; 67,108,864 / {len(line)} = "
     f"{big // len(line):,} lines and {big % len(line)} bytes")
# §11.5 conch-server and the Mac's sftp and scp
show("§11.5", "6:10 a.m. in Indore - 5 h 30 min = 0:40 UTC")
show("§11.5", f"the rest of the Mac's first READ: 32,768 - 1,832 = {chunk - 1832:,} bytes")
rates = "date,litre_rate_cow,litre_rate_buffalo\n2026-12-15,38.50,52.00\n"
write = frame(6, u32(1) + string(u32(0)) + u64(0) + string(rates))
show("§11.5", f"the rates file: {len(rates)} bytes; its WRITE: 4 + 1 + 4 + (4 + 4) + 8 + (4 + {len(rates)}) "
     f"= {len(write)} bytes")

# §11.6 the nightly copy
show("§11.6", f"put: 67,108,864 / 32,768 = {big // chunk:,} WRITE requests")

# §11.7 speed and distance
show("§11.7", f"loopback, 64 MiB in 205 ms (login included): 64 / 0.205 = {64 / 0.205:.0f} MiB/s")
show("§11.7", f"loopback, 1 to 16 in flight: conch 213 / 433 = {213 / 433:.2f} (about half); "
     f"OpenSSH 337 / 556 = {337 / 556:.2f} (about two fifths less)")
month = 4 * 1024 * 1024
rtt = 0.040
show("§11.7", "conch lag: 20 ms there + 20 ms back = 40 ms more for every round trip")
show("§11.7", f"4 MiB = {month:,} bytes; / 32,768 = {month // chunk} requests")
for n in (1, 16, 64):
    rounds = month // chunk // n
    show("§11.7", f"{n} in flight: {month // chunk} / {n} = {rounds} round trips × 40 ms = "
         f"{rounds * rtt:.2f} s at least")
trips = round(1 / rtt)
rate = trips * chunk
show("§11.7", f"a 40 ms round trip: 1 / 0.040 = {trips} round trips a second")
show("§11.7", f"one in flight: {trips} × 32,768 = {rate:,} bytes a second "
     f"= {rate / 1048576:.2f} MiB/s")
show("§11.7", f"the ledger year at that pace: {big // chunk:,} × 0.040 = {big // chunk * rtt:.2f} s")
win = 2097152
show("§11.7", f"a full window per round trip: {trips} × 2,097,152 = {trips * win:,} bytes a second "
     f"= {trips * win / 1048576:.0f} MiB/s at most")

show("§11.7", "measured (results/raw/ch11-lag.txt): conch's own count at 1 in flight, 7,411 ms / 128 requests "
     f"= {7411 / 128:.1f} ms a request")
show("§11.7", f"measured medians, conch: 8,066 ms at 1 in flight / 850 ms at 64 = {8066 / 850:.1f} times")
show("§11.7", f"measured medians, OpenSSH: 8,409 ms / 1,453 ms = {8409 / 1453:.1f} times")

# §11.8 Dhruv: what a cut costs
half = 33554432
show("§11.8", f"67,108,864 / 2 = {big // 2:,}: the cut is half the file")
show("§11.8", f"stopped at 33,554,432 = {half // chunk:,} × 32,768; resume moves "
     f"{big - half:,} bytes; cat moves {big:,} again")

answers = []
p2 = "/rates-2026-12-15.csv"
pf = 0x02 | 0x08 | 0x10
op2 = frame(3, u32(7) + string(p2) + u32(pf) + u32(0x04) + u32(0o600))
answers.append(f"1. {len(p2)} characters; 4 + 1 + 4 + (4 + {len(p2)}) + 4 + (4 + 4) = {len(op2)} bytes; "
               f"pflags 2 + 8 + 16 = {pf} = 0x{pf:02x}")
answers.append(f"2. flags 0x05 = 1 + 4: size and permissions; 4 + 8 + 4 = {4 + 8 + 4} bytes")
r120 = 0.120
answers.append(f"3. 2,048 / 64 = 32 round trips × 0.12 s = {32 * r120:.2f} s; "
               f"one at a time: 2,048 × 0.12 = {2048 * r120:.2f} s")

if "--answers" in sys.argv[1:]:
    print("-- answers --")
    for a in answers:
        show("§11.10", a)
