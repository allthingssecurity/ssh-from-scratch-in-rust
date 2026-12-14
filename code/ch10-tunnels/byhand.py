#!/usr/bin/env python3
"""Chapter 10, "Tunnels (port forwarding)": every number the chapter works
by hand, recomputed with nothing but Python's standard library (Python 3.9
or newer). A second, independent calculator: it shares no code with conch.
One line per worked step, in the chapter's order, each labelled with its
section. The "Your turn" answers print only with --answers.

    python3 code/ch10-tunnels/byhand.py [--answers]
"""
import sys


def show(section, text):
    print(f"{section} {text}")


def u32(n):
    return n.to_bytes(4, "big")


def string(b):
    if isinstance(b, str):
        b = b.encode()
    return u32(len(b)) + b


def hexs(b):
    return " ".join(f"{x:02x}" for x in b)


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


def sealed_line(section, payload_len):
    pad, plen, wire = sealed(payload_len)
    unpadded = 1 + payload_len
    gap = 8 - unpadded % 8
    if gap == 8:
        why = f"{unpadded} is already a multiple of 8, so a whole 8 more"
    elif gap < 4:
        why = (f"the next multiple of 8 is {unpadded + gap}, only {gap} away, "
               f"fewer than 4, so on to {plen}")
    else:
        why = f"the next multiple of 8 is {plen}, {gap} away"
    show(section, f"sealed: 1 + {payload_len} = {unpadded}; {why}: padding {pad}, "
         f"packet_length {plen}; 4 + {plen} + 16 = {wire} bytes on the wire")
    show(section, f"  the same as payload + 21 + padding: {payload_len} + 21 + {pad} = "
         f"{payload_len + 21 + pad}")
    assert payload_len + 21 + pad == wire
    return wire


def channel_open(kind, host, port, from_host, from_port):
    return (bytes([90]) + string(kind) + u32(1) + u32(2097152) + u32(32768)
            + string(host) + u32(port) + string(from_host) + u32(from_port))


def data_wire(n):
    """A CHANNEL_DATA carrying n bytes: type, channel, string of n."""
    return sealed(1 + 4 + 4 + n)[2]


# §10.1 the rates, the ledger
show("§10.1", "the ledger: 41 farmers, Rs 16,573.32; the Mac's 22-byte reply from "
     "host.lima.internal: len('SSH-2.0-OpenSSH_10.5\\r\\n') = "
     f"{len(b'SSH-2.0-OpenSSH_10.5' + bytes([13, 10]))}")

# §10.3 direct-tcpip, by hand
show("§10.3", f"port 2290 = 8 × 256 + 242 = {8 * 256 + 242}: bytes {hexs(u32(2290))}")
show("§10.3", f"f2 in hex: 15 × 16 + 2 = {15 * 16 + 2}")
parts = [1, 4 + 12, 4, 4, 4, 4 + 9, 4, 4 + 9, 4]
show("§10.3", "direct-tcpip payload: 1 + (4 + 12) + 4 + 4 + 4 + (4 + 9) + 4 + (4 + 9) + 4 "
     f"= {sum(parts)}")
groups = [1, 4 + 12, 4 + 4 + 4, 4 + 9 + 4, 4 + 9 + 4]
show("§10.3", "in groups: type 1; kind 4 + 12 = 16; three numbers 4 + 4 + 4 = 12; "
     "target 4 + 9 + 4 = 17; from 17: 1 + 16 + 12 + 17 + 17 = "
     f"{sum(groups)}")
p = channel_open("direct-tcpip", "127.0.0.1", 2290, "127.0.0.1", 50000)
assert len(p) == sum(parts) == sum(groups) == 63
sealed_line("§10.3", len(p))
show("§10.3", f"its first bytes: {hexs(p[:5])} (type 90, then the length 12 of "
     "\"direct-tcpip\")")
show("§10.3", f"CHANNEL_OPEN_CONFIRMATION: 1 + 4 × 4 = {1 + 4 * 4} bytes of payload; "
     f"17 + 21 + {sealed(17)[0]} = {sealed(17)[2]} on the wire")
req = 86
show("§10.3", f"curl's 86-byte request in one CHANNEL_DATA: 1 + 4 + (4 + {req}) = "
     f"9 + {req} = {9 + req}; {9 + req} + 21 + {sealed(9 + req)[0]} = {data_wire(req)} on the wire")
growth = []
for n in (182, 59):
    pad = sealed(9 + n)[0]
    show("§10.3", f"the page's {n} bytes: 9 + {n} = {9 + n}; {9 + n} + 21 + {pad} = "
         f"{data_wire(n)} on the wire")
for n in (req, 182, 59):
    growth.append(sealed(9 + n)[0] + 21)
show("§10.3", f"the seal's share of those three: 21 + padding = {growth}: "
     f"{min(growth)} to {max(growth)} bytes")
show("§10.3", f"the page: 182 + 59 = {182 + 59} bytes (headers and the rates)")
show("§10.3", "the page in one piece (some runs): one CHANNEL_DATA of 241 bytes, "
     "9 + 241 = 250 bytes of payload")
sealed_line("§10.3", 9 + 241)
show("§10.3", f"CHANNEL_EOF and CHANNEL_CLOSE: 5 bytes of payload, {sealed(5)[2]} on the wire")

# §10.4 tcpip-forward, REQUEST_SUCCESS, forwarded-tcpip
parts = [1, 4 + 13, 1, 4 + 9, 4]
show("§10.4", "tcpip-forward: 1 + (4 + 13) + 1 + (4 + 9) + 4 = 1 + 17 + 1 + 13 + 4 "
     f"= {sum(parts)} bytes of payload")
sealed_line("§10.4", sum(parts))
show("§10.4", f"port 2291 = 8 × 256 + 243: bytes {hexs(u32(2291))}; f3 = 15 × 16 + 3 = "
     f"{15 * 16 + 3}")
show("§10.4", "REQUEST_SUCCESS: 1 byte of payload")
sealed_line("§10.4", 1)
p = channel_open("forwarded-tcpip", "127.0.0.1", 2291, "127.0.0.1", 50000)
show("§10.4", "forwarded-tcpip: 1 + (4 + 15) + 4 + 4 + 4 + (4 + 9) + 4 + (4 + 9) + 4 "
     f"= {len(p)}; the kind is 15 - 12 = 3 letters longer than direct-tcpip: 63 + 3 = "
     f"{63 + 3}")
sealed_line("§10.4", len(p))
show("§10.4", f"two seals: each byte of Kavya's inner packets rides inside a packet "
     f"of the box's connection: an inner 44-byte packet is {data_wire(44)} on Nikhil's wire")
show("§10.4", f"  the 44-byte packet: 9 + 44 = {9 + 44} bytes of payload")
sealed_line("§10.4", 9 + 44)

# §10.5 SOCKS5
greeting = bytes([5, 2, 0, 1])
show("§10.5", f"curl's greeting: {hexs(greeting)}: version 5, 2 methods, 0 (none) "
     f"and 1 (GSSAPI): {len(greeting)} bytes")
show("§10.5", "conch's answer: 05 00: 2 bytes")
name = b"localhost"
request = bytes([5, 1, 0, 3, len(name)]) + name + (2290).to_bytes(2, "big")
show("§10.5", f"the request: 05 01 00 03, the length {len(name)}, \"localhost\", "
     f"port {hexs((2290).to_bytes(2, 'big'))}: 4 + 1 + 9 + 2 = {len(request)} bytes")
show("§10.5", f"the request in hex: {hexs(request)}")
show("§10.5", f"conch's reply: 05 00 00 01, 4 bytes of address, 2 of port: 4 + 4 + 2 = "
     f"{4 + 4 + 2} bytes")
show("§10.5", f"6c = 6 × 16 + 12 = {6 * 16 + 12}, the letter {chr(0x6c)!r}; "
     f"localhost in hex: {hexs(name)}")
show("§10.5", f"SOCKS bytes in all, on 127.0.0.1 only: {len(greeting)} + 2 + "
     f"{len(request)} + 10 = {len(greeting) + 2 + len(request) + 10}")
p = channel_open("direct-tcpip", "localhost", 2290, "127.0.0.1", 50000)
show("§10.5", f"the direct-tcpip for \"localhost\" (9 letters, as \"127.0.0.1\"): "
     f"{len(p)} bytes of payload, {sealed(len(p))[2]} on the wire")

# §10.6 the jump host
v = len(b"SSH-2.0-conch_0.10\r\n")
show("§10.6", f"conch's version line: \"SSH-2.0-conch_0.10\" + CR LF = {v} bytes")
show("§10.6", f"inside a CHANNEL_DATA: 9 + {v} = {9 + v}; on the wire {data_wire(v)}")
show("§10.6", f"the inner 48-byte KEX_ECDH_INIT: 9 + 48 = 57 bytes of payload")
sealed_line("§10.6", 57)
for name, n in [("conch-server's KEXINIT", 168), ("Kavya's KEXINIT", 176),
                ("the 192-byte reply", 192), ("NEWKEYS", 16), ("SERVICE_REQUEST or ACCEPT", 44),
                ("the login request", 228), ("USERAUTH_SUCCESS", 28)]:
    show("§10.6", f"the login table, {name}: inner {n}, outer 9 + {n} = {9 + n} bytes of payload, "
         f"{data_wire(n)} on the wire")
show("§10.6", "the login request, row 11: 9 + 228 = 237 bytes of payload")
sealed_line("§10.6", 9 + 228)
for n in (20, 168, 176, 48, 192, 16, 44, 228, 28):
    kind = "a multiple of 8" if n % 8 == 0 else f"{n // 8} × 8 + {n % 8}"
    show("§10.6", f"  inner {n} = {kind}: outer 1 + 9 + {n} = {10 + n}, "
         f"padding {sealed(9 + n)[0]}; grows by 9 + 21 + {sealed(9 + n)[0]} = "
         f"{data_wire(n) - n}")
show("§10.6", "the ledger's four lines, 193 bytes of output, in one inner CHANNEL_DATA: "
     "9 + 193 = 202 bytes of payload")
sealed_line("§10.6", 9 + 193)
show("§10.6", f"each inner packet costs 9 + 1 + 4 + 16 = 30 bytes, plus 4 to 11 of "
     f"padding: {data_wire(48)} - 48 = {data_wire(48) - 48}; {data_wire(228)} - 228 = "
     f"{data_wire(228) - 228}")

# §10.7 Dhruv's 0.0.0.0
parts = [1, 4 + 13, 1, 4 + 7, 4]
show("§10.7", "Dhruv's tcpip-forward for \"0.0.0.0\": 1 + (4 + 13) + 1 + (4 + 7) + 4 "
     f"= {sum(parts)}; 7 letters, two fewer than 127.0.0.1: 36 - 2 = {36 - 2}")
sealed_line("§10.7", sum(parts))

if "--answers" in sys.argv:
    print("-- answers --")
    p = channel_open("direct-tcpip", "rates.example.org", 80, "127.0.0.1", 50000)
    show("§10.9 1.", f"direct-tcpip to rates.example.org port 80 (17 letters): 63 - 9 + 17 = "
         f"{len(p)} bytes of payload; {sealed(len(p))[2]} on the wire")
    ip = bytes([5, 1, 0, 1, 127, 0, 0, 1]) + (2290).to_bytes(2, "big")
    show("§10.9 2.", f"SOCKS5 request by address: 4 + 4 + 2 = {len(ip)} bytes: {hexs(ip)}")
    show("§10.9 3.", f"OpenSSH's 1,040-byte KEXINIT inside the jump: 9 + 1040 = 1049; "
         f"on the wire {data_wire(1040)}")
