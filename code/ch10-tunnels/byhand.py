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
    show(section, f"sealed: 1 + {payload_len} = {1 + payload_len}, padding {pad}, "
         f"packet_length {plen}; 4 + {plen} + 16 = {wire} bytes on the wire")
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
parts = [1, 4 + 12, 4, 4, 4, 4 + 9, 4, 4 + 9, 4]
show("§10.3", "direct-tcpip payload: 1 + (4 + 12) + 4 + 4 + 4 + (4 + 9) + 4 + (4 + 9) + 4 "
     f"= {sum(parts)}")
p = channel_open("direct-tcpip", "127.0.0.1", 2290, "127.0.0.1", 50000)
assert len(p) == sum(parts) == 63
sealed_line("§10.3", len(p))
show("§10.3", f"its first bytes: {hexs(p[:5])} (type 90, then the length 12 of "
     "\"direct-tcpip\")")
show("§10.3", f"CHANNEL_OPEN_CONFIRMATION: 1 + 4 + 4 + 4 + 4 = 17 bytes of payload; "
     f"{sealed(17)[2]} on the wire")
req = 86
show("§10.3", f"curl's 86-byte request in one CHANNEL_DATA: 1 + 4 + (4 + {req}) = "
     f"{9 + req}; on the wire {data_wire(req)}")
for n in (182, 59):
    show("§10.3", f"the page's {n} bytes: 9 + {n} = {9 + n}; on the wire {data_wire(n)}")
show("§10.3", f"the page: 182 + 59 = {182 + 59} bytes (headers and the rates)")
show("§10.3", f"CHANNEL_EOF and CHANNEL_CLOSE: 5 bytes of payload, {sealed(5)[2]} on the wire")

# §10.4 tcpip-forward, REQUEST_SUCCESS, forwarded-tcpip
parts = [1, 4 + 13, 1, 4 + 9, 4]
show("§10.4", "tcpip-forward: 1 + (4 + 13) + 1 + (4 + 9) + 4 "
     f"= {sum(parts)} bytes of payload")
sealed_line("§10.4", sum(parts))
show("§10.4", f"port 2291 = 8 × 256 + 243: bytes {hexs(u32(2291))}")
show("§10.4", "REQUEST_SUCCESS: 1 byte of payload")
sealed_line("§10.4", 1)
p = channel_open("forwarded-tcpip", "127.0.0.1", 2291, "127.0.0.1", 50000)
show("§10.4", "forwarded-tcpip: 1 + (4 + 15) + 4 + 4 + 4 + (4 + 9) + 4 + (4 + 9) + 4 "
     f"= {len(p)}")
sealed_line("§10.4", len(p))
show("§10.4", f"two seals: each byte of Kavya's inner packets rides inside a packet "
     f"of the box's connection: an inner 44-byte packet is {data_wire(44)} on Nikhil's wire")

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
show("§10.5", "conch's reply: 05 00 00 01, 4 bytes of address, 2 of port: 10 bytes")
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
show("§10.6", f"each inner packet costs 9 + 1 + 4 + 16 = 30 bytes, plus 4 to 11 of "
     f"padding: {data_wire(48)} - 48 = {data_wire(48) - 48}; {data_wire(228)} - 228 = "
     f"{data_wire(228) - 228}")

# §10.7 Dhruv's 0.0.0.0
parts = [1, 4 + 13, 1, 4 + 7, 4]
show("§10.7", "Dhruv's tcpip-forward for \"0.0.0.0\": 1 + (4 + 13) + 1 + (4 + 7) + 4 "
     f"= {sum(parts)}")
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
