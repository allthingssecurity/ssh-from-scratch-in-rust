#!/usr/bin/env python3
"""Chapter 2, "Packets and the wire format": every number the chapter
works by hand, recomputed with nothing but Python's standard library
(Python 3.9 or newer). A second, independent calculator: it shares no
code with conch. One line per worked step, in the chapter's order, each
labelled with its section. The "Your turn" answers print only with
--answers.

    python3 code/ch02-packets/byhand.py [--answers]
"""
import sys


def show(section, text):
    print(f"{section} {text}")


def h(b):
    return b.hex(" ")


def u32(n):
    return n.to_bytes(4, "big")


def string(b):
    return u32(len(b)) + b


def mpint(n):
    """RFC 4251 5: shortest two's complement, big-endian, as a string."""
    if n == 0:
        return string(b"")
    size = 1
    while True:
        try:
            return string(n.to_bytes(size, "big", signed=True))
        except OverflowError:
            size += 1


def padding(payload_len, block=8):
    unpadded = 4 + 1 + payload_len
    pad = block - unpadded % block
    if pad < 4:
        pad += block
    return pad


# The lab sshd's KEXINIT menus (OpenSSH 10.5, research/lab-probe.md 2.3,
# and results/raw/ch02-client.txt).
SERVER = [
    "mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com,"
    "curve25519-sha256,curve25519-sha256@libssh.org,ecdh-sha2-nistp256,ecdh-sha2-nistp384,"
    "ecdh-sha2-nistp521,ext-info-s,kex-strict-s-v00@openssh.com",
    "ssh-ed25519,rsa-sha2-512,rsa-sha2-256,ecdsa-sha2-nistp256",
    "chacha20-poly1305@openssh.com,aes128-gcm@openssh.com,aes256-gcm@openssh.com,"
    "aes128-ctr,aes192-ctr,aes256-ctr",
    None,
    "umac-64-etm@openssh.com,umac-128-etm@openssh.com,hmac-sha2-256-etm@openssh.com,"
    "hmac-sha2-512-etm@openssh.com,hmac-sha1-etm@openssh.com,umac-64@openssh.com,"
    "umac-128@openssh.com,hmac-sha2-256,hmac-sha2-512,hmac-sha1",
    None,
    "none,zlib@openssh.com",
    None,
    "",
    "",
]
for i in (3, 5, 7):
    SERVER[i] = SERVER[i - 1]
MENUS = ["key exchange", "host key", "cipher, client to server", "cipher, server to client",
         "MAC, client to server", "MAC, server to client", "compression, client to server",
         "compression, server to client", "language, client to server", "language, server to client"]
# OpenSSH's ssh, its host key menu (research/lab-probe.md 2.3)
SSH_HOSTKEY = ("ssh-ed25519-cert-v01@openssh.com,ecdsa-sha2-nistp256-cert-v01@openssh.com,"
               "ecdsa-sha2-nistp384-cert-v01@openssh.com,ecdsa-sha2-nistp521-cert-v01@openssh.com,"
               "sk-ssh-ed25519-cert-v01@openssh.com,sk-ecdsa-sha2-nistp256-cert-v01@openssh.com,"
               "webauthn-sk-ecdsa-sha2-nistp256-cert-v01@openssh.com,rsa-sha2-512-cert-v01@openssh.com,"
               "rsa-sha2-256-cert-v01@openssh.com,ssh-ed25519,ecdsa-sha2-nistp256,ecdsa-sha2-nistp384,"
               "ecdsa-sha2-nistp521,sk-ssh-ed25519@openssh.com,sk-ecdsa-sha2-nistp256@openssh.com,"
               "webauthn-sk-ecdsa-sha2-nistp256@openssh.com,rsa-sha2-512,rsa-sha2-256")
CONCH = ["curve25519-sha256", "ssh-ed25519", "chacha20-poly1305@openssh.com",
         "chacha20-poly1305@openssh.com", "", "", "none", "none", "", ""]

# §2.1 the first bytes after the version line
show("§2.1", f"places: 256 × 256 × 256 = {256 ** 3:,}, 256 × 256 = {256 ** 2:,}, 256, 1")
show("§2.1", f"00 00 04 0c = 0 × 16,777,216 + 0 × 65,536 + 4 × 256 + 12 = {4 * 256 + 12:,}")
show("§2.1", f"4 + 1036 = {4 + 1036} bytes; 22 + 1040 = {22 + 1040} bytes from the server so far")
show("§2.1", f"the fifth byte 09 = {0x09}; the sixth 14 = 1 × 16 + 4 = {0x14}")

# §2.2 five ways to write a value
show("§2.2", f"byte 20 -> {h(bytes([20]))}; boolean false -> 00, true -> 01")
show("§2.2", f"uint32 1036 -> {h(u32(1036))}; 699921578 (RFC 4251) -> {h(u32(699921578))}")
show("§2.2", f"uint32 41 farmers -> {h(u32(41))}")
san = b"Sanwer"
show("§2.2", f"string 'Sanwer' -> {h(string(san))}: 4 + {len(san)} = {len(string(san))} bytes")
show("§2.2", f"S = {ord('S')} = 0x53, a = {ord('a')} = 0x61, n = 0x6e, w = 0x77, e = 0x65, r = 0x72")
show("§2.2", "a byte's eight places: " + ", ".join(str(2 ** i) for i in range(7, -1, -1)))
show("§2.2", f"41 = 32 + 8 + 1 = {32 + 8 + 1}: bits 0010 1001 ({41:08b}); 0010 = 2, 1001 = 8 + 1 = {8 + 1}, hex 29")
show("§2.2", f"200 = 128 + 64 + 8 = {128 + 64 + 8}: bits 1100 1000 ({200:08b}); top bit 1 when the byte is 128 or more")
show("§2.2", f"mpint 41 -> {h(mpint(41))}: 41 = 2 × 16 + 9 = 0x29, top bit 0")
show("§2.2", f"mpint 200 -> {h(mpint(200))}: 200 = 12 × 16 + 8 = 0xc8 = 1100 1000, top bit 1, so 00 in front")
show("§2.2", f"mpint 0 -> {h(mpint(0))}")
show("§2.2", f"mpint 0x80 = 128 (RFC 4251) -> {h(mpint(0x80))}")
show("§2.2", f"(curious) two bytes count up to 256 × 256 = {256 * 256:,}")
show("§2.2", f"(curious) mpint -1 -> {h(mpint(-1))}; -200 -> {h(mpint(-200))}: 65,536 - 200 = {65536 - 200} = 0xff38")
zn = b"zlib,none"
show("§2.2", f"name-list zlib,none -> {h(string(zn))}: {len(zn)} = 4 + 1 + 4")
show("§2.2", f"empty name-list -> {h(string(b''))}")

# §2.3 the envelope: padding to a multiple of 8, at least 4
show("§2.3", f"1-byte payload: 4 + 1 + 1 = 6; to 8 is 2, fewer than 4, so 2 + 8 = {padding(1)}; "
     f"6 + 10 = {6 + padding(1)} bytes")
p = padding(1026)
show("§2.3", f"server KEXINIT: 4 + 1 + 1026 = {4 + 1 + 1026}; to 1032 is 1, so 1 + 8 = {p}; "
     f"{4 + 1 + 1026} + {p} = {4 + 1 + 1026 + p}")
show("§2.3", f"packet_length = 1 + 1026 + 9 = {1 + 1026 + 9} = 0x{1 + 1026 + 9:x}; padding_length 9 = 0x09")
show("§2.3", f"1040 / 8 = {1040 // 8} remainder {1040 % 8}")
show("§2.3", f"MAC room now: 0 bytes; on the wire 4 + 1036 + 0 = {4 + 1036 + 0}")

# §2.4 the server's menu, added up
total = 1 + 16
show("§2.4", "payload = 1 (type 20) + 16 (cookie) + ten name-lists + 1 (boolean) + 4 (uint32)")
for name, lst in zip(MENUS, SERVER):
    n = len(lst.encode())
    count = len(lst.split(",")) if lst else 0
    total += 4 + n
    show("§2.4", f"  {name}: {count} names, 4 + {n} = {4 + n}")
total += 1 + 4
lists = sum(4 + len(x.encode()) for x in SERVER)
show("§2.4", f"ten lists: {lists}; 1 + 16 + {lists} + 1 + 4 = {total}")
show("§2.4", f"names: {sum(len(x.split(',')) if x else 0 for x in SERVER)} names in all")

# §2.5 agreeing on names
cl = SSH_HOSTKEY.split(",")
sv = SERVER[1].split(",")
pos = next(i for i, c in enumerate(cl) if c in sv)
show("§2.5", f"ssh's host key menu: {len(cl)} names; first one the server has: number {pos + 1}, {cl[pos]}")
srv_kex = SERVER[0].split(",")
show("§2.5", f"conch's key exchange curve25519-sha256 is number {srv_kex.index('curve25519-sha256') + 1} "
     f"on the server's list; agreed: curve25519-sha256")
ctotal = 1 + 16 + sum(4 + len(x) for x in CONCH) + 1 + 4
parts = " + ".join(f"(4 + {len(x)})" for x in CONCH)
show("§2.5", f"conch's payload = 1 + 16 + {parts} + 1 + 4 = {ctotal}")
show("§2.5", f"names: 17 + 11 + 29 + 29 + 4 + 4 = {17 + 11 + 29 + 29 + 4 + 4}; lengths 10 × 4 = {10 * 4}")
show("§2.5", f"1 + 16 + 40 + 94 + 1 + 4 = {1 + 16 + 40 + 94 + 1 + 4}")
cp = padding(ctotal)
show("§2.5", f"conch's packet: 4 + 1 + {ctotal} = {5 + ctotal}; to 168 is {cp}; total {5 + ctotal + cp}, "
     f"packet_length {1 + ctotal + cp}")
show("§2.5", f"168 / 1040 = {168 / 1040:.2f}, about a sixth (1 / 6 = {1 / 6:.2f})")

vl = len(b"SSH-2.0-conch_0.2\r\n")
show("§2.5", f"the trip: conch sent {vl} + 168 = {vl + 168}, the server 22 + 1040 = {22 + 1040}; "
     f"in all {vl + 168 + 22 + 1040} bytes in clear; conch hung up at 21 + 3,000 = {21 + 3000} ms")

# §2.6 Dhruv's packet without padding
show("§2.6", f"no padding: 4 + 1 + {ctotal} = {5 + ctotal} bytes; packet_length {1 + ctotal}")
show("§2.6", f"{5 + ctotal} / 8 = {(5 + ctotal) // 8} remainder {(5 + ctotal) % 8}")
need = 4 + (1 + ctotal) - 8
show("§2.6", f"OpenSSH's 'need': 4 + {1 + ctotal} - 8 = {need}; {need} = {need // 8} × 8 + {need % 8}")
show("§2.6", f"conch's version line: 17 + 2 = {vl} bytes")
show("§2.6", f"conch sent {vl} + {5 + ctotal} = {vl + 5 + ctotal} bytes; the server sent 22 + 1040 = {22 + 1040}")

# §2.7 the login table, added up (results/raw/ch02-tap.txt)
K = [("version line", 22), ("KEXINIT", 1672), ("type 30", 1232), ("type 21", 16)]
L = [("version line", 22), ("KEXINIT", 1040), ("type 31", 1280), ("type 21", 16)]
show("§2.7", f"ssh's KEXINIT: 4 + 1 + 1656 = 1661; to 1664 is 3, so {padding(1656)}; total {5 + 1656 + padding(1656)}")
SEALED_K, SEALED_L = 1012, 3920   # from the saved tap run
k_clear = sum(b for _, b in K)
l_clear = sum(b for _, b in L)
show("§2.7", f"K to L in clear: 22 + 1672 + 1232 + 16 = {k_clear}; + {SEALED_K} sealed = {k_clear + SEALED_K}")
show("§2.7", f"L to K in clear: 22 + 1040 + 1280 + 16 = {l_clear}; + {SEALED_L} sealed = {l_clear + SEALED_L}")
show("§2.7", f"in clear both ways: {k_clear} + {l_clear} = {k_clear + l_clear}; "
     f"the two KEXINITs: 1672 + 1040 = {1672 + 1040}")

if "--answers" in sys.argv:
    print("-- answers --")
    nz = b"none,zlib@openssh.com"
    show("§2.8", f"1. string none,zlib@openssh.com: {len(nz)} = 0x{len(nz):02x} bytes -> "
         f"{h(u32(len(nz)))} 6e 6f 6e 65 2c ...; {4 + len(nz)} bytes in all")
    show("§2.8", f"2. a 37-byte payload: 4 + 1 + 37 = 42; to 48 is {padding(37)}; {42 + padding(37)} bytes")
    show("§2.8", f"   a 2000-byte payload: 4 + 1 + 2000 = 2005; to 2008 is 3, so {padding(2000)}; "
         f"{2005 + padding(2000)} bytes")
    show("§2.8", f"3. mpint 1036 -> {h(mpint(1036))}; mpint 41,000 -> {h(mpint(41000))} "
         f"(41,000 = 0xa028, top bit 1)")
