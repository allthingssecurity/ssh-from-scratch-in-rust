#!/usr/bin/env python3
"""Chapter 6, "Who are you? (user authentication)": every number the chapter
works by hand, recomputed with nothing but Python's standard library (Python
3.9 or newer). A second, independent calculator: it shares no code with
conch. One line per worked step, in the chapter's order, each labelled with
its section. The "Your turn" answers print only with --answers.

    python3 code/ch06-user-auth/byhand.py [--answers]
"""
import base64
import sys


def show(section, text):
    print(f"{section} {text}")


def u32(n):
    return n.to_bytes(4, "big")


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


def sealed_line(section, payload_len):
    pad, plen, wire = sealed(payload_len)
    show(section, f"sealed: 1 + {payload_len} = {1 + payload_len}, padding {pad}, "
         f"packet_length {plen}; 4 + {plen} + 16 = {wire} bytes on the wire")
    return wire


SERVICE = "ssh-connection"


def head(user, method):
    return b"\x32" + string(user) + string(SERVICE) + string(method)


# §6.2 the first request: method "none", for Lakhan's account
none = head("lakhan", "none")
show("§6.2", f"\"{SERVICE}\" is {len(SERVICE)} letters; \"none\" is 4; \"lakhan\" is 6")
show("§6.2", f"none request: 1 + (4 + 6) + (4 + 14) + (4 + 4) = {len(none)} bytes of payload")
sealed_line("§6.2", len(none))
show("§6.2", "the next multiple of 8 after 38 is 40, leaving 2 bytes of padding, fewer than 4; so 48, and 48 − 38 = 10")
show("§6.2", f"hex: 30 = 3 × 16 + 0 = {0x30}; 0a = {0x0a}; 32 = 3 × 16 + 2 = {0x32}")
fail_vm = 1 + 4 + len("publickey,password,keyboard-interactive") + 1
show("§6.2", f"the VM's answer, type 51: 1 + (4 + 39) + 1 = {fail_vm} bytes of payload "
     f"(\"publickey,password,keyboard-interactive\" is 39 letters)")
sealed_line("§6.2", fail_vm)

# §6.3 the password request
pw = head("lakhan", "password") + b"\x00" + string("sanwer-milk-2026")
show("§6.3", f"\"sanwer-milk-2026\" is {len('sanwer-milk-2026')} letters; \"password\" is 8")
show("§6.3", f"password request: 1 + (4 + 6) + (4 + 14) + (4 + 8) + 1 + (4 + 16) = {len(pw)} bytes of payload")
sealed_line("§6.3", len(pw))
show("§6.3", "the next multiple of 8 after 63 is 64, leaving 1 byte of padding, fewer than 4; so 72, and 72 − 63 = 9")
show("§6.3", f"hex: 10 = 1 × 16 + 0 = {0x10}")
show("§6.3", "success, type 52: 1 byte of payload")
sealed_line("§6.3", 1)
show("§6.3", f"of the {sealed(len(pw))[2]} bytes, the password is 16, at bytes "
     f"{len(pw) - 16 + 1} to {len(pw)} of the payload")

# §6.5 the key file (openssh-key-v1), unencrypted Ed25519, comment kavya@head-office
MAGIC = b"openssh-key-v1\x00"
comment = "kavya@head-office"
pub_letters = (51 // 3) * 4
pub_line = len("ssh-ed25519") + 1 + pub_letters + 1 + len("kavya@head-office")
show("§6.5", f"authorized_keys line: 51 = {51 // 3} × 3, so {51 // 3} groups of 4 = {pub_letters} letters, no '='; "
     f"11 + 1 + {pub_letters} + 1 + 17 = {pub_line} characters, + 1 newline = {pub_line + 1} bytes")
show("§6.5", f"every Ed25519 line starts with the base64 of the blob's first 4 + 11 + 3 = 18 bytes: "
     f"{base64.b64encode(u32(11) + b'ssh-ed25519' + bytes(3)).decode()}")
show("§6.5", f"magic: \"openssh-key-v1\" is {len('openssh-key-v1')} letters, + 1 NUL = {len(MAGIC)} bytes")
blob = 4 + 11 + 4 + 32
priv = 4 + 4 + (4 + 11) + (4 + 32) + (4 + 64) + (4 + len(comment))
pad = (8 - priv % 8) % 8
show("§6.5", f"private part: 4 + 4 + (4 + 11) + (4 + 32) + (4 + 64) + (4 + {len(comment)}) = {priv}; "
     f"padding {pad} ({', '.join(str(i) for i in range(1, pad + 1))}) to {priv + pad} = {(priv + pad) // 8} × 8")
total = 15 + (4 + 4) + (4 + 4) + (4 + 0) + 4 + (4 + blob) + (4 + priv + pad)
show("§6.5", f"whole: 15 + (4 + 4) + (4 + 4) + (4 + 0) + 4 + (4 + {blob}) + (4 + {priv + pad}) = {total} bytes")
groups = (total + 2) // 3
chars = groups * 4
lines = (chars + 69) // 70
show("§6.5", f"base64: {total} = {total // 3} × 3 + {total % 3}, so {groups} groups of 4 = {chars} letters "
     f"({'two' if total % 3 == 1 else 'one'} '='); {chars} = {chars // 70} × 70 + {chars % 70}, so {lines} lines")
begin = "-----BEGIN OPENSSH PRIVATE KEY-----"
end = "-----END OPENSSH PRIVATE KEY-----"
size = len(begin) + 1 + chars + lines + len(end) + 1
show("§6.5", f"file: ({len(begin)} + 1) + ({chars} + {lines}) + ({len(end)} + 1) = {size} bytes")
show("§6.5", f"base64 of the magic and the first 0 0 0: {base64.b64encode(MAGIC + bytes(3)).decode()}")
show("§6.5", f"base64 of \"openssh-key-v1\" alone: {base64.b64encode(b'openssh-key-v1').decode()}")
kdfopt = (4 + 16) + 4
show("§6.5", f"hex: 33 = 3 × 16 + 3 = {0x33}")
show("§6.5", f"with a passphrase: kdfoptions = (4 + 16 salt) + 4 rounds = {kdfopt} bytes")
show("§6.5", "24 rounds: about 0.13 s per try on the Mac (three runs: 0.13, 0.13, 0.14 s); "
     f"1,000 guesses take about 1,000 × 0.13 = {round(1000 * 0.13)} s")

# §6.6 the publickey request and what it signs (RFC 4252 7)
def body(user):
    return (head(user, "publickey") + b"\x01" + string("ssh-ed25519")
            + string(bytes(blob)))


b5 = body("kavya")
show("§6.6", f"request without signature, user kavya: 1 + (4 + 5) + (4 + 14) + (4 + 9) + 1 + (4 + 11) "
     f"+ (4 + 51) = {len(b5)} bytes")
show("§6.6", f"signed: (4 + 32) session id + {len(b5)} = {36 + len(b5)} bytes; for a name of n letters, 143 + n")
req = len(b5) + 4 + 83
show("§6.6", f"request: {len(b5)} + (4 + 83) signature = {req} bytes of payload; for n letters, 194 + n")
sealed_line("§6.6", req)
wires = sorted({n: sealed(194 + n)[2] for n in range(3, 10)}.values())
show("§6.6", f"143 = {36 + len(b5)} − 5; 194 = {req} − 5")
show("§6.6", f"for names of 3 to 9 letters the sealed packet is {wires[0]} bytes "
     f"(10 letters: {sealed(204)[2]})")
for n in (3, 9, 10):
    pd, plen, wire = sealed(194 + n)
    show("§6.6", f"{n} letters: payload {194 + n}; 1 + {194 + n} = {195 + n}, padding {pd}, "
         f"packet_length {plen}, {wire} bytes on the wire")

# §6.7 ext-info-c in conch's KEXINIT
old = 1 + 16 + (4 + 17) + (4 + 11) + 2 * (4 + 29) + 2 * 4 + 2 * (4 + 4) + 2 * 4 + 1 + 4
new = old + len(",ext-info-c")
for label, p in (("before", old), ("with ,ext-info-c", new)):
    unp = 4 + 1 + p
    pd = 8 - unp % 8
    if pd < 4:
        pd += 8
    show("§6.7", f"conch's KEXINIT {label}: payload {p}; 4 + 1 + {p} = {unp}, padding {pd}, {unp + pd} bytes")
show("§6.7", f"\",ext-info-c\" is {len(',ext-info-c')} bytes; on the wire 176 − 168 = 8 more")
sigalgs = ("ssh-ed25519,ecdsa-sha2-nistp256,ecdsa-sha2-nistp384,ecdsa-sha2-nistp521,"
           "sk-ssh-ed25519@openssh.com,sk-ecdsa-sha2-nistp256@openssh.com,rsa-sha2-512,"
           "rsa-sha2-256,webauthn-sk-ecdsa-sha2-nistp256@openssh.com")
show("§6.7", f"server-sig-algs from OpenSSH 10.5p1: {len(sigalgs.split(','))} names, {len(sigalgs)} letters")
ext = [("server-sig-algs", sigalgs), ("publickey-hostbound@openssh.com", "0"),
       ("ping@openssh.com", "0"), ("agent-forward", "0")]
parts = " + ".join(f"(4 + {len(n)} + 4 + {len(v)})" for n, v in ext)
ext_len = 1 + 4 + sum(8 + len(n) + len(v) for n, v in ext)
for n, v in ext:
    show("§6.7", f"pair {n}: 4 + {len(n)} + 4 + {len(v)} = {8 + len(n) + len(v)}")
pairs = [8 + len(n) + len(v) for n, v in ext]
show("§6.7", f"the four pairs: {' + '.join(map(str, pairs))} = {sum(pairs)}; payload 1 + 4 + {sum(pairs)} = {ext_len}")
show("§6.7", f"EXT_INFO payload: 1 + 4 + {parts} = {ext_len}")
sealed_line("§6.7", ext_len)
fail = 1 + 4 + len("publickey") + 1
show("§6.8", f"the lab sshd's answer to \"none\": 1 + (4 + 9) + 1 = {fail} bytes of payload")
sealed_line("§6.8", fail)
none7 = len(head("x" * 7, "none"))
show("§6.8", f"\"none\" for a 7-letter login name: 37 + 1 = {none7} bytes of payload")
sealed_line("§6.8", none7)
show("§6.8", f"hex: 20 = 2 × 16 + 0 = {0x20}, the session id's length")
show("§6.8", f"publickey request for a 7-letter name: 194 + 7 = {194 + 7}")
sealed_line("§6.8", 201)

if "--answers" in sys.argv:
    print("-- answers --")
    p = len(head("kavya", "password") + b"\x00" + string("doodh-2026"))
    pd, plen, wire = sealed(p)
    show("§6.9", f"1. 1 + (4 + 5) + (4 + 14) + (4 + 8) + 1 + (4 + 10) = {p}; 1 + {p} = {1 + p}, "
         f"padding {pd}; 4 + {plen} + 16 = {wire} bytes")
    c = "lakhan@sanwer"
    pr = 131 + len(c)
    show("§6.9", f"2. 131 + {len(c)} = {pr} = {pr // 8} × 8, so {(8 - pr % 8) % 8} bytes of padding")
    show("§6.9", f"3. (4 + 32) + 1 + (4 + 6) + (4 + 14) + (4 + 9) + 1 + (4 + 11) + (4 + 51) "
         f"= {36 + len(body('lakhan'))} bytes")
