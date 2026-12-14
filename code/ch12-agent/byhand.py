#!/usr/bin/env python3
"""Chapter 12, "The keyring (ssh-agent)": every number the chapter works by
hand, in the chapter's order, one line a step. A second, independent
calculator: standard library only, nothing from conch.

    python3 code/ch12-agent/byhand.py            the chapter's numbers
    python3 code/ch12-agent/byhand.py --answers  and the Your turn answers
"""
import sys


def s(n):
    """A string on the wire: 4 bytes of length, then n bytes."""
    return 4 + n


def sealed(payload):
    """Chapter 5's seal: type and payload padded (at least 4) to a multiple
    of 8, after the 4-byte length; then the 16-byte tag."""
    body = 1 + payload
    pad = 8 - body % 8
    if pad < 4:
        pad += 8
    return 4 + body + pad + 16, pad


def data(n):
    """CHANNEL_DATA carrying n bytes: type, channel, length, the bytes."""
    return 1 + 4 + 4 + n


BLOB = s(11) + s(32)          # "ssh-ed25519" and the 32-byte key
SIGBLOB = s(11) + s(64)       # "ssh-ed25519" and the 64-byte signature


def signed(n):
    """Chapter 6: what a publickey login signs, for a login of n letters."""
    return s(32) + 1 + s(n) + s(14) + s(9) + 1 + s(11) + s(BLOB)


def hostbound(n):
    """OpenSSH's publickey-hostbound-v00@openssh.com adds the box's key."""
    return s(32) + 1 + s(n) + s(14) + s(35) + 1 + s(11) + s(BLOB) + s(BLOB)


def sign_request(data_len):
    return 4 + 1 + s(BLOB) + s(data_len) + 4


# The by-hand SIGN_REQUEST, as conch's test `sign_request_by_hand` prints
# it (results/raw/ch12-test.txt): RFC 8032 7.1 TEST 1's key, a session id
# of 32 bytes of 0x11, the login "kavya", flags 0.
SIGN_HEX = (
    "00 00 00 d4 0d 00 00 00 33 00 00 00 0b 73 73 68 2d 65 64 32 35 35 31 39 "
    "00 00 00 20 d7 5a 98 01 82 b1 0a b7 d5 4b fe d3 c9 64 07 3a 0e e1 72 f3 "
    "da a6 23 25 af 02 1a 68 f7 07 51 1a 00 00 00 94 00 00 00 20 11 11 11 11 "
    "11 11 11 11 11 11 11 11 11 11 11 11 11 11 11 11 11 11 11 11 11 11 11 11 "
    "11 11 11 11 32 00 00 00 05 6b 61 76 79 61 00 00 00 0e 73 73 68 2d 63 6f "
    "6e 6e 65 63 74 69 6f 6e 00 00 00 09 70 75 62 6c 69 63 6b 65 79 01 00 00 "
    "00 0b 73 73 68 2d 65 64 32 35 35 31 39 00 00 00 33 00 00 00 0b 73 73 68 "
    "2d 65 64 32 35 35 31 39 00 00 00 20 d7 5a 98 01 82 b1 0a b7 d5 4b fe d3 "
    "c9 64 07 3a 0e e1 72 f3 da a6 23 25 af 02 1a 68 f7 07 51 1a 00 00 00 00")
# RFC 8032 7.1 TEST 1's public key, as the RFC prints it.
RFC8032_TEST1_PK = ("d75a980182b10ab7d54bfed3c964073a"
                    "0ee172f3daa62325af021a68f707511a")


def decode(msg):
    """Reads the SIGN_REQUEST field by field; returns (name, size, value)."""
    out, at = [], 0

    def u32():
        nonlocal at
        v = int.from_bytes(msg[at:at + 4], "big")
        at += 4
        return v

    def string():
        nonlocal at
        n = u32()
        v = msg[at:at + n]
        at += n
        return v

    out.append(("length", 4, u32()))
    out.append(("type", 1, msg[at]))
    at += 1
    blob = string()
    out.append(("key blob", 4 + len(blob), blob))
    d = string()
    out.append(("data", 4 + len(d), d))
    out.append(("flags", 4, u32()))
    assert at == len(msg)
    return out


def userauth_wire(n):
    """Chapter 6: the signed publickey request on the wire, login of n
    letters: 194 + n bytes of payload, sealed."""
    return sealed(194 + n)[0]


def main():
    # §12.2: ssh-add -l's first number
    print("§12.2 the key's size in bits: 32 bytes × 8 = %d" % (32 * 8))

    # §12.3: the five messages
    print("§12.3 REQUEST_IDENTITIES: 4 + 1 = %d bytes" % (4 + 1))
    print("§12.3 key blob: (4 + 11) + (4 + 32) = %d bytes" % BLOB)
    ans = 4 + 1 + 4 + s(BLOB) + s(12)
    print("§12.3 IDENTITIES_ANSWER, one key, comment kavya@laptop (12 letters): "
          "4 + 1 + 4 + (4 + 51) + (4 + 12) = %d bytes" % ans)
    print("§12.3 signed for kavya (chapter 6): (4 + 32) + 1 + (4 + 5) + (4 + 14) "
          "+ (4 + 9) + 1 + (4 + 11) + (4 + 51) = %d bytes" % signed(5))
    print("§12.3   that is the session id, 4 + 32 = 36, then the request without "
          "its signature, %d: 36 + %d = %d" % (signed(5) - 36, signed(5) - 36,
                                              signed(5)))
    req = sign_request(signed(5))
    print("§12.3 SIGN_REQUEST for kavya: 4 + 1 + (4 + 51) + (4 + 148) + 4 = %d "
          "bytes; the length field says %d = 0x%02x" % (req, req - 4, req - 4))
    print("§12.3 hex d4: d is 13, 13 × 16 + 4 = %d + 4 = %d"
          % (13 * 16, 13 * 16 + 4))
    msg = bytes.fromhex(SIGN_HEX.replace(" ", ""))
    print("§12.3 the test's SIGN_REQUEST: %d bytes" % len(msg))
    fields = decode(msg)
    for name, size, value in fields:
        if isinstance(value, bytes):
            print("§12.3   %-8s %3d bytes: %s ..." % (name, size,
                                                      value[:8].hex(" ")))
        else:
            print("§12.3   %-8s %3d bytes: %d" % (name, size, value))
    print("§12.3   4 + 1 + 55 + 152 + 4 = %d" % sum(f[1] for f in fields))
    pk = fields[2][2][-32:].hex()
    print("§12.3   the blob's 32-byte key is RFC 8032's TEST 1 key: %s"
          % ("yes" if pk == RFC8032_TEST1_PK else "NO"))
    d = fields[3][2]
    print("§12.3   data: session id (4 + 32) first, then type %d, then "
          "\"%s\"" % (d[36], d[41:46].decode()))
    print("§12.3 any login of n letters: 216 - 5 = 211, so 211 + n bytes; "
          "n = 7: %d" % (211 + 7))
    print("§12.3 signature blob: (4 + 11) + (4 + 64) = %d bytes" % SIGBLOB)
    print("§12.3 SIGN_RESPONSE: 4 + 1 + (4 + 83) = %d bytes" % (4 + 1 + s(SIGBLOB)))

    # §12.4: the saved run, a login name of 7 letters, two more than kavya
    print("§12.4 signed: 148 + 2 = 143 + 7 = %d bytes; SIGN_REQUEST: 216 + 2 = "
          "211 + 7 = %d bytes" % (signed(7), sign_request(signed(7))))
    sizes = {}
    for n in range(3, 18):
        sizes.setdefault(userauth_wire(n), []).append(n)
    print("§12.4 USERAUTH_REQUEST on the wire (chapter 6): " + "; ".join(
        "%d to %d letters: %d bytes" % (v[0], v[-1], k)
        for k, v in sorted(sizes.items())))

    # §12.5: conch's own agent
    print("§12.5 OpenSSH's limit: 256 KiB = 256 × 1,024 = %s bytes"
          % format(256 * 1024, ","))
    print("§12.5 IDENTITIES_ANSWER with no key (call 1): 4 + 1 + 4 = %d bytes"
          % (4 + 1 + 4))
    add = 4 + 1 + s(11) + s(32) + s(64)
    print("§12.5 ADD_IDENTITY: the private part, 32 + 32 = %d bytes; "
          "4 + 1 + 15 + 36 + 68 = %d, and the comment 4 + c" % (32 + 32, add))
    print("§12.5 ADD_IDENTITY: 4 + 1 + (4 + 11) + (4 + 32) + (4 + 64) + (4 + c) "
          "= %d + c" % (add + 4))
    print("§12.5   kavya@conch-agent (17 letters): %d; kavya@laptop (12): %d"
          % (add + s(17), add + s(12)))
    print("§12.5 IDENTITIES_ANSWER with kavya@conch-agent: 4 + 1 + 4 + (4 + 51) "
          "+ (4 + 17) = %d bytes" % (4 + 1 + 4 + s(BLOB) + s(17)))
    print("§12.5 REMOVE_IDENTITY: 4 + 1 + (4 + 51) = %d bytes" % (4 + 1 + s(BLOB)))
    sb = 4 + 1 + s(24) + s(BLOB) + s(32) + s(SIGBLOB) + 1
    print("§12.5 session-bind@openssh.com: 4 + 1 + (4 + 24) + (4 + 51) + (4 + 32) "
          "+ (4 + 83) + 1 = 5 + 28 + 55 + 36 + 87 + 1 = %d bytes" % sb)
    grow = 35 - 9
    print("§12.5 hostbound: the method grows 35 - 9 = %d; the box's key blob "
          "4 + 51 = %d; 143 + %d + %d = %d, so 224 + n; n = 7: %d bytes"
          % (grow, s(BLOB), grow, s(BLOB), hostbound(0), hostbound(7)))
    print("§12.5 its SIGN_REQUEST: 4 + 1 + (4 + 51) + (4 + 231) + 4 = %d bytes"
          % sign_request(hostbound(7)))
    print("§12.5   %d - %d = %d = 26 + 55 more than conch's"
          % (sign_request(hostbound(7)), sign_request(signed(7)),
             sign_request(hostbound(7)) - sign_request(signed(7))))

    # §12.6: forwarding, inside the connection
    req = 1 + 4 + s(26) + 1
    wire, pad = sealed(req)
    print("§12.6 auth-agent-req@openssh.com (26 letters): 1 + 4 + (4 + 26) + 1 "
          "= %d bytes of payload; padding %d; %d on the wire" % (req, pad, wire))
    op = 1 + s(22) + 4 + 4 + 4
    wire, pad = sealed(op)
    print("§12.6 CHANNEL_OPEN auth-agent@openssh.com (22 letters): 1 + (4 + 22) "
          "+ 4 + 4 + 4 = %d bytes of payload; 1 + %d = %d, a multiple of 8, but "
          "padding is at least 4: padding %d; %d on the wire"
          % (op, op, 1 + op, pad, wire))
    more = []
    for name, n in [("session-bind", 212), ("SUCCESS", 5),
                    ("REQUEST_IDENTITIES", 5), ("IDENTITIES_ANSWER", 80),
                    ("SIGN_REQUEST", 299), ("SIGN_RESPONSE", 92)]:
        wire, pad = sealed(data(n))
        more.append(wire - n)
        print("§12.6 %s %d bytes in CHANNEL_DATA: 1 + 4 + 4 + %d = %d; padding %d;"
              " 4 + 1 + %d + %d + 16 = %d on Nikhil's wire"
              % (name, n, n, data(n), pad, data(n), pad, wire))
    print("§12.6 on the wire, each costs %d to %d bytes more"
          % (min(more), max(more)))
    sizes = {}
    for n in range(0, 23):
        sizes.setdefault(sealed(data(sign_request(hostbound(n))))[0],
                         []).append(n)
    print("§12.6 the forwarded SIGN_REQUEST, 292 + n bytes, on the wire: " +
          "; ".join("%d to %d letters: %d" % (v[0], v[-1], k)
                    for k, v in sorted(sizes.items())))

    if "--answers" in sys.argv:
        print("-- answers --")
        print("1. SIGN_REQUEST for lakhan (6 letters): 211 + 6 = %d bytes"
              % sign_request(signed(6)))
        two = 4 + 1 + 4 + s(BLOB) + s(12) + s(BLOB) + s(7)
        print("2. IDENTITIES_ANSWER, kavya@laptop and nightly: 4 + 1 + 4 + "
              "(4 + 51 + 4 + 12) + (4 + 51 + 4 + 7) = %d bytes" % two)
        op = 1 + s(13) + 4 + 4 + 4
        wire, pad = sealed(op)
        print("3. CHANNEL_OPEN agent-connect (13 letters): 1 + (4 + 13) + 12 = %d "
              "bytes of payload; padding %d; %d on the wire" % (op, pad, wire))


if __name__ == "__main__":
    main()
