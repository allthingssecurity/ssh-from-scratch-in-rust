#!/usr/bin/env python3
"""Chapter 13: every number the chapter works by hand, in its order.

  python3 code/ch13-certificates/byhand.py            the sums
  python3 code/ch13-certificates/byhand.py --answers  and the Your turn answers
  python3 code/ch13-certificates/byhand.py FILE       decodes one -cert.pub file,
                                                      field by field

A second calculator, independent of conch's Rust (Python's standard
library only). Running it is optional.
"""
import base64
import datetime
import struct
import sys

UTC = datetime.timezone.utc


def say(section, text):
    print("§%s %s" % (section, text))


def when(t):
    if t == 0xFFFFFFFFFFFFFFFF:
        return "forever"
    return datetime.datetime.fromtimestamp(t, UTC).strftime("%Y-%m-%dT%H:%M:%S")


def string(n):
    """A string on the wire: 4 bytes of length, then n bytes."""
    return 4 + n


def pairs(names):
    """(name, empty value) pairs inside one string."""
    inner = sum(string(len(n)) + string(0) for n in names)
    return inner


USER_EXTENSIONS = ["permit-X11-forwarding", "permit-agent-forwarding",
                   "permit-port-forwarding", "permit-pty", "permit-user-rc"]
CERT_NAME = "ssh-ed25519-cert-v01@openssh.com"


def cert_size(key_id, principals, extensions):
    fields = [
        ("type", string(len(CERT_NAME))),
        ("nonce", string(32)),
        ("public key", string(32)),
        ("serial", 8),
        ("role", 4),
        ("key id", string(len(key_id))),
        ("principals", string(sum(string(len(p)) for p in principals))),
        ("valid after", 8),
        ("valid before", 8),
        ("critical options", string(0)),
        ("extensions", string(pairs(extensions))),
        ("reserved", string(0)),
        ("signature key", string(51)),
        ("signature", string(83)),
    ]
    return fields, sum(n for _, n in fields)


def packet(payload):
    """Size on the wire before sealing: length, padding byte, payload,
    padding to a multiple of 8 with at least 4 (RFC 4253 6)."""
    n = 4 + 1 + payload
    pad = 8 - n % 8
    if pad < 4:
        pad += 8
    return n + pad, pad


def sums(answers):
    # 13.1: forty boxes, the lines Kavya keeps.
    boxes, people = 40, 2
    say("13.1", "known_hosts at head office: %d lines, one a box" % boxes)
    say("13.1", "authorized_keys on the boxes: %d boxes × %d people = %d lines"
        % (boxes, people, boxes * people))
    say("13.1", "when Dhruv leaves: %d lines to remove, one on each box" % boxes)
    say("13.1", "with one signing key: 1 known_hosts line; %d boxes × 1 line "
        "naming it = %d" % (boxes, boxes))

    # 13.2: Kavya's certificate, field by field.
    fields, total = cert_size("kavya@head-office", ["kavya"], USER_EXTENSIONS)
    say("13.2", "the type name: %d letters, 4 + %d = %d bytes as a string"
        % (len(CERT_NAME), len(CERT_NAME), string(len(CERT_NAME))))
    ext = [string(len(e)) + string(0) for e in USER_EXTENSIONS]
    say("13.2", "extensions: %s = %d, + 4 = %d bytes"
        % (" + ".join(str(e) for e in ext), sum(ext), sum(ext) + 4))
    say("13.2", "principals: kavya is 4 + 5 = 9 bytes inside, 4 + 9 = 13 bytes")
    size = dict(fields)
    whose = size["type"] + size["nonce"] + size["public key"]
    nums = size["serial"] + size["role"]
    names = size["key id"] + size["principals"]
    part1 = whose + nums + names
    dates = size["valid after"] + size["valid before"]
    opts = size["critical options"] + size["extensions"] + size["reserved"]
    ca = size["signature key"] + size["signature"]
    say("13.2", "whose key and which names: 36 + 36 + 36 = %d; 8 + 4 = %d; "
        "21 + 13 = %d; %d + %d + %d = %d" % (whose, nums, names, whose, nums, names,
                                           part1))
    say("13.2", "the dates: 8 + 8 = %d; the options: 4 + 134 + 4 = %d; "
        "the CA's part: 55 + 87 = %d" % (dates, opts, ca))
    say("13.2", "the four parts: %d + %d + %d + %d = %d bytes"
        % (part1, dates, opts, ca, part1 + dates + opts + ca))
    say("13.2", "%s = %d bytes" % (" + ".join(str(n) for _, n in fields), total))
    after, before = 1797206400 - 5 * 60, 1797206400 + 13 * 7 * 86400
    say("13.2", "a day: 24 × 60 × 60 = %d s; a week: 7 × 86400 = %d s"
        % (24 * 60 * 60, 7 * 86400))
    leap = len([y for y in range(1970, 2026) if y % 4 == 0])
    before_dec14 = (datetime.date(2026, 12, 14) - datetime.date(2026, 1, 1)).days
    days = 56 * 365 + leap + before_dec14
    say("13.2", "1970 to 2026: 56 years × 365 = %d days, + %d leap days = %d; "
        "+ %d days of 2026 before 14 December = %d"
        % (56 * 365, leap, 56 * 365 + leap, before_dec14, days))
    say("13.2", "now %d = %d days × 86400 s = %s"
        % (days * 86400, days, when(days * 86400)))
    say("13.2", "-5m: 1797206400 - 300 = %d = %s, %s"
        % (after, when(after), " ".join("%02x" % b for b in struct.pack(">Q", after))))
    say("13.2", "+13w: 1797206400 + 13 × 604800 = %d = %s, %s"
        % (before, when(before), " ".join("%02x" % b for b in struct.pack(">Q", before))))
    say("13.2", "forever: ff ff ff ff ff ff ff ff = %d" % 0xFFFFFFFFFFFFFFFF)
    say("13.2", "lexical order: X is hex %02x = %d, a is hex %02x = %d; %d comes "
        "first" % (ord("X"), ord("X"), ord("a"), ord("a"), ord("X")))

    # 13.3: the -cert.pub file conch writes.
    groups = (total + 2) // 3
    b64 = 4 * groups
    say("13.3", "base64: %d = %d × 3 + %d, so %d groups of 3 (the last one "
        "padded), %d × 4 = %d characters" % (total, total // 3, total % 3,
                                             groups, groups, b64))
    line = len(CERT_NAME) + 1 + b64 + 1 + len("kavya@head-office") + 1
    say("13.3", "the file: %d + 1 + %d + 1 + 17 + 1 = %d bytes"
        % (len(CERT_NAME), b64, line))

    # 13.4: the one known_hosts line.
    ca_b64 = 4 * ((51 + 2) // 3)
    ca_pub = len("ssh-ed25519") + 1 + ca_b64 + 1 + len("coop-ca") + 1
    front = len("@cert-authority") + 1 + len("*.coop.example") + 1
    say("13.4", "the CA's 51-byte key in base64: 51 = 17 × 3, 17 × 4 = %d "
        "characters" % ca_b64)
    say("13.4", "ca.pub: 11 + 1 + %d + 1 + 7 + 1 (end of line) = %d bytes"
        % (ca_b64, ca_pub))
    say("13.4", "known_hosts line: 15 + 1 + 14 + 1 = %d in front of ca.pub's %d: "
        "%d bytes" % (front, ca_pub, front + ca_pub))

    # 13.4: the server's reply with a host certificate in place of the key.
    _, sanwer = cert_size("sanwer-box", ["sanwer.coop.example"], [])
    _, depalpur = cert_size("depalpur-box", ["depalpur.coop.example"], [])
    s_id = string(len("sanwer-box"))
    s_names = string(string(len("sanwer.coop.example")))
    s_part1 = whose + nums + s_id + s_names
    say("13.4", "Sanwer's key id: 4 + 10 = %d; principals: 4 + 4 + 19 = %d; "
        "whose key and which names: 108 + 12 + %d + %d = %d"
        % (s_id, s_names, s_id, s_names, s_part1))
    say("13.4", "Sanwer's host certificate: %d + 16 + (4 + 4 + 4) + 142 = %d bytes"
        % (s_part1, sanwer))
    say("13.4", "Depalpur's: depalpur-box and depalpur.coop.example have 2 letters "
        "more each: 331 + 2 + 2 = %d" % depalpur)
    for name, ks in (("bare key", 51), ("Sanwer", sanwer), ("Depalpur", depalpur)):
        payload = 1 + string(ks) + string(32) + string(83)
        wire, pad = packet(payload)
        say("13.4", "reply, %s: 1 + (4 + %d) + (4 + 32) + (4 + 83) = %d; "
            "5 + %d + %d padding = %d bytes" % (name, ks, payload, payload, pad, wire))

    # 13.4: both KEXINITs gain the certificate's name and a comma.
    name = len(CERT_NAME) + 1
    for who, payload in (("the lab sshd's", 1026), ("conch's", 167)):
        wire, pad = packet(payload + name)
        say("13.4", "%s KEXINIT: payload %d + %d = %d; 5 + %d + %d padding = %d bytes"
            % (who, payload, name, payload + name, payload + name, pad, wire))

    # 13.5: Kavya's request grows by the name and the certificate.
    grow_name = len(CERT_NAME) - len("ssh-ed25519")
    grow_blob = total - 51
    say("13.5", "the request: name %d - 11 = %d, blob %d - 51 = %d, %d bytes more"
        % (len(CERT_NAME), grow_name, total, grow_blob, grow_name + grow_blob))
    say("13.5", "on the wire: 228 + %d = %d bytes (a multiple of 8: the padding "
        "stays; chapter 6's 228 with the book's login)" % (grow_name + grow_blob,
                                                           228 + grow_name + grow_blob))

    # 13.6: Dhruv's trial fortnight.
    a = 1796083200  # 2026-12-01T00:00:00Z
    b = 1797120000  # 2026-12-13T00:00:00Z
    say("13.6", "trial: %s to %s: %d - %d = %d s; %d ÷ 86400 = %d days"
        % (when(a), when(b), b, a, b - a, b - a, (b - a) // 86400))
    say("13.6", "rest of the internship: 13 weeks = 13 × 7 = 91 days")

    # 13.8: what Nikhil reads in the clear.
    say("13.8", "in the reply: key id sanwer-box (10 bytes), "
        "name sanwer.coop.example (19 bytes), serial 2, the dates")

    if answers:
        print("-- answers --")
        _, two = cert_size("mhow-box", ["mhow.coop.example", "mhow"], [])
        m_id = string(len("mhow-box"))
        m_names = string(string(len("mhow.coop.example")) + string(len("mhow")))
        m_part1 = whose + nums + m_id + m_names
        say("13.9", "1. key id 4 + 8 = %d; principals 4 + (4 + 17) + (4 + 4) = %d; "
            "108 + 12 + %d + %d = %d; %d + 16 + (4 + 4 + 4) + 142 = %d bytes"
            % (m_id, m_names, m_id, m_names, m_part1, m_part1, two))
        t, now = 0x6B36EC80, 1797206400
        say("13.9", "2. now is %d = 00 00 00 00 %s" % (
            now, " ".join("%02x" % b for b in struct.pack(">I", now))))
        say("13.9", "2. 6b 36 ec 80 = %d; %d - %d = %d s; %d ÷ 86400 = %d days "
            "after 14 December: %s" % (t, t, now, t - now, t - now,
                                       (t - now) // 86400, when(t)))
        say("13.9", "3. 52 weeks: 52 × 604800 = %d s = 52 × 7 = %d days; a box "
            "signed -5m:+52w on 2026-12-14 ends %s"
            % (52 * 604800, 52 * 7, when(1797206400 + 52 * 604800)))


def decode(path):
    words = open(path).read().split()
    blob = base64.b64decode(words[1])
    at = [0]

    def take(n):
        out = blob[at[0]:at[0] + n]
        at[0] += n
        return out

    def u32():
        return struct.unpack(">I", take(4))[0]

    def u64():
        return struct.unpack(">Q", take(8))[0]

    def s():
        return take(u32())

    def inner(b):
        out, i = [], 0
        while i < len(b):
            n = struct.unpack(">I", b[i:i + 4])[0]
            out.append(b[i + 4:i + 4 + n])
            i += 4 + n
        return out

    def hx(b, n=8):
        h = b.hex()
        return h if len(b) <= n else h[:2 * n] + "..."

    print("§13.2 %s: %d bytes of certificate" % (path, len(blob)))
    rows = []

    def row(field, value):
        start = at[0]
        v = value()
        rows.append((start, at[0] - start, field, v))
        return v

    row("type", lambda: s().decode())
    row("nonce", lambda: "%d bytes, %s" % (lambda b: (len(b), hx(b)))(s()))
    row("public key", lambda: "%d bytes, %s" % (lambda b: (len(b), hx(b)))(s()))
    row("serial", lambda: str(u64()))
    row("role", lambda: {1: "1 (user)", 2: "2 (host)"}.get(u32(), "?"))
    row("key id", lambda: '"%s"' % s().decode())
    row("principals", lambda: ",".join(p.decode() for p in inner(s())) or "(none)")
    row("valid after", lambda: (lambda t: "%d = %s" % (t, when(t)))(u64()))
    row("valid before", lambda: (lambda t: "%d = %s" % (t, when(t)))(u64()))
    for f in ("critical options", "extensions"):
        row(f, lambda: " ".join(n.decode() for n in inner(s())[0::2]) or "(none)")
    row("reserved", lambda: "%d bytes" % len(s()))
    row("signature key", lambda: (lambda b: "%d bytes, %s" % (len(b), inner(b)[0].decode()))(s()))
    row("signature", lambda: (lambda b: "%d bytes, %s, %d-byte signature"
                              % (len(b), inner(b)[0].decode(), len(inner(b)[1])))(s()))
    for start, size, field, v in rows:
        print("  %4d  %4d  %-16s %s" % (start, size, field, v))
    print("  sum of the sizes: %d" % sum(r[1] for r in rows))


if __name__ == "__main__":
    args = [a for a in sys.argv[1:] if a != "--answers"]
    if args:
        decode(args[0])
    else:
        sums("--answers" in sys.argv)
