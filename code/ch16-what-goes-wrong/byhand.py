#!/usr/bin/env python3
"""Chapter 16, "What goes wrong, and the close": every number the chapter
works by hand, in the chapter's order, one line a step. A second,
independent calculator: standard library only, nothing from conch.

    python3 code/ch16-what-goes-wrong/byhand.py            the chapter's numbers
    python3 code/ch16-what-goes-wrong/byhand.py --answers  and the Your turn answers
"""
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))


def say(section, text):
    print("§%s %s" % (section, text))


def on_wire(payload, block=8):
    """Chapter 2's rule, before NEWKEYS: 4 + 1 + payload + padding, a
    multiple of 8, at least 4 bytes of padding."""
    body = 4 + 1 + payload
    pad = block - body % block
    if pad < 4:
        pad += block
    return body + pad, pad


def sealed(payload):
    """Chapter 5's rule for chacha20-poly1305@openssh.com: padding makes
    1 + payload + padding a multiple of 8 (the length is not counted),
    at least 4; then 4 bytes of length and 16 of tag."""
    inner = 1 + payload
    pad = 8 - inner % 8
    if pad < 4:
        pad += 8
    return 4 + inner + pad + 16, pad


def name_list(names):
    return 4 + len(",".join(names))


# --- 16.2: an IGNORE, and the count -----------------------------------
p = 1 + 4 + 0
w, pad = on_wire(p)
say("16.2", "IGNORE: payload 1 (type 2) + 4 (an empty string) = %d; 4 + 1 + %d = %d; padding %d: %d bytes"
    % (p, p, 4 + 1 + p, pad, w))
box = ["KEXINIT", "KEX_ECDH_REPLY", "NEWKEYS", "EXT_INFO", "SERVICE_ACCEPT"]
say("16.2", "the box counts what it sends: %s"
    % ", ".join("%s %d" % (m, i) for i, m in enumerate(box)))
kavya = ["KEXINIT", "IGNORE", "KEX_ECDH_REPLY", "NEWKEYS"]
say("16.2", "Kavya counts what she reads, with Nikhil's IGNORE: %s; next sealed one %d"
    % (", ".join("%s %d" % (m, i) for i, m in enumerate(kavya)), len(kavya)))
say("16.2", "the box seals EXT_INFO as %d and SERVICE_ACCEPT as %d; Kavya opens her first sealed packet as %d"
    % (3, 4, len(kavya)))

# --- 16.3: the 348 bytes Nikhil drops ---------------------------------
pairs = [4 + 15 + 4 + 203, 4 + 31 + 4 + 1, 4 + 16 + 4 + 1, 4 + 13 + 4 + 1]
ext = 1 + 4 + sum(pairs)
w, pad = sealed(ext)
say("16.3", "EXT_INFO payload (chapter 6): four pairs %s = %d; 1 + 4 + %d = %d"
    % (" + ".join(str(x) for x in pairs), sum(pairs), sum(pairs), ext))
say("16.3", "sealed: 1 + %d = %d, padding %d makes %d; 4 + %d + 16 = %d bytes on the wire"
    % (ext, 1 + ext, pad, 1 + ext + pad, 1 + ext + pad, w))
say("16.3", "what reached Kavya, against what the box sent: + 16 (the IGNORE) - %d (EXT_INFO) = %d bytes"
    % (w, 16 - w))

# --- 16.4: which seals, and how many servers --------------------------
inner = 1 + ext
gpad = 16 - inner % 16
if gpad < 4:
    gpad += 16
say("16.4", "EXT_INFO under aes256-gcm (chapter 15: a multiple of 16): 1 + %d = %d, padding %d makes %d; 4 + %d + 16 = %d bytes"
    % (ext, inner, gpad, inner + gpad, inner + gpad, 4 + inner + gpad + 16))
say("16.4", "GCM's invocation counter: the box seals EXT_INFO at the counter's first value and SERVICE_ACCEPT at the next; Kavya opens the first packet that reaches her at the first value, so its tag fails")
say("16.4", "the paper's scan, early October 2023: 15.164 million servers; 71.6%% of them is %.2f million"
    % (15.164 * 0.716))
say("16.4", "ChaCha20-Poly1305 supported by 67.58%%: %.2f million; CBC-EtM by 17.24%%: %.2f million"
    % (15.164 * 0.6758, 15.164 * 0.1724))

# --- 16.5: strict KEX on conch's menu ---------------------------------
c14 = ["mlkem768x25519-sha256", "curve25519-sha256", "ext-info-c"]
c16 = c14 + ["kex-strict-c", "kex-strict-c-v00@openssh.com"]
base = 189
grow = name_list(c16) - name_list(c14)
say("16.5", "conch's client KEXINIT: payload %d + %d (\",kex-strict-c\") + %d (\",kex-strict-c-v00@openssh.com\") = %d"
    % (base, len(",kex-strict-c"), len(",kex-strict-c-v00@openssh.com"), base + grow))
w0, pad0 = on_wire(base)
w1, pad1 = on_wire(base + grow)
say("16.5", "on the wire: 4 + 1 + %d = %d, padding %d: %d bytes (chapter 14: %d, padding %d)"
    % (base + grow, 4 + 1 + base + grow, pad1, w1, w0, pad0))
s14 = ["mlkem768x25519-sha256", "curve25519-sha256"]
server = (1 + 16 + name_list(s14) + name_list(["ssh-ed25519"])
          + 2 * name_list(["chacha20-poly1305@openssh.com"]) + 2 * 4
          + 2 * name_list(["none"]) + 2 * 4 + 1 + 4)
s16 = s14 + ["kex-strict-s", "kex-strict-s-v00@openssh.com"]
server16 = server - name_list(s14) + name_list(s16)
ws, pads = on_wire(server16)
say("16.5", "conch-server's KEXINIT: payload %d + 13 + 29 = %d; 4 + 1 + %d = %d, padding %d: %d bytes"
    % (server, server16, server16, 4 + 1 + server16, pads, ws))
say("16.5", "under strict KEX, both counts after NEWKEYS: Kavya's SERVICE_REQUEST 0, the box's EXT_INFO 0, SERVICE_ACCEPT 1")
say("16.5", "with Nikhil's IGNORE: Kavya refuses it as her packet 1, before NEWKEYS; had she passed it over, she would open SERVICE_ACCEPT (the box's 1) as 0")

# --- 16.5, for the curious: moving the count back --------------------
n = 2 ** 32 - 1
say("16.5", "to move a count back by 1 instead: 2^32 - 1 = %s IGNOREs of 16 bytes = %s bytes, about %.1f GB"
    % ("{:,}".format(n), "{:,}".format(n * 16), n * 16 / 1e9))

# --- 16.7: regreSSHion -------------------------------------------------
say("16.7", "LoginGraceTime 120 s by default; the lab run: 2 s; Qualys: about 10,000 tries, 6 to 8 hours")
say("16.7", "6 hours = %d s; 8 hours = %d s; a try every %.1f to %.1f s"
    % (6 * 3600, 8 * 3600, 6 * 3600 / 10000, 8 * 3600 / 10000))

# --- 16.8: the xz backdoor's half second -------------------------------
say("16.8", "Freund's ssh login: 0.807 s - 0.299 s = %.3f s more; 0.807 / 0.299 = %.1f times as long"
    % (0.807 - 0.299, 0.807 / 0.299))

# the 21 logins each that run.sh timed (results/raw/ch16-timing.txt):
# "conch: median M ms, fastest F, slowest S"
TIMES = os.path.join(HERE, "..", "..", "results", "raw", "ch16-timing.txt")
if os.path.exists(TIMES):
    t = {}
    for line in open(TIMES):
        m = re.match(r"(conch|ssh): median ([\d.]+) ms, fastest ([\d.]+), slowest ([\d.]+)", line)
        if m:
            t[m.group(1)] = [float(x) for x in m.groups()[1:]]
    (cm, cf, cs), (sm, sf, ss) = t["conch"], t["ssh"]
    say("16.8", "the spread here: conch %.1f - %.1f = %.1f ms, ssh %.1f - %.1f = %.1f ms"
        % (cs, cf, cs - cf, ss, sf, ss - sf))
    say("16.8", "conch's median + Freund's 0.508 s: %.1f + 508 = %.1f ms, %.1f times the slowest of the 21"
        % (cm, cm + 508, (cm + 508) / cs))

# --- 16.11: tonight's ledger through the tap ---------------------------
k_clear = 19 + 240 + 1232 + 16
l_clear = 22 + 1040 + 1280 + 16
say("16.11", "in clear from Kavya: 19 + 240 + 1232 + 16 = %d; from the box: 22 + 1040 + 1280 + 16 = %d"
    % (k_clear, l_clear))
say("16.11", "sealed: %d - %d = %d from Kavya, %d - %d = %d from the box; Nikhil's copy: 2283 + 6226 = %d"
    % (2283, k_clear, 2283 - k_clear, 6226, l_clear, 6226 - l_clear, 2283 + 6226))

if "--answers" in sys.argv:
    print("-- answers --")
    # 1: two packets dropped
    say("16.12", "1. 348 + 44 = %d sealed bytes dropped; the counts agree again, but Kavya waits for a SERVICE_ACCEPT "
        "that never comes and the box waits for her login request: nothing moves until the box's LoginGraceTime "
        "(120 s) closes the line" % (348 + 44))
    # 2: the pre-standard name only
    only = base + len(",kex-strict-c-v00@openssh.com")
    w2, pad2 = on_wire(only)
    say("16.12", "2. payload %d + 29 = %d; 4 + 1 + %d = %d, padding %d: %d bytes; OpenSSH 10.5p1 sends only that name, so strict KEX still comes on"
        % (base, only, only, 4 + 1 + only, pad2, w2))
    # 3: a second key exchange
    say("16.12", "3. 1,000 sealed packets, then KEXINIT 1000, KEX_ECDH_INIT 1001, NEWKEYS 1002: next packet 0 under strict KEX, 1003 without")
