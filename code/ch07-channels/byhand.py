#!/usr/bin/env python3
"""Chapter 7, "Many calls on one line (channels)": every number the chapter
works by hand, recomputed with nothing but Python's standard library (Python
3.9 or newer). A second, independent calculator: it shares no code with
conch. One line per worked step, in the chapter's order, each labelled with
its section. The "Your turn" answers print only with --answers.

    python3 code/ch07-channels/byhand.py [--answers]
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


# §7.3 the window and the largest packet conch offers (OpenSSH's own)
show("§7.3", f"32 × 1,024 = {32 * 1024:,} bytes: the largest data packet")
show("§7.3", f"64 × 32,768 = {64 * 32768:,} bytes: the window")
show("§7.3", f"2,097,152 in hex: {64 * 32768:08x}, as a uint32: "
     f"{' '.join(f'{b:02x}' for b in u32(64 * 32768))}")
show("§7.3", f"32,768 as a uint32: {' '.join(f'{b:02x}' for b in u32(32768))}")
show("§7.3", f"hex 20 = 2 × 16 + 0 = {0x20}; in the second byte, each worth 65,536: "
     f"{0x20} × 65,536 = {0x20 * 65536:,}")
show("§7.3", f"hex 80 = 8 × 16 + 0 = {0x80}; in the third byte, each worth 256: "
     f"{0x80} × 256 = {0x80 * 256:,}")

# §7.3 CHANNEL_OPEN "session"
op = bytes([90]) + string("session") + u32(0) + u32(2097152) + u32(32768)
show("§7.3", f"CHANNEL_OPEN: 1 + (4 + 7) + 4 + 4 + 4 = {len(op)} bytes of payload")
sealed_line("§7.3", len(op))
conf = 1 + 4 + 4 + 4 + 4
show("§7.3", f"OPEN_CONFIRMATION: 1 + 4 + 4 + 4 + 4 = {conf} bytes of payload")
sealed_line("§7.3", conf)

# §7.4 exec "uname -a", and the box's answers
ex = bytes([98]) + u32(0) + string("exec") + bytes([1]) + string("uname -a")
show("§7.4", f"\"uname -a\" is {len('uname -a')} letters, \"exec\" is 4")
show("§7.4", f"exec request: 1 + 4 + (4 + 4) + 1 + (4 + 8) = {len(ex)} bytes of payload")
sealed_line("§7.4", len(ex))
show("§7.4", "WINDOW_ADJUST: 1 + 4 + 4 = 9 bytes of payload")
sealed_line("§7.4", 9)
show("§7.4", "CHANNEL_SUCCESS, EOF, CLOSE: 1 + 4 = 5 bytes of payload")
sealed_line("§7.4", 5)
show("§7.4", "1 + 5 = 6: the next multiple of 8 is 8, but 8 − 6 = 2 is fewer than 4, "
     "so 16, and 16 − 6 = 10 bytes of padding")
uname = 134
show("§7.4", f"CHANNEL_DATA with {uname} bytes of uname: 1 + 4 + (4 + {uname}) = "
     f"{9 + uname} bytes of payload")
sealed_line("§7.4", 9 + uname)
show("§7.4", f"1 + {9 + uname} = {10 + uname} is already a multiple of 8, but 0 bytes of padding "
     f"is fewer than 4, so {10 + uname + 8}, and 8 bytes of padding")
es = 1 + 4 + 4 + len("exit-status") + 1 + 4
show("§7.4", f"exit-status: 1 + 4 + (4 + 11) + 1 + 4 = {es} bytes of payload")
sealed_line("§7.4", es)
k_to_l = [52, 52, 36, 36, 44]
l_to_k = [628, 180, 44, 36, 36, 172, 36, 52, 36]
show("§7.4", f"channel part, K to L: {' + '.join(map(str, k_to_l))} = {sum(k_to_l)} bytes")
show("§7.4", f"in groups: 2 × 52 + 2 × 36 + 44 = {2 * 52} + {2 * 36} + 44 = "
     f"{2 * 52 + 2 * 36 + 44}")
show("§7.4", f"channel part, L to K: {' + '.join(map(str, l_to_k))} = {sum(l_to_k)} bytes")
notes, small, rest3 = 628 + 180, 4 * 36, 44 + 172 + 52
show("§7.4", f"in groups: 628 + 180 = {notes}; 4 × 36 = {small}; 44 + 172 + 52 = {rest3}; "
     f"{notes} + {small} + {rest3} = {notes + small + rest3:,}")

# §7.5 standard error: type 95 carries one more uint32 than type 94
err = 126
show("§7.5", f"EXTENDED_DATA with {err} bytes: 1 + 4 + 4 + (4 + {err}) = {13 + err} "
     "bytes of payload")
sealed_line("§7.5", 13 + err)

# §7.6 Sharda bua's board: a window of 1,000 and the 1,832-byte ledger
win, ledger = 1000, 1832
show("§7.6", f"window {win:,}, ledger {ledger:,}: first {min(win, ledger):,} bytes, "
     f"window {win:,} - {win:,} = 0")
rest = ledger - win
show("§7.6", f"line busy: {ledger:,} - {win:,} = {rest} bytes wait at the box")
show("§7.6", f"WINDOW_ADJUST adds {win:,}: window 0 + {win:,} = {win:,}")
show("§7.6", f"the last {rest} bytes: window {win:,} - {rest} = {win - rest}")
show("§7.6", f"{win - rest} is no more than half of {win:,} ({win // 2}): "
     f"give back {rest}, window {win - rest} + {rest} = {win:,}")
sealed_line("§7.6", 9 + 1000)
show("§7.6", "the last 832 bytes: 1 + 4 + (4 + 832) = 841 bytes of payload")
sealed_line("§7.6", 9 + 832)

# §7.8 Dhruv ignores the window: OpenSSH allows a tenth more
upd = 4 * 1024 * 1024
show("§7.8", f"4 MiB = 4 × 1,048,576 = {upd:,} bytes = {upd // 32768} × 32,768")
show("§7.8", f"a full data packet: 1 + 4 + (4 + 32,768) = {9 + 32768:,} bytes of payload")
sealed_line("§7.8", 9 + 32768)
grace = 2097152 // 10
show("§7.8", f"OpenSSH's grace: 2,097,152 / 10 = {2097152 / 10:,}, "
     f"in whole bytes {grace:,}")
for n in range(1, 8):
    over = n * 32768
    verdict = "more than" if over > grace else "not more than"
    show("§7.8", f"{n} × 32,768 = {over:,}: {verdict} {grace:,}")
show("§7.8", f"pipe room: 2 × 32,768 = {2 * 32768:,}")
show("§7.8", f"conch's 96 packets: 96 × 32,768 = {96 * 32768:,}; 96 − 64 = {96 - 64} past the window")

# §7.10 the escape byte, as hex and as od prints it (base 8)
show("§7.10", f"hex 1b = 1 × 16 + 11 = {0x1b}; od's 033 = 3 × 8 + 3 = {0o33}")

answers = [
    # 1: exec "cat ledger.csv" (14 letters)
    lambda: (
        "§7.11 answer 1: 1 + 4 + (4 + 4) + 1 + (4 + 14) = "
        f"{1 + 4 + 8 + 1 + 4 + 14} bytes of payload; "
        f"{sealed(1 + 4 + 8 + 1 + 4 + 14)[2]} bytes on the wire"
    ),
    # 2: a window of 4,000 and 10,000 bytes, adjust when half or less is left
    lambda: "§7.11 answer 2: " + window_story(4000, 10000),
    # 3: Dhruv with 16,384-byte packets
    lambda: (
        f"§7.11 answer 3: 12 × 16,384 = {12 * 16384:,} is not more than {grace:,}; "
        f"13 × 16,384 = {13 * 16384:,} is: the 13th packet past the window"
    ),
]


def window_story(size, total):
    """Packets of at most the window; adjust once half or less is left."""
    left, sent, adjusts, steps = size, 0, 0, []
    while sent < total:
        n = min(left, total - sent)
        sent += n
        left -= n
        steps.append(n)
        if left <= size // 2 and sent < total:
            adjusts += 1
            left = size
    return (f"data packets {' + '.join(f'{s:,}' for s in steps)} = {total:,}; "
            f"{adjusts} WINDOW_ADJUSTs")


if "--answers" in sys.argv[1:]:
    print("-- answers --")
    for a in answers:
        print(a())
