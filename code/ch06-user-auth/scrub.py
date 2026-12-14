#!/usr/bin/env python3
"""Chapter 6: takes the login name out of a saved run (results/raw/ch06-*.txt).

The lab sshd on the Mac runs as you, so a login to it names your own account,
in the text of conch's output and the sshd log, and, inside the hex dumps of
the packets, as bytes. This filter writes the name as <you> and its bytes as
"??", keeping every line as long as it was, so the counts in the text still
add up. run.sh pipes every Mac result through it.

    python3 scrub.py NAME < run.txt > results/raw/ch06-...txt
"""
import re
import sys

HEX_LINE = re.compile(r"^(\s+)((?:[0-9a-f]{2} )*[0-9a-f]{2})\s*$")


def scrub_block(lines, name):
    """lines: [(indent, [hex, ...])]; replaces the name's bytes anywhere in the
    run, even across a line end."""
    flat = [b for _, row in lines for b in row]
    want = [f"{c:02x}" for c in name.encode()]
    n = len(want)
    i = 0
    while i + n <= len(flat):
        if flat[i:i + n] == want:
            flat[i:i + n] = ["??"] * n
            i += n
        else:
            i += 1
    out, k = [], 0
    for indent, row in lines:
        out.append(indent + " ".join(flat[k:k + len(row)]))
        k += len(row)
    return out


def main():
    name = sys.argv[1]
    text = sys.stdin.read().splitlines()
    out, block = [], []

    def flush():
        if block:
            out.extend(scrub_block(block, name))
            block.clear()

    for line in text:
        m = HEX_LINE.match(line)
        if m:
            block.append((m.group(1), m.group(2).split(" ")))
            continue
        flush()
        out.append(line.replace(name, "<you>"))
    flush()
    print("\n".join(out))


if __name__ == "__main__":
    main()
