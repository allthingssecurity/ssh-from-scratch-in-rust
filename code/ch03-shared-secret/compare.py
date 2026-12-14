"""Chapter 3: compares what conch worked out in one login with what
OpenSSH worked out in the same login.

conch writes its values with `conch client --transcript FILE`. OpenSSH
10.5p1, built from its source with DEBUG_KEX and DEBUG_KEXECDH defined
(compare.sh), prints the same values as hex dumps on its standard error:
"client public key 25519:", "shared secret 25519", "encoded shared
secret:", "buffer len = N" (everything hashed into H), "hash", and
"key 'A'== key" to "key 'F'== key". This script reads both and says,
field by field, whether they hold the same bytes.

  python3 compare.py TRANSCRIPT SSHD_LOG [--golden OUT]

--golden writes one login's values (code/ch03-shared-secret/golden.txt):
the inputs as they crossed the wire, and every result as OpenSSH printed
it. Standard library only; exit status 1 if any field differs.
"""
import re
import sys

# OpenSSH's label -> conch's transcript name, in the order H is made.
LABELS = [
    ("client public key 25519:", "Q_C", "Q_C, conch's public key"),
    ("server public key 25519:", "Q_S", "Q_S, the server's public key"),
    ("shared secret 25519", "X", "X25519 result, 32 bytes"),
    ("encoded shared secret:", "K", "K as it goes into H"),
    ("buffer len = ", "HASHED", "everything hashed into H"),
    ("hash", "H", "H, the exchange hash"),
] + [("key '%s'== key" % c, c, "key " + c) for c in "ABCDEF"]


def read_transcript(path):
    out = {}
    for line in open(path):
        parts = line.split()
        if len(parts) == 2:
            out[parts[0]] = bytes.fromhex(parts[1])
    return out


def read_dumps(path):
    """{label: bytes} from OpenSSH's hex dumps. Lines from sshd's other
    processes can land in the middle of a dump line; they are cut out
    first, which joins the dump line again."""
    text = open(path, errors="replace").read()
    text = re.sub(r"debug\d: [^\n]*\n", "", text)
    dumps, label = {}, None
    for line in text.split("\n"):
        m = re.match(r"^(\d{4}): ", line)
        if m and label is not None:
            hexpart = line[6:6 + 48].split()
            dumps[label] += bytes(int(h, 16) for h in hexpart)
            continue
        label = None
        for theirs, _, _ in LABELS:
            if line.startswith(theirs):
                label = theirs
                dumps[label] = b""
    return dumps


def main():
    args = sys.argv[1:]
    golden = None
    if "--golden" in args:
        i = args.index("--golden")
        golden = args[i + 1]
        args = args[:i] + args[i + 2:]
    conch, openssh = read_transcript(args[0]), read_dumps(args[1])
    bad = 0
    print("%-28s %6s  %-11s %s" % ("field", "bytes", "first bytes", "conch and OpenSSH"))
    for theirs, ours, what in LABELS:
        a, b = conch.get(ours), openssh.get(theirs)
        if b is None:
            print("%-28s OpenSSH printed nothing" % what)
            bad += 1
            continue
        same = a == b
        bad += not same
        print("%-28s %6d  %-11s %s" % (what, len(b), b[:4].hex(),
                                       "the same" if same else "DIFFERENT"))
    print("%d of %d fields the same" % (len(LABELS) - bad, len(LABELS)))
    if golden:
        with open(golden, "w") as f:
            f.write("# One login, saved once: conch 0.3.0 (CONCH_SEED=20261214)\n"
                    "# against OpenSSH 10.5p1 built with DEBUG_KEX and DEBUG_KEXECDH\n"
                    "# (code/ch03-shared-secret/compare.sh). The inputs are as they\n"
                    "# crossed the wire; Q_S, K, H and A to F are as OpenSSH printed\n"
                    "# them. PRIVATE_C is a TEST key from the fixed seed.\n")
            for name in ["V_C", "V_S", "I_C", "I_S", "PRIVATE_C", "Q_C", "REPLY"]:
                f.write("%s %s\n" % (name, conch[name].hex()))
            for theirs, ours, _ in LABELS:
                if ours in ("Q_S", "X", "K", "H") or len(ours) == 1:
                    f.write("%s %s\n" % (ours, openssh[theirs].hex()))
    sys.exit(1 if bad else 0)


main()
