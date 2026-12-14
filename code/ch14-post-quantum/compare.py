"""Chapter 14: compares what conch worked out in one login with what
OpenSSH worked out in the same login, for mlkem768x25519-sha256 (and, as
in chapter 3, for curve25519-sha256).

conch writes its values with `conch client --transcript FILE`. OpenSSH
10.5p1, built from its source with DEBUG_KEX and DEBUG_KEXECDH defined
(compare.sh), prints the same values as hex dumps on its standard error.
This script reads both and says, field by field, whether they hold the
same bytes.

  python3 compare.py TRANSCRIPT SSHD_LOG [--golden OUT]

--golden writes one login's values (code/ch14-post-quantum/golden.txt):
the inputs as they crossed the wire, conch's test seeds, and every result
as OpenSSH printed it. Standard library only; exit status 1 if any field
differs.
"""
import re
import sys

KEYS = [("key '%s'== key" % c, c, "key " + c) for c in "ABCDEF"]

# OpenSSH's label -> conch's transcript name, in the order H is made.
HYBRID = [
    ("client public key mlkem768:", "EK", "ML-KEM public key, conch's"),
    ("client public key 25519:", "XPUB_C", "X25519 public key, conch's"),
    ("server cipher text:", "CT", "ML-KEM ciphertext"),
    ("server public key 25519:", "XPUB_S", "X25519 public key, the box's"),
    ("server kem key:", "K_PQ", "ML-KEM secret K_PQ"),
    ("concatenation of KEM key and ECDH shared key:", "K_PQ_K_CL",
     "K_PQ || K_CL"),
    ("encoded shared secret:", "K", "K as it goes into H"),
    ("buffer len = ", "HASHED", "everything hashed into H"),
    ("hash", "H", "H, the exchange hash"),
] + KEYS

CURVE = [
    ("client public key 25519:", "Q_C", "Q_C, conch's public key"),
    ("server public key 25519:", "Q_S", "Q_S, the server's public key"),
    ("shared secret 25519", "X", "X25519 result, 32 bytes"),
    ("encoded shared secret:", "K", "K as it goes into H"),
    ("buffer len = ", "HASHED", "everything hashed into H"),
    ("hash", "H", "H, the exchange hash"),
] + KEYS


def read_transcript(path):
    out = {}
    for line in open(path):
        parts = line.split()
        if len(parts) == 2:
            out[parts[0]] = bytes.fromhex(parts[1])
    return out


def read_dumps(path, labels):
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
        for theirs, _, _ in labels:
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
    conch = read_transcript(args[0])
    hybrid = conch.get("KEX") == b"mlkem768x25519-sha256"
    labels = HYBRID if hybrid else CURVE
    openssh = read_dumps(args[1], labels)
    bad = 0
    print("%-30s %6s  %-11s %s" % ("field", "bytes", "first bytes",
                                    "conch and OpenSSH"))
    for theirs, ours, what in labels:
        a, b = conch.get(ours), openssh.get(theirs)
        if b is None:
            print("%-30s OpenSSH printed nothing" % what)
            bad += 1
            continue
        same = a == b
        bad += not same
        print("%-30s %6d  %-11s %s" % (what, len(b), b[:4].hex(),
                                       "the same" if same else "DIFFERENT"))
    print("%d of %d fields the same" % (len(labels) - bad, len(labels)))
    if golden:
        with open(golden, "w") as f:
            f.write("# One login, saved once: conch 0.14.0 (CONCH_SEED=20261214)\n"
                    "# against OpenSSH 10.5p1 built with DEBUG_KEX and DEBUG_KEXECDH\n"
                    "# (code/ch14-post-quantum/compare.sh), mlkem768x25519-sha256.\n"
                    "# The inputs are as they crossed the wire; MLKEM_D, MLKEM_Z\n"
                    "# and PRIVATE_C are conch's TEST seeds from the fixed seed;\n"
                    "# K_PQ, K_PQ_K_CL, K, H and A to F are as OpenSSH printed them.\n")
            for name in ["V_C", "V_S", "I_C", "I_S", "MLKEM_D", "MLKEM_Z",
                         "PRIVATE_C", "Q_C", "REPLY"]:
                f.write("%s %s\n" % (name, conch[name].hex()))
            for theirs, ours, _ in labels:
                if ours in ("K_PQ", "K_PQ_K_CL", "K", "H") or len(ours) == 1:
                    f.write("%s %s\n" % (ours, openssh[theirs].hex()))
    sys.exit(1 if bad else 0)


main()
