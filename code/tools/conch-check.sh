#!/bin/sh
# Builds conch the way every chapter must leave it: formatted, no warnings,
# clippy clean, tests passing, no dependency but the ones the book allows,
# and unsafe code only in the terminal modules. Niced, 2 jobs, one shared
# build folder (ssh-book/target), so the Mac stays responsive and the disk
# holds one build, not one per chapter.
#   sh code/tools/conch-check.sh
# vendor/veil and vendor/bedrock are copied and read only (vendor/NOTE.md):
# they are built and tested, never reformatted or linted. So are conch's
# three copied files (conch/NOTE.md); rustfmt already leaves them as they
# are, so `cargo fmt --check -p conch` covers them without changing them.
# Adapted from the VPN book's code/tools/pouch-check.sh.
set -e
CODE=$(cd "$(dirname "$0")/.." && pwd)
[ -f "$CODE/lab/env.sh" ] && . "$CODE/lab/env.sh"
export CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-$CODE/../target}
cd "$CODE"
nice -n 19 cargo fmt --check -p conch
RUSTFLAGS="-D warnings" nice -n 19 cargo build -q -j 2
nice -n 19 cargo clippy -q -j 2 -p conch --all-targets -- -D warnings
# NIST's ML-KEM files arrive in chapter 14 (sh code/lab/setup.sh acvp).
# Until then bedrock's two ACVP tests are skipped, and this says so.
if [ ! -f "${ACVP_DIR:-$CODE/lab/acvp}/ML-KEM-keyGen-FIPS203/internalProjection.json" ]; then
  echo "conch-check: no ACVP files yet (sh code/lab/setup.sh acvp, chapter 14): bedrock's ACVP tests skipped"
  export ACVP_SKIP=1
fi
nice -n 19 cargo test -q -j 2
# From scratch (WRITERS.md): conch's normal dependencies are libc (from
# chapter 8, for the terminal) and the vendored bedrock and veil (from
# chapter 14), or nothing. No crypto crates, no other crates at all.
DEPS=$(nice -n 19 cargo tree -q -p conch -e normal --prefix none |
  sed 's/ .*//' | sort -u |
  grep -v -x -e conch -e libc -e bedrock -e veil || true)
if [ -n "$DEPS" ]; then
  echo "conch-check: conch depends on crates the book does not allow: $DEPS" >&2
  exit 1
fi
grep -q '^#!\[deny(unsafe_code)\]' conch/src/lib.rs || {
  echo "conch-check: conch/src/lib.rs lost #![deny(unsafe_code)]" >&2
  exit 1
}
# Unsafe code is allowed only in the terminal modules (src/pty*.rs,
# src/term*.rs, or the folders src/pty/ and src/term/).
BAD=$(grep -rlE '^[[:space:]]*#!?\[allow\([^]]*unsafe_code' conch/src |
  grep -v -e '^conch/src/pty[^/]*\.rs$' -e '^conch/src/pty/' \
    -e '^conch/src/term[^/]*\.rs$' -e '^conch/src/term/' || true)
if [ -n "$BAD" ]; then
  echo "conch-check: allow(unsafe_code) outside the terminal modules: $BAD" >&2
  exit 1
fi
# The copied files stay byte-identical below their provenance comment
# (conch/NOTE.md): a change shows up here, not in review.
for f in x25519 chacha20 poly1305; do
  grep -q "^// Copied unchanged from the VPN book's pouch" "conch/src/$f.rs" || {
    echo "conch-check: conch/src/$f.rs lost its provenance comment" >&2
    exit 1
  }
done
echo "conch: builds clean, no dependency the book does not allow ($(rustc --version))"
