#!/bin/sh
# Chapter 14: chapter 3's comparison again, for the hybrid key exchange.
# Did conch work out the same ML-KEM secret, the same K, the same H and
# the same six keys as OpenSSH, in the same login? OpenSSH 10.5p1, built
# from its release file with DEBUG_KEX and DEBUG_KEXECDH, prints them:
# kexmlkem768x25519.c dumps both public keys, the ciphertext, the ML-KEM
# secret ("server kem key"), the two secrets side by side and the encoded
# K; kexgen.c dumps everything hashed into H, and H; kex.c the six keys.
#
# From the code folder:
#   sh ch14-post-quantum/compare.sh                   one login, hybrid
#   sh ch14-post-quantum/compare.sh 20                twenty logins
#   sh ch14-post-quantum/compare.sh 1 --kex curve25519-sha256
#                                                     chapter 3's method
#   GOLDEN=ch14-post-quantum/golden.txt sh ch14-post-quantum/compare.sh
#                                                     (how golden.txt was saved)
#
# The build is chapter 3's: if code/lab/out/ch03/ already holds it, this
# script uses it; otherwise it downloads openssh-10.5p1.tar.gz (2.3 MB)
# into code/lab/cache/, checks its SHA-256 against the release notes and
# builds sshd, sshd-session and sshd-auth in code/lab/out/ch14/ (about one
# to two minutes with two jobs; it needs a C compiler, which Rust's linker
# already uses). Nothing is installed; nothing touches ~/.ssh. The sshd's
# host key is a TEST key made here.
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/../lab/env.sh"
N=${1:-1}
[ $# -gt 0 ] && shift
PORT=${DEBUG_SSHD_PORT:-2241}
VERSION=openssh-10.5p1
# https://www.openssh.com/txt/release-10.5: "SHA256 (openssh-10.5p1.tar.gz)
# = 1E0oqDnqna+WnMaRUP3lmRCys5Nh2tgaO9bL0ZIY2xE=" (base64)
SUM=1E0oqDnqna+WnMaRUP3lmRCys5Nh2tgaO9bL0ZIY2xE=
URL=https://cdn.openbsd.org/pub/OpenBSD/OpenSSH/portable/$VERSION.tar.gz
CACHE_DIR=$(_lab cache)/cache
W=$OUT/ch14
D=$W/debug-sshd
mkdir -p "$CACHE_DIR" "$W"

if [ -x "$OUT/ch03/$VERSION/sshd-auth" ]; then
  SRC=$OUT/ch03/$VERSION
else
  SRC=$W/$VERSION
fi
if [ ! -x "$SRC/sshd-auth" ]; then
  if [ ! -f "$CACHE_DIR/$VERSION.tar.gz" ]; then
    echo "compare: downloading $VERSION.tar.gz"
    curl -fsSL -o "$CACHE_DIR/$VERSION.tar.gz.part" "$URL"
    mv "$CACHE_DIR/$VERSION.tar.gz.part" "$CACHE_DIR/$VERSION.tar.gz"
  fi
  GOT=$(python3 -c 'import base64,hashlib,sys
print(base64.b64encode(hashlib.sha256(open(sys.argv[1],"rb").read()).digest()).decode())' \
    "$CACHE_DIR/$VERSION.tar.gz")
  if [ "$GOT" != "$SUM" ]; then
    echo "compare: $VERSION.tar.gz has SHA-256 $GOT, not $SUM" >&2
    exit 1
  fi
  echo "compare: building $VERSION with DEBUG_KEX and DEBUG_KEXECDH (about one to two minutes)"
  rm -rf "$SRC"
  tar -xzf "$CACHE_DIR/$VERSION.tar.gz" -C "$W"
  (cd "$SRC" &&
    nice -n 19 ./configure -q --without-openssl --with-sandbox=no \
      CFLAGS="-O1 -DDEBUG_KEX -DDEBUG_KEXECDH" >"$W/configure.log" 2>&1 &&
    nice -n 19 make -j 2 sshd sshd-session sshd-auth >"$W/make.log" 2>&1) || {
    echo "compare: the build failed; see $W/configure.log and $W/make.log" >&2
    exit 1
  }
fi

mkdir -p "$D"
chmod 700 "$D"
[ -f "$D/host_ed25519" ] ||
  ssh-keygen -q -t ed25519 -N '' -C conch-lab-debug-host -f "$D/host_ed25519"
echo "[127.0.0.1]:$PORT $(cut -d ' ' -f 1,2 "$D/host_ed25519.pub")" \
  >"$D/known_hosts"
cat >"$D/sshd_config" <<EOF
# OpenSSH 10.5p1 with its key-exchange dumps (compare.sh writes this file).
Port $PORT
ListenAddress 127.0.0.1
HostKey "$D/host_ed25519"
PidFile "$D/sshd.pid"
AuthorizedKeysFile "$D/authorized_keys"
PasswordAuthentication no
KbdInteractiveAuthentication no
PerSourcePenalties no
SshdSessionPath "$SRC/sshd-session"
SshdAuthPath "$SRC/sshd-auth"
LogLevel DEBUG1
EOF
"$SRC/sshd" -t -f "$D/sshd_config"

# Another chapter's writer may rebuild the shared target/ at any moment,
# so this chapter runs its own copy, checked by its version.
own_conch() {
  for _ in 1 2 3; do
    nice -n 19 cargo build -q --release -j 2 --manifest-path "$CODE/Cargo.toml"
    rm -f "$W/conch"
    cp "$CARGO_TARGET_DIR/release/conch" "$W/conch"
    if [ "$("$W/conch" --version)" = "conch 0.14.0" ]; then
      CONCH="$W/conch"
      return 0
    fi
    sleep 2
  done
  echo "ch14: target/release/conch is not conch 0.14.0" >&2
  exit 1
}
own_conch
SEED=${CONCH_SEED:-$FIXED_SEED}
same=0
i=1
while [ "$i" -le "$N" ]; do
  # -d: one connection, every line on standard error, then sshd exits.
  "$SRC/sshd" -d -f "$D/sshd_config" >"$D/login-$i.log" 2>&1 &
  SSHD_PID=$!
  for _ in 1 2 3 4 5 6 7 8 9 10; do
    lsof -nP -iTCP:"$PORT" -sTCP:LISTEN >/dev/null 2>&1 && break
    sleep 0.1
  done
  # A new seed each login, so conch's keys differ too.
  rm -f "$D/login-$i.txt"
  CONCH_SEED=$((SEED + i - 1)) "$CONCH" client --show-secrets \
    --known-hosts "$D/known_hosts" --transcript "$D/login-$i.txt" \
    "$@" "127.0.0.1:$PORT" >"$D/conch-$i.txt" 2>&1 || true
  wait "$SSHD_PID" 2>/dev/null || true
  if [ ! -s "$D/login-$i.txt" ]; then
    # conch stopped before the keys: it says why on its last line.
    printf 'login %2d: conch stopped: %s\n' "$i" \
      "$(tail -n 1 "$D/conch-$i.txt" | sed 's/^conch: error: //')"
    i=$((i + 1))
    continue
  fi
  kex=$(sed -n 's/^KEX \(.*\)/\1/p' "$D/login-$i.txt" |
    python3 -c 'import sys; print(bytes.fromhex(sys.stdin.read().strip()).decode())')
  first=$(sed -n 's/^X \(..\).*/\1/p' "$D/login-$i.txt")
  klen=$(sed -n 's/^K \(.*\)/\1/p' "$D/login-$i.txt" | awk '{print length($0) / 2}')
  if [ "$N" = 1 ]; then
    # GOLDEN=FILE saves this login's values (how golden.txt was made).
    python3 "$HERE/compare.py" "$D/login-$i.txt" "$D/login-$i.log" \
      ${GOLDEN:+--golden "$GOLDEN"} || true
  fi
  if python3 "$HERE/compare.py" "$D/login-$i.txt" "$D/login-$i.log" >/dev/null; then
    verdict="H and keys A to F the same"
    same=$((same + 1))
  else
    verdict="H DIFFERENT"
  fi
  printf 'login %2d: %s, secret starts %s, K %s bytes into H: %s\n' \
    "$i" "$kex" "$first" "$klen" "$verdict"
  i=$((i + 1))
done
echo "$same of $N logins: conch's H and keys the same as OpenSSH's"
