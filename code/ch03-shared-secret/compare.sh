#!/bin/sh
# Chapter 3: did conch work out the same H and the same six keys as
# OpenSSH, in the same login? OpenSSH's sshd never prints them, not even
# at LogLevel DEBUG3. Its source can: kex.c and kexgen.c print H and the
# keys when DEBUG_KEX is defined, kexc25519.c the shared secret when
# DEBUG_KEXECDH is. So this script builds OpenSSH 10.5p1 (the Mac's own
# version) from its release file with those two switches, runs that sshd
# as you, with no sudo, on 127.0.0.1, lets conch's client log in to it,
# and compares the two sides' values with compare.py.
#
# From the code folder:
#   sh ch03-shared-secret/compare.sh                  one login
#   sh ch03-shared-secret/compare.sh 20               twenty logins
#   sh ch03-shared-secret/compare.sh 20 --k-as-string Dhruv's way of hashing K
#   GOLDEN=ch03-shared-secret/golden.txt sh ch03-shared-secret/compare.sh
#                                                     (how golden.txt was saved)
#
# The first run downloads openssh-10.5p1.tar.gz (2.3 MB) into
# code/lab/cache/, checks its SHA-256 against the release notes, and builds
# three programs (sshd, sshd-session, sshd-auth) in code/lab/out/ch03/,
# about a minute with two jobs. It needs a C compiler (on the Mac, the
# command line tools that Rust's linker already uses) and builds without
# OpenSSL, so this sshd offers fewer methods than the lab sshd and its
# KEXINIT is smaller. Nothing is installed; nothing touches ~/.ssh. The
# sshd's host key is a TEST key made here.
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/../lab/env.sh"
N=${1:-1}
FLAG=${2:-}
PORT=${DEBUG_SSHD_PORT:-2241}
VERSION=openssh-10.5p1
# https://www.openssh.com/txt/release-10.5: "SHA256 (openssh-10.5p1.tar.gz)
# = 1E0oqDnqna+WnMaRUP3lmRCys5Nh2tgaO9bL0ZIY2xE=" (base64)
SUM=1E0oqDnqna+WnMaRUP3lmRCys5Nh2tgaO9bL0ZIY2xE=
URL=https://cdn.openbsd.org/pub/OpenBSD/OpenSSH/portable/$VERSION.tar.gz
CACHE_DIR=$(_lab cache)/cache
W=$OUT/ch03
SRC=$W/$VERSION
D=$W/debug-sshd
mkdir -p "$CACHE_DIR" "$W"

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
  echo "compare: building $VERSION with DEBUG_KEX and DEBUG_KEXECDH (about a minute)"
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

# Another chapter's writer may build its own conch into the same shared
# target/ at any moment, so this chapter runs its own copy, checked by
# its version.
own_conch() {
  for _ in 1 2 3; do
    nice -n 19 cargo build -q --release -j 2 --manifest-path "$CODE/Cargo.toml"
    mkdir -p "$OUT/ch03"
    cp "$CARGO_TARGET_DIR/release/conch" "$OUT/ch03/conch"
    if [ "$("$OUT/ch03/conch" --version)" = "conch 0.3.0" ]; then
      CONCH="$OUT/ch03/conch"
      return 0
    fi
    sleep 2
  done
  echo "ch03: target/release/conch is not conch 0.3.0" >&2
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
  # A new seed each login, so conch's private key differs too.
  CONCH_SEED=$((SEED + i - 1)) "$CONCH" client --show-secrets \
    --transcript "$D/login-$i.txt" $FLAG "127.0.0.1:$PORT" >"$D/conch-$i.txt"
  wait "$SSHD_PID" 2>/dev/null || true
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
  printf 'login %2d: X25519 result starts %s, K %s bytes into H: %s\n' \
    "$i" "$first" "$klen" "$verdict"
  i=$((i + 1))
done
echo "$same of $N logins: conch's H and keys the same as OpenSSH's"
