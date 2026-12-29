#!/usr/bin/env bash
# Linux verification recipe for zig-anything.
#
# Runs in a fresh Ubuntu 24.04 container (or native Ubuntu CI):
#   - pinned Zig 0.17.1 Linux archive + SHA-256
#   - pinned tests/requirements.txt
#   - root tests, protocol fuzzing, security tests, CLI smoke tests,
#     fixture-test, static checks, gate matrix, and hang E2E
#   - copies the gate evidence and recorded cases to $ARTIFACTS
set -euxo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_SRC="${REPO_SRC:-/src}"
if [ ! -d "$REPO_SRC" ]; then
    REPO_SRC="$(cd "$SCRIPT_DIR/../.." && pwd)"
fi
WORK="${WORK:-/tmp/za-linux-verify}"
ARTIFACTS="${ARTIFACTS:-/tmp/za-linux-artifacts}"

ZIG_VERSION="0.17.1"
ZIG_SHA256="3581863e3cbcfd0fce0efc682ce7e9e93da96668a977791d356a26d2a7e9b17a"
ZIG_URL="https://ziglang.org/download/${ZIG_VERSION}/zig-x86_64-linux-${ZIG_VERSION}.tar.xz"

export DEBIAN_FRONTEND=noninteractive

if command -v apt-get >/dev/null 2>&1; then
    apt-get update
    apt-get install -y --no-install-recommends \
        ca-certificates curl xz-utils python3 python3-pip nodejs
fi

# Reproducible default: always use the pinned tarball. Set USE_SYSTEM_ZIG=1
# only when the CI image already verifies the Zig binary itself.
if [ "${USE_SYSTEM_ZIG:-0}" = "1" ]; then
    test "$(zig version)" = "$ZIG_VERSION"
else
    curl -fsSL "$ZIG_URL" -o /tmp/zig.tar.xz
    echo "$ZIG_SHA256  /tmp/zig.tar.xz" | sha256sum -c -
    mkdir -p /opt/zig
    tar -xJf /tmp/zig.tar.xz -C /opt/zig --strip-components=1
    ln -sf /opt/zig/zig /usr/local/bin/zig
    hash -r
fi

test "$(zig version)" = "$ZIG_VERSION"
node --version
python3 --version

python3 -m pip install --break-system-packages -r "$REPO_SRC/tests/requirements.txt" ||
    python3 -m pip install -r "$REPO_SRC/tests/requirements.txt"

rm -rf "$WORK"
mkdir -p "$WORK"
tar -C "$REPO_SRC" \
    --exclude=.zig-cache --exclude='*/.zig-cache' \
    --exclude=zig-out --exclude='*/zig-out' \
    --exclude=.git --exclude='*/.git' \
    --exclude=artifacts --exclude='*/artifacts' \
    -cf - . | tar -C "$WORK" -xf -
cd "$WORK"
rm -rf .zig-cache zig-out
find fixtures -type d \( -name .zig-cache -o -name zig-out \) -prune -exec rm -rf {} +

zig build test
zig build test -Doptimize=ReleaseSafe
zig build protocol-fuzz
zig build security-test
zig build cli-test
zig build fixture-test -Dallow-hang-test=true

mkdir -p "$ARTIFACTS"
rm -f "$ARTIFACTS/gate.json" "$ARTIFACTS/cases.recorded.jsonl" "$ARTIFACTS/cases.fuzz.jsonl"
cp fixtures/slugify/evidence/gate.json "$ARTIFACTS/gate.json"
cp fixtures/slugify/cases/cases.recorded.jsonl "$ARTIFACTS/cases.recorded.jsonl"
if [ -f fixtures/slugify/cases/cases.fuzz.jsonl ]; then
    cp fixtures/slugify/cases/cases.fuzz.jsonl "$ARTIFACTS/cases.fuzz.jsonl"
fi

printf 'artifacts: %s\n' "$ARTIFACTS"
ls -l "$ARTIFACTS"
