# Linux verification

`verify-linux.sh` is the reproducible Linux/POSIX path for the real gate matrix.
It avoids the Windows Defender false positive on Zig's generated build runner.

It:

- installs the pinned Python requirements from `tests/requirements.txt`
- downloads Zig 0.17.1 Linux and verifies the official SHA-256
  (set `USE_SYSTEM_ZIG=1` only when the CI image verifies its own Zig binary)
- copies the checkout without `.zig-cache`, `zig-out`, `.git`, or `artifacts`
- runs `zig build test` in Debug and ReleaseSafe
- runs `zig build protocol-fuzz` (400 deterministic transport probes)
- runs `zig build security-test` (real-binary MCP checks for runner/error secret
  redaction across all eight synthetic secret kinds, `doctor` sandbox/trust
  honesty, and malicious README prompt-injection sanity; temp workspaces only)
- runs `zig build cli-test` (`tests/cli_smoke.mjs`: CLI parity for `analyze`,
  `report`, `map`, and `rules`, envelope/exit-code discipline, help/usage
  validation, MCP data parity, and legacy `version`/`doctor`/`zig-api` checks;
  temp workspaces only)
- runs `zig build fixture-test -Dallow-hang-test=true`
- gates the committed `slugify`, `echo`, and `echo-bool` fixtures (19 checks each)
- copies `gate.json`, `cases.recorded.jsonl`, and kept fuzz cases to `$ARTIFACTS`

## Docker

From the repository root (bash/WSL):

```bash
mkdir -p artifacts
docker run --rm \
  -v "$PWD:/src:ro" \
  -v "$PWD/artifacts:/artifacts" \
  -e ARTIFACTS=/artifacts \
  ubuntu:24.04 \
  bash /src/tests/docker/verify-linux.sh
```

The container is disposable; only `artifacts/` is written back to the host.

## Native Ubuntu CI

A native Ubuntu runner with root/apt is sufficient:

```bash
sudo REPO_SRC="$PWD" ARTIFACTS="$PWD/artifacts" \
  bash tests/docker/verify-linux.sh
```

Use `-Dallow-hang-test=true`; setting `ZA_ALLOW_HANG_TEST=1` around
`zig build fixture-test` is not reliable after a cached configure (use it only
when invoking the Node smoke directly).

Run this recipe and a Windows `fixture-test -Dallow-hang-test=true` **sequentially**
on the same host. Both include the timing-sensitive hang E2E; overlapping them
can cause false timeouts even though the gate itself is healthy. The hang step
uses `build_timeout_ms=20_000` with a 60s PID wait, but extreme parallel load can
still make the test flaky.

Local `fixture-test` runs restore committed evidence after the root gates. When
`ARTIFACTS` is set, the smoke keeps the fresh platform evidence so this recipe
can copy the Linux gate artifact.
