#!/usr/bin/env python3
"""Wave 12 mutation suite for zig-anything.

Applies each mutation from tests/mutations/manifest.json to a temporary copy of
fixtures/, rebuilds the mutated port with the pinned Zig, and runs the real MCP
gate against that temporary workspace. Committed fixtures, cases, locks, and
evidence are never modified.

Usage:
  python tests/mutation_suite.py
  python tests/mutation_suite.py --compile-only --out "$env:TEMP\\za-wave12-compile.json"
  python tests/mutation_suite.py --only M01,M02 --no-baseline --out "$env:TEMP\\za-wave12-targeted.json"

A full run may write the canonical tests/mutations/last_run.json. Partial runs
(--only, --compile-only, --no-baseline) require an explicit --out path and
refuse to overwrite the canonical full-run report.
"""

from __future__ import annotations

import argparse
import getpass
import hashlib
import json
import os
import queue
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Any


DEFAULT_ZIG = r"C:\zig\zig-x86_64-windows-0.17.1\zig.exe"
TEMP_PREFIX = "za-wave12-mutation-"
BEHAVIORAL_CHECKS = {"replay", "tests-debug", "tests-safe"}
CHEAT_CHECKS = {"cheat-runtime", "cheat-literals", "cheat-tests"}
ALLOWED_FIXTURE_UNITS = {
    "slugify": {"slugify"},
    "echo": {"echo", "echo-bool", "echo-float"},
}
REQUIRED_MUTANT_KEYS = {
    "id",
    "category",
    "fixture",
    "unit",
    "target_file",
    "kind",
    "expected_detection_path",
    "description",
    "mutation",
}


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def rmtree_retry(path: Path, attempts: int = 12) -> bool:
    for _ in range(attempts):
        if not path.exists():
            return True
        shutil.rmtree(path, ignore_errors=True)
        if not path.exists():
            return True
        time.sleep(0.25)
    return not path.exists()


def cleanup_owned_dir(path: Path, keep: bool, label: str) -> None:
    """Delete only a directory this harness created itself."""
    if keep:
        return
    if not rmtree_retry(path, attempts=20):
        print(f"[warn] could not remove owned {label} dir {path}", flush=True)


def copy_fixtures(repo: Path, dest: Path) -> None:
    ignore = shutil.ignore_patterns(".zig-cache", "zig-out", "__pycache__")
    shutil.copytree(repo / "fixtures", dest / "fixtures", ignore=ignore)


def validate_mutant_spec(mutant: dict[str, Any]) -> None:
    if not isinstance(mutant, dict):
        raise ValueError("mutant entry must be an object")
    missing = REQUIRED_MUTANT_KEYS - set(mutant)
    if missing:
        raise ValueError(f"{mutant.get('id', '<unknown>')}: missing keys {sorted(missing)}")
    mid = mutant["id"]
    if not isinstance(mid, str) or not mid:
        raise ValueError("mutant id must be a non-empty string")
    if mutant["kind"] not in {"behavioral", "cheat"}:
        raise ValueError(f"{mid}: kind must be behavioral or cheat")
    fixture = mutant["fixture"]
    unit = mutant["unit"]
    if fixture not in ALLOWED_FIXTURE_UNITS:
        raise ValueError(f"{mid}: unsupported fixture {fixture!r}")
    if unit not in ALLOWED_FIXTURE_UNITS[fixture]:
        raise ValueError(f"{mid}: unsupported unit {unit!r} for fixture {fixture!r}")
    raw_target = mutant["target_file"]
    if not isinstance(raw_target, str) or not raw_target:
        raise ValueError(f"{mid}: target_file must be a non-empty relative path")
    if raw_target.startswith(("/", "\\")) or re.match(r"^[A-Za-z]:", raw_target):
        raise ValueError(f"{mid}: absolute target_file is not allowed: {raw_target!r}")
    normalized = raw_target.replace("\\", "/")
    parts = PurePosixPath(normalized).parts
    if not parts or any(part in ("..", "") for part in parts):
        raise ValueError(f"{mid}: target_file must not contain '..': {raw_target!r}")
    if len(parts) < 2 or parts[0] != "fixtures" or parts[1] != fixture:
        raise ValueError(f"{mid}: target_file must be under fixtures/{fixture}/: {raw_target!r}")
    mutation = mutant["mutation"]
    if not isinstance(mutation, dict) or not isinstance(mutation.get("old"), str) or not isinstance(mutation.get("new"), str):
        raise ValueError(f"{mid}: mutation must contain string old/new")


def resolve_target_under_fixtures(root: Path, mutant: dict[str, Any]) -> Path:
    validate_mutant_spec(mutant)
    raw_target = mutant["target_file"]
    normalized = raw_target.replace("\\", "/")
    current = root
    for part in PurePosixPath(normalized).parts:
        current = current / part
        if current.is_symlink():
            raise RuntimeError(f"{mutant['id']}: target path contains a symlink component: {raw_target}")
    candidate = root / raw_target
    if candidate.is_symlink():
        raise RuntimeError(f"{mutant['id']}: target must not be a symlink: {raw_target}")
    target = candidate.resolve()
    root_resolved = root.resolve()
    fixtures_resolved = (root / "fixtures").resolve()
    if not target.is_relative_to(root_resolved) or not target.is_relative_to(fixtures_resolved):
        raise RuntimeError(f"{mutant['id']}: target escapes temp fixtures root: {raw_target}")
    if not target.exists() or not target.is_file():
        raise RuntimeError(f"{mutant['id']}: target must be a regular file: {raw_target}")
    return target


def apply_mutation(root: Path, mutant: dict[str, Any]) -> tuple[Path, str, str]:
    target = resolve_target_under_fixtures(root, mutant)
    before_bytes = target.read_bytes()
    before = before_bytes.decode("utf-8")
    old = mutant["mutation"]["old"]
    new = mutant["mutation"]["new"]
    replace_all = bool(mutant["mutation"].get("replace_all", False))
    count = before.count(old)
    if replace_all:
        if count == 0:
            raise RuntimeError(f"{mutant['id']}: mutation old text not found in {mutant['target_file']}")
        after = before.replace(old, new)
    else:
        if count != 1:
            raise RuntimeError(
                f"{mutant['id']}: mutation old text matched {count} times in {mutant['target_file']} (expected 1)"
            )
        after = before.replace(old, new, 1)
    after_bytes = after.encode("utf-8")
    target.write_bytes(after_bytes)
    return target, hashlib.sha256(before_bytes).hexdigest(), hashlib.sha256(after_bytes).hexdigest()


def kill_process_tree(proc: subprocess.Popen[str]) -> None:
    if proc.poll() is not None:
        return
    if os.name == "nt":
        try:
            subprocess.run(
                ["taskkill", "/PID", str(proc.pid), "/T", "/F"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=15,
            )
        except Exception:
            pass
    else:
        try:
            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
        except Exception:
            pass
    try:
        proc.kill()
    except Exception:
        pass
    try:
        proc.wait(timeout=5)
    except Exception:
        pass


def run_cmd(argv: list[str], cwd: Path, env: dict[str, str], timeout: int) -> subprocess.CompletedProcess[str]:
    kwargs: dict[str, Any] = {
        "cwd": str(cwd),
        "env": env,
        "stdout": subprocess.PIPE,
        "stderr": subprocess.PIPE,
        "text": True,
        "encoding": "utf-8",
        "errors": "replace",
    }
    if os.name == "nt":
        kwargs["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP
    else:
        kwargs["start_new_session"] = True
    proc = subprocess.Popen(argv, **kwargs)
    try:
        stdout, stderr = proc.communicate(timeout=timeout)
        return subprocess.CompletedProcess(argv, proc.returncode, stdout, stderr)
    except subprocess.TimeoutExpired:
        kill_process_tree(proc)
        try:
            stdout, stderr = proc.communicate(timeout=5)
        except Exception:
            stdout, stderr = "", ""
        return subprocess.CompletedProcess(
            argv,
            124,
            stdout,
            (stderr or "") + "\n[harness] command timed out; process tree killed and waited",
        )


def tail(text: str, limit: int = 2000) -> str:
    text = text.strip()
    if len(text) <= limit:
        return text
    return text[-limit:]


class McpClient:
    def __init__(self, binary: Path, env: dict[str, str]):
        kwargs: dict[str, Any] = {
            "stdin": subprocess.PIPE,
            "stdout": subprocess.PIPE,
            "stderr": subprocess.PIPE,
            "text": True,
            "encoding": "utf-8",
            "errors": "replace",
            "bufsize": 1,
            "env": env,
        }
        if os.name == "nt":
            kwargs["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP
        else:
            kwargs["start_new_session"] = True
        self.proc = subprocess.Popen([str(binary), "mcp"], **kwargs)
        self.q: queue.Queue[str] = queue.Queue()
        self.stderr_lines: list[str] = []
        self.next_id = 1
        threading.Thread(target=self._read_stdout, daemon=True).start()
        threading.Thread(target=self._read_stderr, daemon=True).start()

    def _read_stdout(self) -> None:
        assert self.proc.stdout is not None
        for line in self.proc.stdout:
            self.q.put(line)

    def _read_stderr(self) -> None:
        assert self.proc.stderr is not None
        for line in self.proc.stderr:
            self.stderr_lines.append(line)

    def request(self, method: str, params: dict[str, Any] | None, timeout: float) -> dict[str, Any]:
        assert self.proc.stdin is not None
        request_id = self.next_id
        self.next_id += 1
        message: dict[str, Any] = {"jsonrpc": "2.0", "id": request_id, "method": method}
        if params is not None:
            message["params"] = params
        self.proc.stdin.write(json.dumps(message, ensure_ascii=False) + "\n")
        self.proc.stdin.flush()
        deadline = time.time() + timeout
        while True:
            remaining = deadline - time.time()
            if remaining <= 0:
                raise TimeoutError(f"timeout waiting for MCP {method}; stderr={tail(''.join(self.stderr_lines))}")
            try:
                line = self.q.get(timeout=remaining)
            except queue.Empty as exc:
                raise TimeoutError(
                    f"timeout waiting for MCP {method}; stderr={tail(''.join(self.stderr_lines))}"
                ) from exc
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                continue
            if obj.get("id") == request_id:
                return obj

    def notify(self, method: str, params: dict[str, Any] | None = None) -> None:
        assert self.proc.stdin is not None
        message: dict[str, Any] = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            message["params"] = params
        self.proc.stdin.write(json.dumps(message, ensure_ascii=False) + "\n")
        self.proc.stdin.flush()

    def close(self) -> None:
        try:
            if self.proc.stdin is not None:
                self.proc.stdin.close()
        except Exception:
            pass
        kill_process_tree(self.proc)
        try:
            self.proc.wait(timeout=5)
        except Exception:
            pass


def evidence_rel(mutant: dict[str, Any]) -> str:
    fixture = mutant["fixture"]
    unit = mutant["unit"]
    if fixture == "slugify":
        return "fixtures/slugify/evidence/gate.json"
    if unit == "echo":
        return "fixtures/echo/evidence/gate.json"
    if unit == "echo-bool":
        return "fixtures/echo/evidence/gate.echo-bool.json"
    if unit == "echo-float":
        return "fixtures/echo/evidence/gate.echo-float.json"
    raise RuntimeError(f"no evidence path mapping for fixture={fixture} unit={unit}")


def summarize_checks(checks: list[dict[str, Any]]) -> dict[str, Any]:
    counts = {"pass": 0, "skip": 0, "fail": 0, "warn": 0}
    for check in checks:
        status = check.get("status", "")
        if status in counts:
            counts[status] += 1
    return {
        "total": len(checks),
        "pass": counts["pass"],
        "skip": counts["skip"],
        "fail": counts["fail"],
        "warn": counts["warn"],
        "ids": [check.get("id") for check in checks],
    }


def call_gate(
    binary: Path,
    root: Path,
    unit: str,
    env: dict[str, str],
    gate_timeout_ms: int,
    build_timeout_ms: int,
    request_timeout_ms: int,
    client_timeout_s: float,
) -> dict[str, Any]:
    client = McpClient(binary, env)
    try:
        init = client.request(
            "initialize",
            {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "zig-anything-mutation-suite", "version": "0.1.0"},
            },
            timeout=30,
        )
        if "error" in init:
            raise RuntimeError(f"MCP initialize failed: {init}")
        client.notify("notifications/initialized")
        return client.request(
            "tools/call",
            {
                "name": "gate",
                "arguments": {
                    "root": str(root),
                    "unit": unit,
                    "timeout_ms": request_timeout_ms,
                    "build_timeout_ms": build_timeout_ms,
                    "gate_timeout_ms": gate_timeout_ms,
                },
            },
            timeout=client_timeout_s,
        )
    finally:
        client.close()


def parse_gate_result(response: dict[str, Any], root: Path, mutant: dict[str, Any]) -> dict[str, Any]:
    result = response.get("result", {})
    envelope = result.get("structuredContent") or {}
    ok = envelope.get("ok")
    data = envelope.get("data")
    error = envelope.get("error")
    evidence_path = root / evidence_rel(mutant)
    evidence: dict[str, Any] | None = None
    if evidence_path.exists():
        try:
            evidence = json.loads(evidence_path.read_text(encoding="utf-8"))
        except Exception:
            evidence = None

    evidence_checks: list[dict[str, Any]] = []
    if isinstance(evidence, dict) and isinstance(evidence.get("checks"), list):
        evidence_checks = evidence["checks"]
    evidence_fail_rows = [check for check in evidence_checks if check.get("status") == "fail"]
    evidence_failed_check = evidence_fail_rows[0].get("id") if evidence_fail_rows else None
    evidence_error = evidence.get("error") if isinstance(evidence, dict) else None
    evidence_error_code = evidence_error.get("code") if isinstance(evidence_error, dict) else None

    checks: list[dict[str, Any]] = []
    if isinstance(data, dict) and isinstance(data.get("checks"), list):
        checks = data["checks"]
    elif evidence_checks:
        checks = evidence_checks

    failed_check = None
    failed_details = None
    for check in checks:
        if check.get("status") == "fail":
            failed_check = check.get("id")
            failed_details = check.get("details")
            break

    error_code = error.get("code") if isinstance(error, dict) else None
    error_message = error.get("message") if isinstance(error, dict) else None
    error_hint = error.get("hint") if isinstance(error, dict) else None

    replay = None
    if isinstance(failed_details, dict) and failed_check == "replay":
        if any(key in failed_details for key in ("passed", "total", "failed")):
            replay = {
                "passed": failed_details.get("passed"),
                "total": failed_details.get("total"),
                "failed": failed_details.get("failed"),
            }
    if replay is None and isinstance(error_message, str):
        match = re.search(r"replay failed: (\d+)/(\d+) cases mismatched", error_message)
        if match:
            replay = {
                "failed": int(match.group(1)),
                "total": int(match.group(2)),
                "passed": int(match.group(2)) - int(match.group(1)),
            }

    gate_passed = bool(ok is True and isinstance(data, dict) and data.get("passed") is True)
    return {
        "gate_passed": gate_passed,
        "ok": ok,
        "is_error": result.get("isError"),
        "error_code": error_code,
        "error_message": error_message,
        "error_hint": error_hint,
        "failed_check": failed_check,
        "failed_details": failed_details,
        "checks": summarize_checks(checks) if checks else None,
        "replay": replay,
        "evidence": evidence,
        "evidence_present": isinstance(evidence, dict) and bool(evidence_fail_rows),
        "evidence_failed_check": evidence_failed_check,
        "evidence_error_code": evidence_error_code,
    }


def is_test_assertion_failure(message: str) -> bool:
    if not message:
        return False
    patterns = (
        r"\+- run test \d+ pass, \d+ fail",
        r"error: '[^']+' failed:",
        r"error: '[^']+' exited with code \d+ with stderr:",
        r"expected this output:",
        r"instead found this:",
        r"\b\d+ pass, \d+ fail \(\d+ total\)",
        r"tests passed \(\d+ failed\)",
    )
    return any(re.search(pattern, message) for pattern in patterns)


def classify_failure(parsed: dict[str, Any], mutant: dict[str, Any]) -> tuple[bool, str, str | None]:
    if parsed["gate_passed"]:
        return False, "survived", "gate passed"

    failed_check = parsed.get("failed_check")
    error_code = parsed.get("error_code")
    message = parsed.get("error_message") or ""

    if not failed_check:
        return False, "invalid_unrelated_failure", "failure has no failed_check"

    if not parsed.get("evidence_present"):
        return False, "invalid_unrelated_failure", "failure evidence file/check row is missing"
    if parsed.get("evidence_failed_check") != failed_check:
        return False, "invalid_unrelated_failure", "failed_check does not match failure evidence"
    if parsed.get("evidence_error_code") != error_code:
        return False, "invalid_unrelated_failure", "error_code does not match failure evidence"

    if mutant["kind"] == "cheat":
        if failed_check in CHEAT_CHECKS and error_code == "ZA_E_CHEAT":
            return True, "killed", None
        return False, "invalid_unrelated_failure", "cheat mutant did not fail an allowed cheat check with ZA_E_CHEAT"

    if failed_check == "replay":
        if error_code == "ZA_E_GATE":
            replay = parsed.get("replay") or {}
            if isinstance(replay.get("failed"), int) and replay["failed"] > 0 and isinstance(replay.get("total"), int) and replay["total"] > 0:
                return True, "killed", None
            return False, "invalid_unrelated_failure", "replay failure lacks mismatch counts"
        if error_code == "ZA_E_ABORT":
            markers = (
                "driver_exit",
                "exited before sending a response",
                "response id does not match",
                "malformed JSON response",
                "port driver:",
            )
            if any(marker in message for marker in markers) and "timed out" not in message.lower():
                return True, "killed", None
            return False, "invalid_unrelated_failure", "replay abort lacks driver-crash or id-mismatch evidence"
        return False, "invalid_unrelated_failure", "replay failure with unsupported error_code"

    if failed_check in {"tests-debug", "tests-safe"}:
        if error_code == "ZA_E_GATE" and is_test_assertion_failure(message):
            return True, "killed", None
        return False, "invalid_unrelated_failure", "tests failure lacks real test-runner assertion evidence"

    return False, "invalid_unrelated_failure", "check is outside the behavioral allowlist"


def evidence_source(parsed: dict[str, Any]) -> str:
    if parsed["gate_passed"]:
        checks = parsed.get("checks") or {}
        return f"gate passed: {checks.get('total')} checks ({checks.get('pass')} pass, {checks.get('skip')} skip, {checks.get('fail')} fail)"
    failed_check = parsed.get("failed_check") or "unknown"
    code = parsed.get("error_code") or "unknown"
    message = parsed.get("error_message") or ""
    if parsed.get("replay"):
        replay = parsed["replay"]
        return f"gate {failed_check} / {code}: replay {replay.get('passed')}/{replay.get('total')} passed, {replay.get('failed')} mismatched"
    if failed_check in CHEAT_CHECKS:
        details = parsed.get("failed_details") or {}
        extra = details.get("token") or details.get("reason") or details.get("file") or ""
        return f"gate {failed_check} / {code}: {extra}".strip()
    first_line = message.splitlines()[0] if message else ""
    return f"gate {failed_check} / {code}: {first_line}".strip()


def run_one(
    repo: Path,
    binary: Path,
    zig: str,
    env: dict[str, str],
    mutant: dict[str, Any],
    args: argparse.Namespace,
) -> dict[str, Any]:
    root = Path(tempfile.mkdtemp(prefix=TEMP_PREFIX))
    record: dict[str, Any] = {
        "id": mutant["id"],
        "category": mutant["category"],
        "fixture": mutant["fixture"],
        "unit": mutant["unit"],
        "target_file": mutant["target_file"],
        "kind": mutant["kind"],
        "expected_detection_path": mutant["expected_detection_path"],
        "description": mutant["description"],
        "compile_ok": False,
        "format_ok": False,
        "gate_passed": None,
        "killed": False,
        "status": "not_run",
        "status_reason": None,
        "error_code": None,
        "error_message": None,
        "failed_check": None,
        "failed_details": None,
        "evidence_source": None,
        "replay": None,
        "checks": None,
        "mutation_sha256_before": None,
        "mutation_sha256_after": None,
    }
    try:
        copy_fixtures(repo, root)
        target, before_hash, after_hash = apply_mutation(root, mutant)
        record["mutation_sha256_before"] = before_hash
        record["mutation_sha256_after"] = after_hash

        fmt = run_cmd([zig, "fmt", str(target)], root, env, timeout=60)
        record["format_ok"] = fmt.returncode == 0
        if fmt.returncode != 0:
            record["status"] = "invalid_format"
            record["status_reason"] = "zig fmt failed on mutated target"
            record["error_message"] = tail(fmt.stderr or fmt.stdout)
            return record

        build_dir = root / ("fixtures/slugify/zig" if mutant["fixture"] == "slugify" else "fixtures/echo/zig")
        build = run_cmd([zig, "build", "-Doptimize=ReleaseSafe"], build_dir, env, timeout=180)
        record["compile_ok"] = build.returncode == 0
        if build.returncode != 0:
            record["status"] = "invalid_compile"
            record["status_reason"] = "ReleaseSafe port build failed"
            record["error_message"] = tail(build.stderr or build.stdout)
            return record

        if args.compile_only:
            record["status"] = "compile_ok"
            return record

        response = call_gate(
            binary,
            root,
            mutant["unit"],
            env,
            gate_timeout_ms=args.gate_timeout_ms,
            build_timeout_ms=args.build_timeout_ms,
            request_timeout_ms=args.request_timeout_ms,
            client_timeout_s=args.client_timeout_s,
        )
        parsed = parse_gate_result(response, root, mutant)
        record["gate_passed"] = parsed["gate_passed"]
        record["error_code"] = parsed["error_code"]
        record["error_message"] = parsed["error_message"]
        record["failed_check"] = parsed["failed_check"]
        record["failed_details"] = parsed["failed_details"]
        record["replay"] = parsed["replay"]
        record["checks"] = parsed["checks"]
        record["evidence_source"] = evidence_source(parsed)

        killed, status, reason = classify_failure(parsed, mutant)
        record["killed"] = killed
        record["status"] = status
        record["status_reason"] = reason
        return record
    except Exception as exc:  # noqa: BLE001 - report harness failures as data
        record["status"] = "harness_error"
        record["status_reason"] = f"{type(exc).__name__}: {exc}"
        record["error_message"] = f"{type(exc).__name__}: {exc}"
        return record
    finally:
        if args.keep_temp:
            print(f"[keep] {mutant['id']} temp={root}", flush=True)
        else:
            cleanup_owned_dir(root, False, "mutant")


def run_baseline(
    repo: Path,
    binary: Path,
    zig: str,
    env: dict[str, str],
    unit: str,
    fixture: str,
    args: argparse.Namespace,
) -> dict[str, Any]:
    root = Path(tempfile.mkdtemp(prefix=TEMP_PREFIX))
    pseudo = {"fixture": fixture, "unit": unit}
    record: dict[str, Any] = {
        "unit": unit,
        "fixture": fixture,
        "compile_ok": False,
        "gate_passed": False,
        "checks": None,
        "error_code": None,
        "error_message": None,
        "failed_check": None,
        "evidence_source": None,
    }
    try:
        copy_fixtures(repo, root)
        build_dir = root / ("fixtures/slugify/zig" if fixture == "slugify" else "fixtures/echo/zig")
        build = run_cmd([zig, "build", "-Doptimize=ReleaseSafe"], build_dir, env, timeout=180)
        record["compile_ok"] = build.returncode == 0
        if build.returncode != 0:
            record["error_message"] = tail(build.stderr or build.stdout)
            return record
        response = call_gate(
            binary,
            root,
            unit,
            env,
            gate_timeout_ms=args.gate_timeout_ms,
            build_timeout_ms=args.build_timeout_ms,
            request_timeout_ms=args.request_timeout_ms,
            client_timeout_s=args.client_timeout_s,
        )
        parsed = parse_gate_result(response, root, pseudo)
        record["gate_passed"] = parsed["gate_passed"]
        record["checks"] = parsed["checks"]
        record["error_code"] = parsed["error_code"]
        record["error_message"] = parsed["error_message"]
        record["failed_check"] = parsed["failed_check"]
        record["evidence_source"] = evidence_source(parsed)
        return record
    except Exception as exc:  # noqa: BLE001
        record["error_message"] = f"{type(exc).__name__}: {exc}"
        return record
    finally:
        if args.keep_temp:
            print(f"[keep] baseline {unit} temp={root}", flush=True)
        else:
            cleanup_owned_dir(root, False, "baseline")


def prepare_cache_child(user_cache_dir: str | None) -> Path:
    if user_cache_dir:
        parent = Path(user_cache_dir).resolve()
        parent.mkdir(parents=True, exist_ok=True)
        return Path(tempfile.mkdtemp(prefix="za-wave12-run-", dir=str(parent)))
    return Path(tempfile.mkdtemp(prefix="za-wave12-zig-cache-"))


def build_redactions(repo: Path, binary: Path, zig: str, manifest_path: Path) -> list[tuple[str, str]]:
    entries: list[tuple[str, str]] = []

    def add(path: Path | str | None, replacement: str) -> None:
        if path is None:
            return
        text = str(path)
        if text:
            entries.append((text, replacement))

    add(repo, "<repo>")
    add(binary, "<binary>")
    add(Path(zig), "<zig>")
    add(Path(zig).parent, "<zig>")
    try:
        rel_manifest = manifest_path.resolve().relative_to(repo.resolve()).as_posix()
        add(manifest_path, rel_manifest)
    except ValueError:
        add(manifest_path, "<manifest>")
    return entries


def collect_usernames() -> set[str]:
    names = {
        getpass.getuser(),
        os.environ.get("USERNAME", ""),
        os.environ.get("USER", ""),
    }
    try:
        names.add(Path.home().name)
    except Exception:
        pass
    return {name for name in names if name and len(name) >= 3}


def redact_text(
    text: str,
    replacements: list[tuple[str, str]],
    bare_usernames: set[str],
    cache_child: Path | None,
) -> str:
    path_tail = r"[A-Za-z0-9_.\\/~-]*"
    for needle, replacement in sorted(replacements, key=lambda item: len(item[0]), reverse=True):
        if not needle:
            continue
        variants = {needle, needle.replace("\\", "/"), needle.replace("/", "\\")}
        for variant in sorted(variants, key=len, reverse=True):
            text = re.sub(re.escape(variant), replacement, text, flags=re.IGNORECASE)
    if cache_child is not None:
        cache_variants = {str(cache_child), str(cache_child).replace("\\", "/")}
        for variant in sorted(cache_variants, key=len, reverse=True):
            text = re.sub(re.escape(variant) + path_tail, "<temp>", text, flags=re.IGNORECASE)
    text = re.sub(
        r"(?i)[A-Z]:[\\/]Users[\\/][^\\/\r\n:\"']+[\\/]AppData[\\/]Local[\\/]Temp(?:[\\/]" + path_tail + r")?",
        "<temp>",
        text,
    )
    text = re.sub(
        r"(?i)[A-Z]:[\\/]Users[\\/][^\\/\r\n:\"']+[\\/]AppData[\\/]Local[\\/]zig(?:[\\/]" + path_tail + r")?",
        "<zig-cache>",
        text,
    )
    text = re.sub(
        r"(?i)[A-Z]:[\\/]Users[\\/][^\\/\r\n:\"']+(?:[\\/]" + path_tail + r")?",
        "<user>",
        text,
    )
    text = re.sub(r"(?i)[A-Z]:[\\/]Zig(?:[\\/]" + path_tail + r")?", "<zig>", text)
    text = re.sub(r"(?i)\b[A-Z]:[\\/]" + path_tail, "<abs>", text)
    for name in sorted(bare_usernames, key=len, reverse=True):
        if name:
            text = re.sub(re.escape(name), "<user>", text, flags=re.IGNORECASE)
    return text


def redact_value(
    value: Any,
    replacements: list[tuple[str, str]],
    bare_usernames: set[str],
    cache_child: Path | None,
) -> Any:
    if isinstance(value, str):
        return redact_text(value, replacements, bare_usernames, cache_child)
    if isinstance(value, list):
        return [redact_value(item, replacements, bare_usernames, cache_child) for item in value]
    if isinstance(value, dict):
        return {key: redact_value(item, replacements, bare_usernames, cache_child) for key, item in value.items()}
    return value


def main() -> int:
    parser = argparse.ArgumentParser(description="Run the Wave 12 mutation suite against the real MCP gate.")
    parser.add_argument("--repo", default=str(Path(__file__).resolve().parent.parent))
    parser.add_argument("--binary", default=None)
    parser.add_argument("--zig", default=os.environ.get("ZIG_EXE") or DEFAULT_ZIG)
    parser.add_argument("--manifest", default=None)
    parser.add_argument("--out", default=None)
    parser.add_argument("--compile-only", action="store_true")
    parser.add_argument("--no-baseline", action="store_true")
    parser.add_argument("--only", default=None, help="comma-separated mutant ids")
    parser.add_argument("--keep-temp", action="store_true")
    parser.add_argument("--cache-dir", default=None, help="parent directory in which to create a unique Zig local cache child")
    parser.add_argument("--gate-timeout-ms", type=int, default=600_000)
    parser.add_argument("--build-timeout-ms", type=int, default=120_000)
    parser.add_argument("--request-timeout-ms", type=int, default=30_000)
    parser.add_argument("--client-timeout-s", type=float, default=660.0)
    args = parser.parse_args()

    repo = Path(args.repo).resolve()
    binary = Path(args.binary).resolve() if args.binary else (
        repo / "zig-out" / "bin" / ("zig-anything.exe" if os.name == "nt" else "zig-anything")
    )
    zig = args.zig
    manifest_path = Path(args.manifest).resolve() if args.manifest else repo / "tests" / "mutations" / "manifest.json"
    canonical_out = (repo / "tests" / "mutations" / "last_run.json").resolve()
    out_path = Path(args.out).resolve() if args.out else canonical_out

    partial = bool(args.only or args.compile_only or args.no_baseline)
    if partial:
        if not args.out:
            print(
                "error: --only, --compile-only, and --no-baseline require an explicit --out "
                "(they must not overwrite the canonical full-run report)",
                file=sys.stderr,
            )
            return 2
        if out_path == canonical_out:
            print(
                "error: refusing to overwrite canonical tests/mutations/last_run.json from a partial run; "
                "pass --out under a temp directory",
                file=sys.stderr,
            )
            return 2

    if not binary.exists():
        print(f"error: zig-anything binary not found: {binary}", file=sys.stderr)
        return 2
    if not Path(zig).exists():
        print(f"error: pinned Zig not found: {zig}", file=sys.stderr)
        return 2

    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    mutants: list[dict[str, Any]] = manifest["mutants"]
    if len(mutants) != 30:
        print(f"error: manifest must contain exactly 30 mutants, got {len(mutants)}", file=sys.stderr)
        return 2
    ids = [m["id"] for m in mutants]
    if len(set(ids)) != len(ids):
        print("error: duplicate mutant ids in manifest", file=sys.stderr)
        return 2
    try:
        for mutant in mutants:
            validate_mutant_spec(mutant)
    except ValueError as exc:
        print(f"error: invalid manifest: {exc}", file=sys.stderr)
        return 2

    if args.only:
        wanted = {item.strip() for item in args.only.split(",") if item.strip()}
        mutants = [m for m in mutants if m["id"] in wanted]
        missing = wanted - {m["id"] for m in mutants}
        if missing:
            print(f"error: unknown mutant ids: {sorted(missing)}", file=sys.stderr)
            return 2

    try:
        cache_child = prepare_cache_child(args.cache_dir)
    except Exception as exc:  # noqa: BLE001
        print(f"error: cannot prepare cache directory: {exc}", file=sys.stderr)
        return 2

    env = os.environ.copy()
    env["ZIG_EXE"] = zig
    env["ZIG_LOCAL_CACHE_DIR"] = str(cache_child)
    env.setdefault("PYTHONDONTWRITEBYTECODE", "1")

    def relative_or_placeholder(path: Path, placeholder: str) -> str:
        try:
            return path.resolve().relative_to(repo.resolve()).as_posix()
        except ValueError:
            return placeholder

    report: dict[str, Any] = {
        "v": 1,
        "suite": manifest.get("name", "zig-anything-wave12-mutation-suite"),
        "repo": "<repo>",
        "binary": relative_or_placeholder(binary, "<binary>"),
        "zig": "<zig>",
        "manifest": relative_or_placeholder(manifest_path, "<manifest>"),
        "started_at": now_iso(),
        "baseline": [],
        "mutants": [],
    }

    try:
        if not args.compile_only and not args.no_baseline:
            baseline_units = [("slugify", "slugify"), ("echo", "echo"), ("echo-float", "echo-float")]
            for unit, fixture in baseline_units:
                print(f"[baseline] {unit} ...", flush=True)
                baseline = run_baseline(repo, binary, zig, env, unit, fixture, args)
                report["baseline"].append(baseline)
                print(
                    f"[baseline] {unit}: passed={baseline['gate_passed']} checks={baseline['checks']} error={baseline['error_code']}",
                    flush=True,
                )
                if not baseline["gate_passed"]:
                    print(f"error: baseline {unit} did not pass gate", file=sys.stderr)
                    report["finished_at"] = now_iso()
                    redactions = build_redactions(repo, binary, zig, manifest_path)
                    usernames = collect_usernames()
                    report = redact_value(report, redactions, usernames, cache_child)
                    out_path.parent.mkdir(parents=True, exist_ok=True)
                    out_path.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
                    return 1

        for mutant in mutants:
            print(f"[{mutant['id']}] {mutant['category']} ({mutant['fixture']}/{mutant['unit']}) ...", flush=True)
            record = run_one(repo, binary, zig, env, mutant, args)
            report["mutants"].append(record)
            print(
                f"[{mutant['id']}] status={record['status']} compile={record['compile_ok']} "
                f"killed={record['killed']} check={record['failed_check']} code={record['error_code']} "
                f"source={record['evidence_source']}",
                flush=True,
            )

        behavioral = [m for m in report["mutants"] if m["kind"] == "behavioral"]
        cheats = [m for m in report["mutants"] if m["kind"] == "cheat"]
        killed = [m for m in report["mutants"] if m["killed"]]
        survived = [m for m in report["mutants"] if m["status"] == "survived"]
        invalid = [m for m in report["mutants"] if m["status"].startswith("invalid") or m["status"] == "harness_error"]
        behavioral_killed = [m for m in behavioral if m["killed"]]
        cheat_killed = [m for m in cheats if m["killed"]]

        def pct(part: int, total: int) -> float:
            return round((part / total) * 100.0, 2) if total else 0.0

        status_counts: dict[str, int] = {}
        for mutant in report["mutants"]:
            status_counts[mutant["status"]] = status_counts.get(mutant["status"], 0) + 1

        report["totals"] = {
            "total": len(report["mutants"]),
            "killed": len(killed),
            "survived": len(survived),
            "invalid": len(invalid),
            "status_counts": status_counts,
            "behavioral_total": len(behavioral),
            "behavioral_killed": len(behavioral_killed),
            "behavioral_kill_percent": pct(len(behavioral_killed), len(behavioral)),
            "cheat_total": len(cheats),
            "cheat_killed": len(cheat_killed),
            "cheat_kill_percent": pct(len(cheat_killed), len(cheats)),
        }
        report["finished_at"] = now_iso()

        redactions = build_redactions(repo, binary, zig, manifest_path)
        usernames = collect_usernames()
        report = redact_value(report, redactions, usernames, cache_child)

        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        print(f"report: {out_path}", flush=True)
        print(f"totals: {json.dumps(report['totals'], ensure_ascii=False)}", flush=True)

        if args.compile_only:
            return 0 if all(m["compile_ok"] and m["format_ok"] for m in report["mutants"]) else 1
        if args.only:
            return 0 if not invalid and not survived and all(m["killed"] for m in report["mutants"]) else 1
        return 0 if (
            not invalid
            and len(survived) == 0
            and len(cheat_killed) == len(cheats)
            and len(behavioral_killed) == len(behavioral)
        ) else 1
    finally:
        if args.keep_temp:
            print(f"[keep] cache={cache_child}", flush=True)
        else:
            cleanup_owned_dir(cache_child, False, "cache child")


if __name__ == "__main__":
    raise SystemExit(main())
