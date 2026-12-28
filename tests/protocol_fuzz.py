#!/usr/bin/env python3
"""Deterministic MCP stdio NDJSON transport/protocol fuzzer for zig-anything.

Spawns the real built binary (`mcp` subcommand) and drives it over raw bytes.
No repository files are written and no temporary files are created.

Exit code is 0 only when all probes and invariants pass.
"""

from __future__ import annotations

import argparse
import json
import os
import queue
import random
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any


MAX_INPUT_LINE = 4_194_304
MAX_JSON_DEPTH = 128
ALLOWED_ERROR_CODES = {-32700, -32600, -32601, -32602, -32002}
DEFAULT_SEED = 1337
DEFAULT_CASES = 400
DEFAULT_TIMEOUT_S = 15.0
FOLLOWUP_ID_PREFIX = "za-protocol-fuzz-followup-"


class FuzzFailure(Exception):
    def __init__(self, invariant: str, detail: str = ""):
        super().__init__(invariant)
        self.invariant = invariant
        self.detail = detail


def compact_json(value: Any) -> bytes:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode("utf-8")


def request_bytes(method: str, request_id: Any, params: Any = ...) -> bytes:
    message: dict[str, Any] = {"jsonrpc": "2.0", "id": request_id, "method": method}
    if params is not ...:
        message["params"] = params
    return compact_json(message)


def request_line(method: str, request_id: Any, params: Any = ..., terminator: bytes = b"\n") -> bytes:
    return request_bytes(method, request_id, params) + terminator


def notification_line(method: str, params: Any = ..., terminator: bytes = b"\n") -> bytes:
    message: dict[str, Any] = {"jsonrpc": "2.0", "method": method}
    if params is not ...:
        message["params"] = params
    return compact_json(message) + terminator


def ping_line(request_id: Any, terminator: bytes = b"\n") -> bytes:
    return request_line("ping", request_id, terminator=terminator)


def id_equal(left: Any, right: Any) -> bool:
    if isinstance(left, bool) or isinstance(right, bool):
        return type(left) is type(right) and left == right
    if isinstance(left, (int, float)) and isinstance(right, (int, float)):
        # JSON has one number type: -1.0 and -1 are the same id value even if
        # the server normalizes integer-valued numbers to an integer spelling.
        return left == right
    if type(left) is not type(right):
        return False
    if isinstance(left, dict):
        if left.keys() != right.keys():
            return False
        return all(id_equal(left[key], right[key]) for key in left)
    if isinstance(left, list):
        return len(left) == len(right) and all(id_equal(a, b) for a, b in zip(left, right))
    return left == right


def result_spec(request_id: Any, check: str = "ping") -> dict[str, Any]:
    return {"kind": "result", "id": request_id, "check": check}


def error_spec(
    code: int,
    request_id: Any = None,
    message: str | None = None,
    message_prefix: str | None = None,
) -> dict[str, Any]:
    return {
        "kind": "error",
        "id": request_id,
        "code": code,
        "message": message,
        "message_prefix": message_prefix,
    }


def make_case(
    name: str,
    category: str,
    payload: bytes,
    expect: list[dict[str, Any]],
    *,
    phase: str = "main",
    followup_ping: bool = False,
    timeout_s: float | None = None,
) -> dict[str, Any]:
    if followup_ping is False and any(spec["kind"] == "error" for spec in expect):
        followup_ping = True
    return {
        "name": name,
        "category": category,
        "payload": payload,
        "expect": expect,
        "phase": phase,
        "followup_ping": followup_ping,
        "timeout_s": timeout_s,
    }


def padded_ping_content(request_id: int, total_len: int) -> bytes:
    prefix = b'{"jsonrpc":"2.0","id":' + str(request_id).encode("ascii") + b',"method":"ping","params":{"pad":"'
    suffix = b'"}}'
    pad_len = total_len - len(prefix) - len(suffix)
    if pad_len < 0:
        raise ValueError(f"total_len too small for padded ping: {total_len}")
    return prefix + b"A" * pad_len + suffix


def nested_array_ping(request_id: int, total_depth: int) -> bytes:
    array_depth = total_depth - 2
    if array_depth < 0:
        raise ValueError(f"total_depth too small: {total_depth}")
    return (
        b'{"jsonrpc":"2.0","id":'
        + str(request_id).encode("ascii")
        + b',"method":"ping","params":{"x":'
        + b"[" * array_depth
        + b"0"
        + b"]" * array_depth
        + b"}}"
    )


def nested_object_ping(request_id: int, total_depth: int) -> bytes:
    object_depth = total_depth - 2
    if object_depth < 0:
        raise ValueError(f"total_depth too small: {total_depth}")
    return (
        b'{"jsonrpc":"2.0","id":'
        + str(request_id).encode("ascii")
        + b',"method":"ping","params":{"x":'
        + b'{"a":' * object_depth
        + b"0"
        + b"}" * object_depth
        + b"}}"
    )


def huge_number_ping(request_id: int, digits: int, malformed: bool = False) -> bytes:
    number = b"9" * digits + (b"." if malformed else b"")
    return (
        b'{"jsonrpc":"2.0","id":'
        + str(request_id).encode("ascii")
        + b',"method":"ping","params":{"x":'
        + number
        + b"}}"
    )


def huge_string_ping(request_id: int, size: int, malformed: bool = False) -> bytes:
    if malformed:
        body = b"\\uZZZZ" + b"a" * max(0, size - 6)
    else:
        body = b"a" * size
    return (
        b'{"jsonrpc":"2.0","id":'
        + str(request_id).encode("ascii")
        + b',"method":"ping","params":{"x":"'
        + body
        + b'"}}'
    )


def terminate_process_tree(proc: subprocess.Popen[bytes]) -> None:
    if proc.poll() is not None:
        return
    if os.name == "nt":
        try:
            subprocess.run(
                ["taskkill", "/PID", str(proc.pid), "/T", "/F"],
                capture_output=True,
                timeout=10,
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


class ServerProcess:
    def __init__(self, binary: Path, write_timeout_s: float = 10.0):
        env = os.environ.copy()
        env.setdefault("PYTHONDONTWRITEBYTECODE", "1")
        kwargs: dict[str, Any] = {
            "stdin": subprocess.PIPE,
            "stdout": subprocess.PIPE,
            "stderr": subprocess.PIPE,
            "bufsize": 0,
            "env": env,
        }
        if os.name == "nt":
            kwargs["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP
        else:
            kwargs["start_new_session"] = True
        self.proc = subprocess.Popen([str(binary), "mcp"], **kwargs)
        self.stdout_queue: queue.Queue[bytes | None] = queue.Queue()
        self.stderr_chunks: list[bytes] = []
        self.write_timeout_s = write_timeout_s
        self.write_queue: queue.Queue[tuple[bytes, threading.Event, dict[str, Any]] | None] = queue.Queue()
        self._writer_stopped = False
        self._stdout_thread = threading.Thread(target=self._read_stdout, daemon=True)
        self._stderr_thread = threading.Thread(target=self._read_stderr, daemon=True)
        self._writer_thread = threading.Thread(target=self._write_stdin, daemon=True)
        self._stdout_thread.start()
        self._stderr_thread.start()
        self._writer_thread.start()

    def _write_stdin(self) -> None:
        assert self.proc.stdin is not None
        while True:
            item = self.write_queue.get()
            if item is None:
                return
            payload, done, state = item
            try:
                self.proc.stdin.write(payload)
                self.proc.stdin.flush()
            except Exception as exc:
                state["error"] = f"{type(exc).__name__}: {exc}"
            finally:
                done.set()

    def _read_stdout(self) -> None:
        assert self.proc.stdout is not None
        try:
            while True:
                line = self.proc.stdout.readline()
                if not line:
                    break
                self.stdout_queue.put(line)
        finally:
            self.stdout_queue.put(None)

    def _read_stderr(self) -> None:
        assert self.proc.stderr is not None
        try:
            while True:
                chunk = self.proc.stderr.read(4096)
                if not chunk:
                    break
                self.stderr_chunks.append(chunk)
        except Exception:
            pass

    def stderr_tail(self, limit: int = 2000) -> str:
        data = b"".join(self.stderr_chunks)
        text = data.decode("utf-8", "replace")
        return text[-limit:]

    def send(self, payload: bytes, timeout_s: float | None = None) -> None:
        if self.proc.poll() is not None:
            raise FuzzFailure(
                "server already exited before stdin write",
                f"returncode={self.proc.poll()}; stderr={self.stderr_tail()}",
            )
        done = threading.Event()
        state: dict[str, Any] = {}
        self.write_queue.put((payload, done, state))
        limit = self.write_timeout_s if timeout_s is None else timeout_s
        if not done.wait(limit):
            raise FuzzFailure(
                "timeout writing payload to server stdin",
                f"bytes={len(payload)} timeout_s={limit}; stderr={self.stderr_tail()}",
            )
        if state.get("error"):
            raise FuzzFailure("write to server stdin failed", state["error"])

    def read_line(self, timeout_s: float) -> bytes:
        try:
            item = self.stdout_queue.get(timeout=timeout_s)
        except queue.Empty as exc:
            raise FuzzFailure(
                "timeout waiting for server stdout line",
                f"timeout_s={timeout_s}; stderr={self.stderr_tail()}",
            ) from exc
        if item is None:
            raise FuzzFailure(
                "server stdout reached EOF before expected response",
                f"returncode={self.proc.poll()}; stderr={self.stderr_tail()}",
            )
        return item

    def _stop_writer(self) -> None:
        if self._writer_stopped:
            return
        self._writer_stopped = True
        try:
            self.write_queue.put_nowait(None)
        except Exception:
            pass
        try:
            self._writer_thread.join(timeout=5.0)
        except Exception:
            pass

    def close_stdin(self) -> None:
        self._stop_writer()
        try:
            if self.proc.stdin is not None:
                self.proc.stdin.close()
        except Exception:
            pass

    def wait_exit(self, timeout_s: float) -> int:
        try:
            return self.proc.wait(timeout=timeout_s)
        except subprocess.TimeoutExpired as exc:
            terminate_process_tree(self.proc)
            raise FuzzFailure(
                "server did not exit after stdin EOF",
                f"timeout_s={timeout_s}; stderr={self.stderr_tail()}",
            ) from exc

    def drain_remaining(self, timeout_s: float = 2.0) -> list[bytes]:
        lines: list[bytes] = []
        while True:
            try:
                item = self.stdout_queue.get(timeout=timeout_s)
            except queue.Empty:
                break
            if item is None:
                break
            lines.append(item)
            timeout_s = 0.05
        return lines

    def cleanup(self) -> None:
        # Kill the whole process tree directly while the process is still
        # alive; this also unblocks any writer thread stuck on stdin.
        if self.proc.poll() is None:
            terminate_process_tree(self.proc)
        else:
            try:
                self.proc.wait(timeout=1)
            except Exception:
                pass
        self.close_stdin()
        for stream in (self.proc.stdout, self.proc.stderr):
            try:
                if stream is not None:
                    stream.close()
            except Exception:
                pass


def parse_stdout_line(raw: bytes, line_index: int) -> dict[str, Any]:
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise FuzzFailure("stdout line is not valid UTF-8", f"line={line_index} raw={raw[:120]!r}") from exc
    try:
        obj = json.loads(text)
    except json.JSONDecodeError as exc:
        raise FuzzFailure("stdout line is not valid JSON", f"line={line_index} text={text[:200]!r} error={exc}") from exc
    if not isinstance(obj, dict):
        raise FuzzFailure("stdout line is not a JSON object", f"line={line_index} value={obj!r}")
    if obj.get("jsonrpc") != "2.0":
        raise FuzzFailure("stdout object jsonrpc must be '2.0'", f"line={line_index} obj={obj!r}")
    if "id" not in obj:
        raise FuzzFailure("stdout response missing id", f"line={line_index} obj={obj!r}")
    if ("result" in obj) == ("error" in obj):
        raise FuzzFailure(
            "stdout response must contain exactly one of result/error",
            f"line={line_index} obj={obj!r}",
        )
    return obj


def validate_response(raw: bytes, spec: dict[str, Any], line_index: int) -> dict[str, Any]:
    obj = parse_stdout_line(raw, line_index)
    if not id_equal(obj.get("id"), spec["id"]):
        raise FuzzFailure(
            "response id does not echo expected id",
            f"line={line_index} expected_id={spec['id']!r} actual_id={obj.get('id')!r} obj={obj!r}",
        )
    if spec["kind"] == "result":
        if "result" not in obj:
            raise FuzzFailure("expected result response, got error", f"line={line_index} obj={obj!r}")
        result = obj["result"]
        if spec.get("check") == "ping":
            if result != {}:
                raise FuzzFailure("ping result must be {}", f"line={line_index} result={result!r}")
        elif spec.get("check") == "initialize":
            if not isinstance(result, dict):
                raise FuzzFailure("initialize result must be an object", f"line={line_index} result={result!r}")
            if result.get("protocolVersion") != "2025-06-18":
                raise FuzzFailure(
                    "initialize protocolVersion mismatch",
                    f"line={line_index} result={result!r}",
                )
            server_info = result.get("serverInfo")
            if not isinstance(server_info, dict) or server_info.get("name") != "zig-anything":
                raise FuzzFailure("initialize serverInfo.name mismatch", f"line={line_index} result={result!r}")
            if not isinstance(result.get("instructions"), str):
                raise FuzzFailure("initialize instructions missing", f"line={line_index} result={result!r}")
        elif spec.get("check") == "tools-list":
            if not isinstance(result, dict):
                raise FuzzFailure("tools/list result must be an object", f"line={line_index} result={result!r}")
            tools = result.get("tools")
            if not isinstance(tools, list) or not tools:
                raise FuzzFailure("tools/list result must contain tools", f"line={line_index} result={result!r}")
        return obj

    if "error" not in obj:
        raise FuzzFailure("expected error response, got result", f"line={line_index} obj={obj!r}")
    error = obj["error"]
    if not isinstance(error, dict):
        raise FuzzFailure("error field must be an object", f"line={line_index} obj={obj!r}")
    code = error.get("code")
    if isinstance(code, bool) or not isinstance(code, int):
        raise FuzzFailure("error code must be an integer", f"line={line_index} error={error!r}")
    if code not in ALLOWED_ERROR_CODES:
        raise FuzzFailure("error code is outside allowed set", f"line={line_index} code={code}")
    if code != spec["code"]:
        raise FuzzFailure(
            "error code mismatch",
            f"line={line_index} expected={spec['code']} actual={code} obj={obj!r}",
        )
    message = error.get("message")
    if not isinstance(message, str):
        raise FuzzFailure("error message must be a string", f"line={line_index} error={error!r}")
    if spec.get("message") is not None and message != spec["message"]:
        raise FuzzFailure(
            "error message mismatch",
            f"line={line_index} expected={spec['message']!r} actual={message!r}",
        )
    if spec.get("message_prefix") is not None and not message.startswith(spec["message_prefix"]):
        raise FuzzFailure(
            "error message prefix mismatch",
            f"line={line_index} expected_prefix={spec['message_prefix']!r} actual={message!r}",
        )
    if "data" in error:
        raise FuzzFailure("contract error must not include data", f"line={line_index} error={error!r}")
    return obj


def run_case(
    server: ServerProcess,
    case: dict[str, Any],
    followup_counter: int,
    timeout_s: float,
) -> int:
    server.send(case["payload"])
    responses: list[bytes] = []
    for index, spec in enumerate(case["expect"], start=1):
        raw = server.read_line(case.get("timeout_s") or timeout_s)
        responses.append(raw)
        try:
            validate_response(raw, spec, index)
        except FuzzFailure as exc:
            raise FuzzFailure(
                exc.invariant,
                f"case={case['name']} category={case['category']} expected={spec!r} {exc.detail}",
            ) from exc
    if case.get("followup_ping"):
        followup_id = f"{FOLLOWUP_ID_PREFIX}{followup_counter}"
        followup_counter += 1
        server.send(ping_line(followup_id))
        raw = server.read_line(case.get("timeout_s") or timeout_s)
        try:
            validate_response(raw, result_spec(followup_id), len(case["expect"]) + 1)
        except FuzzFailure as exc:
            raise FuzzFailure(
                exc.invariant,
                f"case={case['name']} follow-up ping failed after probe; {exc.detail}",
            ) from exc
    return followup_counter


INIT_PARAMS = {
    "protocolVersion": "2025-06-18",
    "capabilities": {},
    "clientInfo": {"name": "protocol-fuzz", "version": "0"},
}


def build_pre_init_cases() -> list[dict[str, Any]]:
    cases: list[dict[str, Any]] = []
    cases.append(
        make_case(
            "preinit_ping_allowed",
            "pre-initialize",
            ping_line("pre-ping-1"),
            [result_spec("pre-ping-1")],
            phase="pre_init",
        )
    )
    for name, method, request_id in [
        ("preinit_tools_list_rejected", "tools/list", "pre-list"),
        ("preinit_resources_list_rejected", "resources/list", "pre-res"),
        ("preinit_unknown_method_rejected", "unknown/method", "pre-unknown"),
    ]:
        cases.append(
            make_case(
                name,
                "pre-initialize",
                request_line(method, request_id),
                [error_spec(-32002, request_id, message="Server not initialized")],
                phase="pre_init",
            )
        )
    cases.append(
        make_case(
            "preinit_tools_call_rejected",
            "pre-initialize",
            request_line("tools/call", "pre-call", {"name": "doctor", "arguments": {}}),
            [error_spec(-32002, "pre-call", message="Server not initialized")],
            phase="pre_init",
        )
    )
    cases.append(
        make_case(
            "preinit_invalid_initialize_keeps_uninitialized",
            "pre-initialize",
            request_line("initialize", "pre-init-bad", params=[])
            + request_line("tools/list", "pre-list-after-bad"),
            [
                error_spec(-32602, "pre-init-bad", message="Invalid params: initialize requires an object"),
                error_spec(-32002, "pre-list-after-bad", message="Server not initialized"),
            ],
            phase="pre_init",
        )
    )
    cases.append(
        make_case(
            "preinit_notifications_initialized_does_not_unlock",
            "pre-initialize",
            notification_line("notifications/initialized")
            + request_line("tools/list", "pre-list-after-notification")
            + ping_line("pre-ping-after-notification"),
            [
                error_spec(-32002, "pre-list-after-notification", message="Server not initialized"),
                result_spec("pre-ping-after-notification"),
            ],
            phase="pre_init",
        )
    )
    cases.append(
        make_case(
            "preinit_ping_notification_silent",
            "pre-initialize",
            notification_line("ping") + ping_line("pre-ping-2"),
            [result_spec("pre-ping-2")],
            phase="pre_init",
        )
    )
    cases.append(
        make_case(
            "preinit_malformed_continues",
            "pre-initialize",
            b"{\n",
            [error_spec(-32700, message="Parse error")],
            phase="pre_init",
        )
    )
    return cases


def build_init_case() -> dict[str, Any]:
    return make_case(
        "initialize_valid",
        "initialize",
        request_line("initialize", 1, INIT_PARAMS),
        [result_spec(1, "initialize")],
        phase="init",
    )


def build_main_directed_cases() -> list[dict[str, Any]]:
    cases: list[dict[str, Any]] = []

    # Notifications must not produce a response; the following ping proves it.
    notification_cases = [
        ("notifications/initialized", ...),
        ("notifications/cancelled", ...),
        ("unknown/notify", ...),
        ("ping", ...),
        ("tools/list", ...),
        ("initialize", ...),
    ]
    for index, (method, params) in enumerate(notification_cases):
        if params is ...:
            payload = notification_line(method)
        else:
            payload = notification_line(method, params)
        ping_id = f"after-notification-{index}"
        cases.append(
            make_case(
                f"notification_silent_{index}",
                "notification-silent",
                payload + ping_line(ping_id),
                [result_spec(ping_id)],
            )
        )

    cases.append(
        make_case(
            "tools_list_after_initialize",
            "valid-request",
            request_line("tools/list", "post-init-tools-list"),
            [result_spec("post-init-tools-list", "tools-list")],
        )
    )

    # Blank/CRLF/whitespace framing.
    cases.append(
        make_case(
            "blank_and_whitespace_ignored",
            "framing",
            b"\n\r\n   \t \r\n" + ping_line("blank-ping"),
            [result_spec("blank-ping")],
        )
    )
    cases.append(
        make_case(
            "crlf_terminated_ping",
            "framing",
            ping_line("crlf-ping", terminator=b"\r\n"),
            [result_spec("crlf-ping")],
        )
    )
    cases.append(
        make_case(
            "surrounding_whitespace_json",
            "framing",
            b"  " + request_bytes("ping", "spaced-ping") + b"  \n",
            [result_spec("spaced-ping")],
        )
    )

    # id edge cases.
    id_values: list[Any] = ["id-str", 0, -5, 1.5, True, False, None, {"a": 1}, [1, 2]]
    for index, ident in enumerate(id_values):
        cases.append(
            make_case(
                f"id_edge_{index}",
                "id-edge",
                ping_line(ident),
                [result_spec(ident)],
            )
        )

    # Unknown methods with ids.
    for name, ident in [("int_id", 77), ("string_id", "u1"), ("object_id", {"k": "v"})]:
        cases.append(
            make_case(
                f"unknown_method_{name}",
                "unknown-method",
                request_line("unknown/method", ident),
                [error_spec(-32601, ident, message="Method not found")],
            )
        )

    # Wrong top-level types and batches.
    top_levels = [
        ("array_empty", b"[]"),
        ("batch_array", b'[{"jsonrpc":"2.0","id":1,"method":"ping"}]'),
        ("array_numbers", b"[1,2,3]"),
        ("string", b'"hi"'),
        ("number", b"42"),
        ("bool_true", b"true"),
        ("bool_false", b"false"),
        ("null", b"null"),
    ]
    for name, payload in top_levels:
        cases.append(
            make_case(
                f"top_level_{name}",
                "invalid-request",
                payload + b"\n",
                [error_spec(-32600, message_prefix="Invalid Request")],
            )
        )

    invalid_objects = [
        ("empty_object", {}),
        ("missing_jsonrpc", {"id": 1, "method": "ping"}),
        ("jsonrpc_1_0", {"jsonrpc": "1.0", "id": 1, "method": "ping"}),
        ("jsonrpc_number", {"jsonrpc": 2.0, "id": 1, "method": "ping"}),
        ("jsonrpc_null", {"jsonrpc": None, "id": 1, "method": "ping"}),
        ("missing_method", {"jsonrpc": "2.0", "id": 1}),
        ("method_number", {"jsonrpc": "2.0", "id": 1, "method": 42}),
        ("method_null", {"jsonrpc": "2.0", "id": 1, "method": None}),
        ("method_object", {"jsonrpc": "2.0", "id": 1, "method": {}}),
        ("method_array", {"jsonrpc": "2.0", "id": 1, "method": []}),
    ]
    for name, obj in invalid_objects:
        cases.append(
            make_case(
                f"invalid_request_{name}",
                "invalid-request",
                compact_json(obj) + b"\n",
                [error_spec(-32600, message_prefix="Invalid Request")],
            )
        )

    malformed_lines = [
        ("open_brace", b"{"),
        ("open_array", b"["),
        ("unterminated_string", b'"unterminated'),
        ("truncated_ping", b'{"jsonrpc":"2.0","id":1,"method":"ping"'),
        ("trailing_comma", b'{"jsonrpc":"2.0","id":1,"method":"ping",}'),
        ("bad_literal", b"tru"),
        ("bad_literal2", b"nul"),
        ("object_trailing_comma", b'{"a":1,}'),
        ("bad_escape", b'{"jsonrpc":"2.0","id":1,"method":"ping","params":"\\uZZZZ"}'),
        ("bad_control", b'{"jsonrpc":"2.0","id":1,"method":"ping","params":"a\x01b"}'),
    ]
    for name, payload in malformed_lines:
        cases.append(
            make_case(
                f"malformed_{name}",
                "malformed-json",
                payload + b"\n",
                [error_spec(-32700, message="Parse error")],
            )
        )

    valid_ping_obj = request_bytes("ping", 1)
    trailing_lines = [
        ("text", valid_ping_obj + b" trailing"),
        ("object", valid_ping_obj + b"{}"),
        ("bracket", valid_ping_obj + b"]"),
        ("hex", b"0x10"),
        ("nan", b"NaN"),
        ("infinity", b"Infinity"),
    ]
    for name, payload in trailing_lines:
        cases.append(
            make_case(
                f"trailing_garbage_{name}",
                "trailing-garbage",
                payload + b"\n",
                [error_spec(-32700, message="Parse error")],
            )
        )

    duplicate_lines = [
        ("dup_id", b'{"jsonrpc":"2.0","id":1,"id":2,"method":"ping"}'),
        ("dup_jsonrpc", b'{"jsonrpc":"2.0","jsonrpc":"2.0","id":1,"method":"ping"}'),
        ("dup_method", b'{"jsonrpc":"2.0","id":1,"method":"ping","method":"ping"}'),
        ("dup_params", b'{"jsonrpc":"2.0","id":1,"method":"ping","params":{"a":1,"a":2}}'),
    ]
    for name, payload in duplicate_lines:
        cases.append(
            make_case(
                f"duplicate_key_{name}",
                "duplicate-keys",
                payload + b"\n",
                [error_spec(-32700, message="Parse error")],
            )
        )

    invalid_utf8_lines = [
        ("ff_in_string", b'{"jsonrpc":"2.0","id":1,"method":"ping","params":"' + b"\xff" + b'"}'),
        ("overlong", b'{"jsonrpc":"2.0","id":1,"method":"ping","params":"' + b"\xc0\xaf" + b'"}'),
        ("surrogate", b'{"jsonrpc":"2.0","id":1,"method":"ping","params":"' + b"\xed\xa0\x80" + b'"}'),
        ("truncated_utf8", b'{"jsonrpc":"2.0","id":1,"method":"ping","params":"' + b"\xe2\x82" + b'"}'),
    ]
    for name, payload in invalid_utf8_lines:
        cases.append(
            make_case(
                f"invalid_utf8_{name}",
                "invalid-utf8",
                payload + b"\n",
                [error_spec(-32700, message="Parse error")],
            )
        )

    nul_lines = [
        ("trailing_nul", request_bytes("ping", 1) + b"\x00"),
        ("in_string_nul", b'{"jsonrpc":"2.0","id":1,"method":"ping","params":"a\x00b"}'),
        ("leading_nul", b"\x00" + request_bytes("ping", 1)),
        ("in_method_nul", b'{"jsonrpc":"2.0","id":1,"method":"pi\x00ng"}'),
    ]
    for name, payload in nul_lines:
        cases.append(
            make_case(
                f"nul_byte_{name}",
                "nul-bytes",
                payload + b"\n",
                [error_spec(-32700, message="Parse error")],
            )
        )

    embedded_lines = [
        ("embedded_lf", b'{"jsonrpc":"2.0","id":1,"method":"ping","params":"a\nb"}', 2),
        ("embedded_crlf", b'{"jsonrpc":"2.0","id":1,"method":"ping","params":"a\r\nb"}', 2),
        ("raw_cr", b'{"jsonrpc":"2.0","id":1,"method":"ping","params":"a\rb"}', 1),
    ]
    for name, payload, count in embedded_lines:
        cases.append(
            make_case(
                name,
                "embedded-newline",
                payload + b"\n",
                [error_spec(-32700, message="Parse error") for _ in range(count)],
            )
        )

    # Huge values within the 4 MiB line limit are valid JSON; malformed huge
    # values must still be parse errors.
    cases.append(
        make_case(
            "huge_valid_string_1m",
            "huge-value",
            huge_string_ping(6001, 1_000_000) + b"\n",
            [result_spec(6001)],
            timeout_s=30.0,
        )
    )
    cases.append(
        make_case(
            "huge_valid_number_100k",
            "huge-value",
            huge_number_ping(6002, 100_000) + b"\n",
            [result_spec(6002)],
            timeout_s=30.0,
        )
    )
    cases.append(
        make_case(
            "huge_malformed_number_100k",
            "huge-value",
            huge_number_ping(6003, 100_000, malformed=True) + b"\n",
            [error_spec(-32700, message="Parse error")],
            timeout_s=30.0,
        )
    )
    cases.append(
        make_case(
            "huge_malformed_string_100k",
            "huge-value",
            huge_string_ping(6004, 100_000, malformed=True) + b"\n",
            [error_spec(-32700, message="Parse error")],
            timeout_s=30.0,
        )
    )

    # Nesting depth boundary and deep rejection.
    cases.append(
        make_case(
            "depth_128_array_valid",
            "deep-nesting",
            nested_array_ping(7001, 128) + b"\n",
            [result_spec(7001)],
        )
    )
    cases.append(
        make_case(
            "depth_128_object_valid",
            "deep-nesting",
            nested_object_ping(7002, 128) + b"\n",
            [result_spec(7002)],
        )
    )
    for name, payload in [
        ("depth_129_array_rejected", nested_array_ping(7003, 129)),
        ("depth_129_object_rejected", nested_object_ping(7004, 129)),
        ("depth_1000_array_rejected", nested_array_ping(7005, 1000)),
        ("depth_1000_object_rejected", nested_object_ping(7006, 1000)),
        ("depth_10000_array_rejected", nested_array_ping(7007, 10000)),
        ("depth_100000_array_rejected", nested_array_ping(7008, 100000)),
    ]:
        cases.append(
            make_case(
                name,
                "deep-nesting",
                payload + b"\n",
                [error_spec(-32700, message="Parse error")],
                timeout_s=30.0,
            )
        )

    # Line length limit boundary and oversized discard-and-continue.
    cases.append(
        make_case(
            "exact_4mib_lf_allowed",
            "oversized-line",
            padded_ping_content(8001, MAX_INPUT_LINE) + b"\n",
            [result_spec(8001)],
            timeout_s=45.0,
        )
    )
    cases.append(
        make_case(
            "exact_4mib_crlf_allowed",
            "oversized-line",
            padded_ping_content(8002, MAX_INPUT_LINE) + b"\r\n",
            [result_spec(8002)],
            timeout_s=45.0,
        )
    )
    cases.append(
        make_case(
            "oversized_4mib_plus_1_lf",
            "oversized-line",
            padded_ping_content(8003, MAX_INPUT_LINE + 1) + b"\n",
            [error_spec(-32600, message="Request too large")],
            timeout_s=45.0,
        )
    )
    cases.append(
        make_case(
            "oversized_4mib_plus_1_crlf",
            "oversized-line",
            padded_ping_content(8004, MAX_INPUT_LINE + 1) + b"\r\n",
            [error_spec(-32600, message="Request too large")],
            timeout_s=45.0,
        )
    )
    cases.append(
        make_case(
            "oversized_5mib_lf",
            "oversized-line",
            padded_ping_content(8005, 5 * 1024 * 1024) + b"\n",
            [error_spec(-32600, message="Request too large")],
            timeout_s=45.0,
        )
    )
    cases.append(
        make_case(
            "oversized_then_ping_same_buffer",
            "oversized-line",
            padded_ping_content(8006, MAX_INPUT_LINE + 1) + b"\n" + ping_line("after-oversize"),
            [
                error_spec(-32600, message="Request too large"),
                result_spec("after-oversize"),
            ],
            timeout_s=45.0,
        )
    )

    # Invalid params / unknown tools.
    invalid_init_params: list[Any] = [[], "x", 42, None, True]
    for index, params in enumerate(invalid_init_params):
        request_id = f"bad-init-{index}"
        cases.append(
            make_case(
                f"initialize_invalid_params_{index}",
                "invalid-params",
                request_line("initialize", request_id, params=params),
                [error_spec(-32602, request_id, message="Invalid params: initialize requires an object")],
            )
        )
    cases.append(
        make_case(
            "initialize_missing_params",
            "invalid-params",
            request_line("initialize", "bad-init-missing"),
            [error_spec(-32602, "bad-init-missing", message="Invalid params: initialize requires an object")],
        )
    )
    invalid_call_params: list[Any] = [[], "x", 42, None]
    for index, params in enumerate(invalid_call_params):
        request_id = f"bad-call-{index}"
        cases.append(
            make_case(
                f"tools_call_invalid_params_{index}",
                "invalid-params",
                request_line("tools/call", request_id, params=params),
                [error_spec(-32602, request_id, message="Invalid params: tools/call requires an object")],
            )
        )
    cases.append(
        make_case(
            "tools_call_missing_params",
            "invalid-params",
            request_line("tools/call", "bad-call-missing"),
            [error_spec(-32602, "bad-call-missing", message="Invalid params: tools/call requires an object")],
        )
    )
    for name, params in [
        ("missing_name", {}),
        ("non_string_name", {"name": 42}),
    ]:
        request_id = f"bad-name-{name}"
        cases.append(
            make_case(
                f"tools_call_{name}",
                "invalid-params",
                request_line("tools/call", request_id, params),
                [error_spec(-32602, request_id, message="Invalid params: missing tool name")],
            )
        )
    for index, arguments in enumerate([[], "x", 42, True]):
        request_id = f"bad-args-{index}"
        cases.append(
            make_case(
                f"tools_call_invalid_arguments_{index}",
                "invalid-params",
                request_line(
                    "tools/call",
                    request_id,
                    {"name": "doctor", "arguments": arguments},
                ),
                [error_spec(-32602, request_id, message="Invalid params: arguments must be an object")],
            )
        )
    for index, params in enumerate(
        [
            {"name": "missing", "arguments": {}},
            {"name": "missing2"},
        ]
    ):
        request_id = f"unknown-tool-{index}"
        cases.append(
            make_case(
                f"unknown_tool_{index}",
                "unknown-tool",
                request_line("tools/call", request_id, params),
                [error_spec(-32602, request_id, message="Unknown tool")],
            )
        )

    # Interleaved pipelines.
    cases.append(
        make_case(
            "pipeline_valid_malformed_valid",
            "pipeline",
            ping_line("pipe-a") + b"{\n" + ping_line("pipe-b"),
            [
                result_spec("pipe-a"),
                error_spec(-32700, message="Parse error"),
                result_spec("pipe-b"),
            ],
        )
    )
    cases.append(
        make_case(
            "pipeline_notification_valid_malformed_valid",
            "pipeline",
            notification_line("notifications/cancelled")
            + ping_line("pipe-notif-a")
            + b"]\n"
            + ping_line("pipe-notif-b"),
            [
                result_spec("pipe-notif-a"),
                error_spec(-32700, message="Parse error"),
                result_spec("pipe-notif-b"),
            ],
        )
    )
    cases.append(
        make_case(
            "pipeline_two_malformed_then_valid",
            "pipeline",
            b"{\n]\n" + ping_line("pipe-multi"),
            [
                error_spec(-32700, message="Parse error"),
                error_spec(-32700, message="Parse error"),
                result_spec("pipe-multi"),
            ],
        )
    )
    cases.append(
        make_case(
            "pipeline_crlf_valid_malformed_valid",
            "pipeline",
            ping_line("pipe-crlf-a", terminator=b"\r\n")
            + b"{\r\n"
            + ping_line("pipe-crlf-b", terminator=b"\r\n"),
            [
                result_spec("pipe-crlf-a"),
                error_spec(-32700, message="Parse error"),
                result_spec("pipe-crlf-b"),
            ],
        )
    )
    return cases


def random_edge_id(rng: random.Random, index: int) -> Any:
    return rng.choice(
        [
            f"rid-{index}-{rng.randint(0, 9999)}",
            rng.randint(-1000, 1000),
            rng.choice([True, False, None]),
            {"i": index, "v": rng.randint(0, 9)},
            [index, rng.randint(0, 9)],
            round(rng.uniform(-10.0, 10.0), 3),
        ]
    )


def build_random_case(rng: random.Random, index: int) -> dict[str, Any]:
    kind = rng.choice(
        [
            "valid_ping",
            "unknown_method",
            "invalid_request",
            "malformed",
            "invalid_utf8",
            "nul",
            "trailing_garbage",
            "duplicate_key",
            "notification_silent",
            "invalid_params",
            "unknown_tool",
            "framing",
            "pipeline",
            "id_edge",
            "batch",
        ]
    )
    request_id = random_edge_id(rng, index)
    name = f"random_{index}_{kind}"

    if kind == "valid_ping":
        terminator = b"\r\n" if rng.random() < 0.25 else b"\n"
        payload = ping_line(request_id, terminator=terminator)
        return make_case(name, "random-valid-ping", payload, [result_spec(request_id)])
    if kind == "unknown_method":
        method = f"unknown/{rng.randint(0, 9999)}"
        return make_case(
            name,
            "random-unknown-method",
            request_line(method, request_id),
            [error_spec(-32601, request_id, message="Method not found")],
        )
    if kind == "invalid_request":
        choice = rng.randrange(5)
        if choice == 0:
            payload = rng.choice([b"[]", b"{}", b'"hi"', b"42", b"true", b"false", b"null"]) + b"\n"
        elif choice == 1:
            payload = compact_json({"id": request_id, "method": "ping"}) + b"\n"
        elif choice == 2:
            payload = compact_json({"jsonrpc": "1.0", "id": request_id, "method": "ping"}) + b"\n"
        elif choice == 3:
            payload = compact_json({"jsonrpc": "2.0", "id": request_id}) + b"\n"
        else:
            payload = compact_json({"jsonrpc": "2.0", "id": request_id, "method": rng.choice([None, 1, {}, []])}) + b"\n"
        return make_case(name, "random-invalid-request", payload, [error_spec(-32600, message_prefix="Invalid Request")])
    if kind == "malformed":
        payload = rng.choice(
            [
                b"{",
                b"[",
                b'"unterminated',
                request_bytes("ping", request_id)[:-1],
                b'{"jsonrpc":"2.0","id":1,"method":"ping",}',
                b"tru",
                b"nul",
                b'{"a":1,}',
            ]
        )
        return make_case(name, "random-malformed-json", payload + b"\n", [error_spec(-32700, message="Parse error")])
    if kind == "invalid_utf8":
        bad = rng.choice([b"\xff", b"\xc0\xaf", b"\xed\xa0\x80", b"\xe2\x82"])
        payload = b'{"jsonrpc":"2.0","id":1,"method":"ping","params":"' + bad + b'"}'
        return make_case(name, "random-invalid-utf8", payload + b"\n", [error_spec(-32700, message="Parse error")])
    if kind == "nul":
        payload = rng.choice(
            [
                request_bytes("ping", request_id) + b"\x00",
                b'{"jsonrpc":"2.0","id":1,"method":"ping","params":"a\x00b"}',
                b"\x00" + request_bytes("ping", request_id),
            ]
        )
        return make_case(name, "random-nul", payload + b"\n", [error_spec(-32700, message="Parse error")])
    if kind == "trailing_garbage":
        payload = request_bytes("ping", request_id) + rng.choice([b" trailing", b"{}", b"]", b" 0", b","])
        return make_case(name, "random-trailing-garbage", payload + b"\n", [error_spec(-32700, message="Parse error")])
    if kind == "duplicate_key":
        payload = rng.choice(
            [
                b'{"jsonrpc":"2.0","id":1,"id":2,"method":"ping"}',
                b'{"jsonrpc":"2.0","id":1,"method":"ping","params":{"a":1,"a":2}}',
                b'{"jsonrpc":"2.0","jsonrpc":"2.0","id":1,"method":"ping"}',
            ]
        )
        return make_case(name, "random-duplicate-key", payload + b"\n", [error_spec(-32700, message="Parse error")])
    if kind == "notification_silent":
        method = rng.choice(["notifications/initialized", "notifications/cancelled", "unknown/notify", "ping", "tools/list"])
        follow_id = f"after-random-notif-{index}"
        payload = notification_line(method) + ping_line(follow_id)
        return make_case(name, "random-notification-silent", payload, [result_spec(follow_id)])
    if kind == "invalid_params":
        choice = rng.randrange(3)
        if choice == 0:
            params = rng.choice([[], "x", 42, None, True])
            payload = request_line("initialize", request_id, params=params)
            expected = error_spec(-32602, request_id, message="Invalid params: initialize requires an object")
        elif choice == 1:
            params = rng.choice([[], "x", 42, None])
            payload = request_line("tools/call", request_id, params=params)
            expected = error_spec(-32602, request_id, message="Invalid params: tools/call requires an object")
        else:
            arguments = rng.choice([[], "x", 42, True])
            payload = request_line("tools/call", request_id, {"name": "doctor", "arguments": arguments})
            expected = error_spec(-32602, request_id, message="Invalid params: arguments must be an object")
        return make_case(name, "random-invalid-params", payload, [expected])
    if kind == "unknown_tool":
        tool_name = f"missing-tool-{rng.randint(0, 9999)}"
        payload = request_line("tools/call", request_id, {"name": tool_name, "arguments": {}})
        return make_case(name, "random-unknown-tool", payload, [error_spec(-32602, request_id, message="Unknown tool")])
    if kind == "framing":
        choice = rng.randrange(3)
        follow_id = f"after-framing-{index}"
        if choice == 0:
            payload = rng.choice([b"\n", b"\r\n", b"   \t \r\n", b"\n\r\n"]) + ping_line(follow_id)
        elif choice == 1:
            payload = ping_line(follow_id, terminator=b"\r\n")
        else:
            payload = b"  " + request_bytes("ping", follow_id) + b"  \n"
        return make_case(name, "random-framing", payload, [result_spec(follow_id)])
    if kind == "pipeline":
        a = f"pipe-a-{index}"
        b = f"pipe-b-{index}"
        if rng.random() < 0.5:
            payload = ping_line(a) + b"{\n" + ping_line(b)
            expected = [result_spec(a), error_spec(-32700, message="Parse error"), result_spec(b)]
        else:
            payload = notification_line("notifications/cancelled") + ping_line(a) + b"]\n" + ping_line(b)
            expected = [result_spec(a), error_spec(-32700, message="Parse error"), result_spec(b)]
        return make_case(name, "random-pipeline", payload, expected)
    if kind == "id_edge":
        return make_case(
            name,
            "random-id-edge",
            ping_line(request_id),
            [result_spec(request_id)],
        )
    # batch array
    payload = rng.choice(
        [
            b'[{"jsonrpc":"2.0","id":1,"method":"ping"}]\n',
            b"[]\n",
            b'[1,2,{"jsonrpc":"2.0","id":2,"method":"ping"}]\n',
        ]
    )
    return make_case(name, "random-batch", payload, [error_spec(-32600, message_prefix="Invalid Request")])


def run_eof_probe(binary: Path, timeout_s: float, payload: bytes, expected: dict[str, Any]) -> None:
    server = ServerProcess(binary, write_timeout_s=timeout_s)
    try:
        server.send(request_line("initialize", 1, INIT_PARAMS))
        raw = server.read_line(timeout_s)
        validate_response(raw, result_spec(1, "initialize"), 1)
        server.send(payload)
        server.close_stdin()
        raw = server.read_line(timeout_s)
        validate_response(raw, expected, 2)
        exit_code = server.wait_exit(timeout_s)
        if exit_code != 0:
            raise FuzzFailure(
                "oversized final line at EOF must exit 0",
                f"returncode={exit_code} stderr={server.stderr_tail()}",
            )
        extra = server.drain_remaining(1.0)
        if extra:
            raise FuzzFailure(
                "unexpected extra stdout lines after EOF error",
                f"extra_lines={extra[:3]!r}",
            )
    finally:
        server.cleanup()


def main() -> int:
    parser = argparse.ArgumentParser(description="Deterministic MCP transport/protocol fuzzer.")
    parser.add_argument("--cases", type=int, default=DEFAULT_CASES, help="number of probes to run")
    parser.add_argument("--seed", type=int, default=DEFAULT_SEED, help="deterministic RNG seed")
    parser.add_argument("--binary", default=None, help="path to zig-anything binary")
    parser.add_argument("--timeout-s", type=float, default=DEFAULT_TIMEOUT_S, help="per-response timeout")
    parser.add_argument("--verbose", action="store_true")
    args = parser.parse_args()

    if args.cases < 1:
        print("error: --cases must be >= 1", file=sys.stderr)
        return 2
    if args.timeout_s <= 0:
        print("error: --timeout-s must be > 0", file=sys.stderr)
        return 2

    repo = Path(__file__).resolve().parent.parent
    if args.binary:
        binary = Path(args.binary)
        if not binary.is_absolute():
            binary = (repo / binary).resolve()
    else:
        binary = repo / "zig-out" / "bin" / ("zig-anything.exe" if os.name == "nt" else "zig-anything")
    if not binary.exists():
        print(f"error: binary not found: {binary}", file=sys.stderr)
        return 2

    rng = random.Random(args.seed)
    pre_init = build_pre_init_cases()
    init_case = build_init_case()
    main_directed = build_main_directed_cases()
    eof_cases = [
        {
            "name": "oversized_eof_without_newline",
            "category": "oversized-line",
            "phase": "eof",
            "kind": "oversized_no_newline",
            "payload": b"",
            "expect": [],
            "followup_ping": False,
        },
        {
            "name": "lone_cr_max_plus_one_eof",
            "category": "oversized-line",
            "phase": "eof",
            "kind": "lone_cr_max_plus_one",
            "payload": b"",
            "expect": [],
            "followup_ping": False,
        },
    ]
    fixed_cases = pre_init + [init_case] + main_directed
    fixed_total = len(fixed_cases) + len(eof_cases)
    if args.cases >= fixed_total:
        random_cases = [build_random_case(rng, index) for index in range(args.cases - fixed_total)]
        cases = fixed_cases + random_cases + eof_cases
    else:
        cases = (fixed_cases + eof_cases)[: args.cases]
    eof_cases_to_run = [case for case in cases if case["phase"] == "eof"]
    main_cases = [case for case in cases if case["phase"] != "eof"]

    started = time.perf_counter()
    followup_counter = 0
    server = ServerProcess(binary, write_timeout_s=args.timeout_s)
    try:
        for index, case in enumerate(main_cases, start=1):
            if args.verbose:
                print(f"[{index}/{len(main_cases)}] {case['name']} ({case['category']})", flush=True)
            try:
                followup_counter = run_case(server, case, followup_counter, args.timeout_s)
            except FuzzFailure as exc:
                payload = case["payload"]
                detail = (
                    f"case_index={index} case={case['name']} category={case['category']} "
                    f"phase={case['phase']} payload_len={len(payload)} payload_head={payload[:200]!r} "
                    f"expected={case['expect']!r} {exc.detail}"
                )
                raise FuzzFailure(exc.invariant, detail) from exc

        server.close_stdin()
        exit_code = server.wait_exit(args.timeout_s)
        extra = server.drain_remaining(1.0)
        if extra:
            raise FuzzFailure(
                "unexpected extra stdout line(s) after EOF",
                f"extra_lines={extra[:3]!r} stderr={server.stderr_tail()}",
            )
        if exit_code != 0:
            raise FuzzFailure(
                "clean EOF must exit with code 0",
                f"returncode={exit_code} stderr={server.stderr_tail()}",
            )
    except FuzzFailure as exc:
        elapsed = time.perf_counter() - started
        print("protocol_fuzz: FAIL", file=sys.stderr)
        print(f"invariant: {exc.invariant}", file=sys.stderr)
        if exc.detail:
            print(f"detail: {exc.detail}", file=sys.stderr)
        print(
            f"repro: python tests/protocol_fuzz.py --binary {binary} --cases {args.cases} --seed {args.seed} --verbose",
            file=sys.stderr,
        )
        print(f"elapsed_s={elapsed:.3f}", file=sys.stderr)
        return 1
    finally:
        server.cleanup()

    for eof_case in eof_cases_to_run:
        if args.verbose:
            print(f"[eof] {eof_case['name']} ({eof_case['category']})", flush=True)
        try:
            if eof_case["kind"] == "oversized_no_newline":
                run_eof_probe(
                    binary,
                    args.timeout_s,
                    padded_ping_content(9001, MAX_INPUT_LINE + 1),
                    error_spec(-32600, message="Request too large"),
                )
            elif eof_case["kind"] == "lone_cr_max_plus_one":
                run_eof_probe(
                    binary,
                    args.timeout_s,
                    padded_ping_content(9002, MAX_INPUT_LINE) + b"\r",
                    error_spec(-32600, message="Request too large"),
                )
            else:
                raise FuzzFailure("unknown EOF probe kind", str(eof_case["kind"]))
        except FuzzFailure as exc:
            elapsed = time.perf_counter() - started
            print("protocol_fuzz: FAIL", file=sys.stderr)
            print(f"invariant: {exc.invariant}", file=sys.stderr)
            if exc.detail:
                print(f"detail: case={eof_case['name']} {exc.detail}", file=sys.stderr)
            print(
                f"repro: python tests/protocol_fuzz.py --binary {binary} --cases {args.cases} --seed {args.seed} --verbose",
                file=sys.stderr,
            )
            print(f"elapsed_s={elapsed:.3f}", file=sys.stderr)
            return 1

    elapsed = time.perf_counter() - started
    categories: dict[str, int] = {}
    for case in cases:
        categories[case["category"]] = categories.get(case["category"], 0) + 1
    print(
        f"protocol_fuzz: PASS (cases={len(cases)}, seed={args.seed}, elapsed_s={elapsed:.3f}, "
        f"binary={binary.name}, categories={len(categories)})"
    )
    if args.verbose:
        print(f"category_counts={json.dumps(categories, sort_keys=True)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())



