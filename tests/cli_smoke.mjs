// End-to-end CLI parity smoke test for zig-anything (Wave 15).
//
// Usage: node tests/cli_smoke.mjs <zig-anything-binary>
//
// Stdlib-only Node ESM test. Covers CLI subcommands analyze, profile, report,
// map, and rules; success/tool-failure/usage envelopes and exit codes 0/1/2;
// help and argv validation; parity of CLI data with MCP structuredContent.data;
// profile cProfile E2E/CLI parity (structural, ignoring timing jitter); usage
// stderr control-character escaping and secret redaction; and legacy
// version/doctor/zig-api behavior.
//
// Covered contract:
// - Success exit 0: stdout is one pretty JSON envelope
//   {schema_version:1, ok:true, data, warnings:[], next:[], artifacts:[]}.
// - Tool failure exit 1: stdout is one pretty JSON error envelope with
//   error {code, message, hint?, retryable:false, details:{}}; no logs on stdout.
// - Argv/usage failure exit 2: stderr non-empty, stdout empty, no ZA_E_* JSON.
// - --help exits 0 to stdout; global help lists all new commands.
// - analyze/profile/report/map/rules flags, repeatables, duplicates, missing
//   values, invalid integers, positional arguments, and help are exercised.
// - Value-taking flags reject a following token that begins with "--" as a
//   missing value (exit 2, stdout empty, no side effects, including no report
//   artifacts for "--out --no-include-evidence"); literal values beginning
//   with "--" work via a "./" prefix (e.g. --out ./--out-ok). The exact form
//   profile --command=ARG accepts workload argv starting with "--" or empty.
// - Usage-error stderr is secret-redacted: synthetic password=/ghp_ tokens in
//   malformed integers or unknown flags never appear raw on stderr or stdout.
// - Usage-error stderr escapes control bytes (<0x20, 0x7f): newline/CR/tab/ESC
//   appear only as visible escapes (\\n, \\r, \\t, \\x1b) on one line, never raw.
// - profile runs a temp Python workload via cProfile, checks envelope/flags/
//   error codes/timeout process kill, structural CLI/MCP parity (timings are
//   intentionally excluded), --command=ARG exact argv, loose Python executable
//   rejection, path/temp redaction in errors, and temp stat/temp workspace
//   cleanup.
// - Temporary workspaces are created under os.tmpdir() and removed on success
//   and failure. No repository files are written. Deterministic Windows+Linux.
//
// Not covered: live builds/replay/gate; protocol fuzzing; mutation suite;
// security redaction matrix (covered by security_tests.py). Tool-failure
// envelope redaction gets one synthetic smoke check during report.

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const scriptDir = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(scriptDir, "..");
const binaryArg = process.argv[2];
if (!binaryArg) {
  console.error("usage: node tests/cli_smoke.mjs <zig-anything-binary>");
  process.exit(2);
}
const binary = path.resolve(process.cwd(), binaryArg);
if (!fs.existsSync(binary)) {
  console.error(`cli smoke: binary not found: ${binary}`);
  process.exit(2);
}

function findZig() {
  const candidates = [
    process.env.ZIG_EXE,
    process.platform === "win32"
      ? "C:\\zig\\zig-x86_64-windows-0.17.1\\zig.exe"
      : null,
    process.platform === "win32"
      ? "C:\\Zig\\zig-x86_64-windows-0.17.1\\zig.exe"
      : null,
    "zig",
  ].filter(Boolean);
  for (const candidate of candidates) {
    if (candidate !== "zig" && !fs.existsSync(candidate)) continue;
    const probe = spawnSync(candidate, ["version"], { encoding: "utf8" });
    if (probe.status === 0) return candidate;
  }
  return null;
}

const zigExe = findZig();
const baseEnv = { ...process.env, PYTHONDONTWRITEBYTECODE: "1" };
if (zigExe) baseEnv.ZIG_EXE = zigExe;
const profilePython =
  process.env.PYTHON || (process.platform === "win32" ? "python" : "python3");

const tempRoots = [];
function makeTemp(prefix) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  tempRoots.push(dir);
  return dir;
}

function cleanupTempRoots() {
  let failed = false;
  for (const dir of tempRoots.slice().reverse()) {
    try {
      fs.rmSync(dir, { recursive: true, force: true, maxRetries: 12, retryDelay: 100 });
    } catch (error) {
      failed = true;
      console.error(`[warn] cleanup failed for ${dir}: ${error.message}`);
    }
    if (fs.existsSync(dir)) {
      failed = true;
      console.error(`[warn] temp directory still exists: ${dir}`);
    }
  }
  return !failed;
}

function runCli(args, options = {}) {
  const result = spawnSync(binary, args, {
    cwd: options.cwd ?? repoRoot,
    env: options.env ?? baseEnv,
    encoding: "utf8",
    timeout: options.timeoutMs ?? 180_000,
    maxBuffer: 64 * 1024 * 1024,
  });
  if (result.error) {
    throw new Error(`CLI spawn failed for ${JSON.stringify(args)}: ${result.error.message}`);
  }
  return {
    args,
    status: result.status,
    signal: result.signal,
    stdout: result.stdout ?? "",
    stderr: result.stderr ?? "",
  };
}

function parseSingleJson(stdout, label) {
  assert.ok(stdout.length > 0, `${label}: stdout is empty`);
  assert.ok(stdout.endsWith("\n"), `${label}: stdout must end with a newline`);
  const trimmed = stdout.trim();
  assert.ok(trimmed.startsWith("{") && trimmed.endsWith("}"), `${label}: stdout is not a single JSON object`);
  let parsed;
  try {
    parsed = JSON.parse(trimmed);
  } catch (error) {
    throw new Error(`${label}: stdout is not valid single JSON (${error.message}): ${trimmed.slice(0, 500)}`);
  }
  assert.ok(parsed && typeof parsed === "object" && !Array.isArray(parsed), `${label}: JSON root must be object`);
  const lines = trimmed.split(/\r?\n/);
  assert.ok(lines.length > 1 && /^\s+/.test(lines[1] ?? ""), `${label}: success/failure envelope must be pretty-printed JSON`);
  return parsed;
}

function assertEmptyEnvelopeArrays(envelope, label) {
  for (const key of ["warnings", "next", "artifacts"]) {
    assert.ok(Array.isArray(envelope[key]), `${label}: envelope.${key} must be an array`);
    assert.deepStrictEqual(envelope[key], [], `${label}: envelope.${key} must be empty`);
  }
}

function expectSuccess(result, label) {
  assert.equal(
    result.status,
    0,
    `${label}: expected exit 0, got ${result.status} signal=${result.signal} stdout=${result.stdout.slice(0, 500)} stderr=${result.stderr.slice(0, 500)}`,
  );
  const envelope = parseSingleJson(result.stdout, label);
  assert.equal(envelope.schema_version, 1, `${label}: schema_version mismatch`);
  assert.equal(envelope.ok, true, `${label}: ok must be true`);
  assert.deepStrictEqual(
    Object.keys(envelope).sort(),
    ["artifacts", "data", "next", "ok", "schema_version", "warnings"],
    `${label}: success envelope keys mismatch`,
  );
  assertEmptyEnvelopeArrays(envelope, label);
  assert.ok(
    envelope.data && typeof envelope.data === "object" && !Array.isArray(envelope.data),
    `${label}: success data must be an object`,
  );
  return envelope;
}

function expectToolFailure(result, code, label) {
  assert.equal(
    result.status,
    1,
    `${label}: expected tool failure exit 1, got ${result.status} signal=${result.signal} stdout=${result.stdout.slice(0, 500)} stderr=${result.stderr.slice(0, 500)}`,
  );
  const envelope = parseSingleJson(result.stdout, label);
  assert.equal(envelope.schema_version, 1, `${label}: schema_version mismatch`);
  assert.equal(envelope.ok, false, `${label}: ok must be false`);
  assert.deepStrictEqual(
    Object.keys(envelope).sort(),
    ["artifacts", "error", "next", "ok", "schema_version", "warnings"],
    `${label}: failure envelope keys mismatch`,
  );
  assertEmptyEnvelopeArrays(envelope, label);
  const error = envelope.error;
  assert.ok(error && typeof error === "object" && !Array.isArray(error), `${label}: missing error object`);
  const allowed = ["code", "details", "hint", "message", "retryable"];
  for (const key of Object.keys(error)) {
    assert.ok(allowed.includes(key), `${label}: unexpected error key '${key}'`);
  }
  assert.equal(error.code, code, `${label}: error code mismatch: ${JSON.stringify(error)}`);
  assert.equal(typeof error.message, "string", `${label}: error.message must be string`);
  assert.ok(error.message.length > 0, `${label}: error.message must be non-empty`);
  assert.equal(error.retryable, false, `${label}: error.retryable must be false`);
  assert.deepStrictEqual(error.details, {}, `${label}: error.details must be empty object`);
  if (Object.prototype.hasOwnProperty.call(error, "hint")) {
    assert.equal(typeof error.hint, "string", `${label}: error.hint must be string when present`);
    assert.ok(error.hint.length > 0, `${label}: error.hint must not be empty when present`);
  }
  assert.ok(!result.stdout.includes('"schema_version": 1,\n  "ok": true'), `${label}: unexpected success JSON on failure`);
  return envelope;
}

function expectUsageError(result, label) {
  assert.equal(
    result.status,
    2,
    `${label}: expected usage exit 2, got ${result.status} stdout=${result.stdout.slice(0, 500)} stderr=${result.stderr.slice(0, 500)}`,
  );
  assert.equal(result.stdout, "", `${label}: usage error must write nothing to stdout`);
  assert.ok(result.stderr.trim().length > 0, `${label}: usage error must write a diagnostic to stderr`);
  assert.ok(!result.stderr.includes('"schema_version"'), `${label}: usage error must not be JSON envelope`);
  assert.ok(!/"ok"\s*:/.test(result.stderr), `${label}: usage error must not contain envelope ok field`);
}

function expectEscapedUsageError(result, label, expectedEscapes = [], forbiddenRaw = []) {
  expectUsageError(result, label);
  assert.ok(result.stderr.endsWith("\n"), `${label}: stderr must end with one newline`);
  const body = result.stderr.endsWith("\n") ? result.stderr.slice(0, -1) : result.stderr;
  assert.ok(!body.includes("\n") && !body.includes("\r"), `${label}: stderr must be exactly one line: ${JSON.stringify(result.stderr)}`);
  assert.ok(!/[\x00-\x1f\x7f]/.test(body), `${label}: stderr contains raw control/ESC byte: ${JSON.stringify(result.stderr)}`);
  for (const escaped of expectedEscapes) {
    assert.ok(body.includes(escaped), `${label}: stderr missing visible escape ${JSON.stringify(escaped)}: ${JSON.stringify(body)}`);
  }
  for (const raw of forbiddenRaw) {
    assert.ok(!body.includes(raw) && !result.stdout.includes(raw), `${label}: stderr/stdout leaked raw token ${JSON.stringify(raw)}`);
  }
  return body;
}

function sleepMs(ms) {
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
}

function expectHelp(result, command, requiredTokens, label) {
  assert.equal(
    result.status,
    0,
    `${label}: --help expected exit 0, got ${result.status} stdout=${result.stdout.slice(0, 300)} stderr=${result.stderr.slice(0, 300)}`,
  );
  assert.ok(result.stdout.trim().length > 0, `${label}: help stdout must be non-empty`);
  assert.ok(result.stdout.includes(command), `${label}: help stdout must include command '${command}'`);
  for (const token of requiredTokens) {
    assert.ok(result.stdout.includes(token), `${label}: help stdout missing '${token}': ${result.stdout.slice(0, 500)}`);
  }
}

function mcpCall(name, args, label) {
  const payload =
    [
      JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: "initialize",
        params: {
          protocolVersion: "2025-06-18",
          capabilities: {},
          clientInfo: { name: "cli-smoke", version: "1" },
        },
      }),
      JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" }),
      JSON.stringify({
        jsonrpc: "2.0",
        id: 2,
        method: "tools/call",
        params: { name, arguments: args },
      }),
    ].join("\n") + "\n";
  const result = spawnSync(binary, ["mcp"], {
    cwd: repoRoot,
    env: baseEnv,
    input: payload,
    encoding: "utf8",
    timeout: 180_000,
    maxBuffer: 64 * 1024 * 1024,
  });
  if (result.error) {
    throw new Error(`${label}: MCP spawn failed: ${result.error.message}`);
  }
  assert.equal(result.status, 0, `${label}: MCP server exit=${result.status} stderr=${(result.stderr ?? "").slice(0, 500)}`);
  const messages = (result.stdout ?? "")
    .split(/\r?\n/)
    .filter((line) => line.trim().length > 0)
    .map((line) => {
      try {
        return JSON.parse(line);
      } catch (error) {
        throw new Error(`${label}: MCP non-JSON line '${line.slice(0, 200)}': ${error.message}`);
      }
    });
  const init = messages.find((message) => message.id === 1);
  assert.ok(init?.result?.protocolVersion === "2025-06-18", `${label}: MCP initialize failed: ${JSON.stringify(init)}`);
  const response = messages.find((message) => message.id === 2);
  assert.ok(response && typeof response === "object", `${label}: MCP tools/call response missing`);
  assert.ok(!("error" in response), `${label}: MCP protocol error: ${JSON.stringify(response)}`);
  const resultObj = response.result;
  assert.ok(resultObj && typeof resultObj === "object", `${label}: MCP result missing`);
  const envelope = resultObj.structuredContent;
  assert.ok(envelope && typeof envelope === "object", `${label}: MCP structuredContent missing`);
  assert.equal(envelope.schema_version, 1, `${label}: MCP envelope schema_version mismatch`);
  assert.equal(typeof envelope.ok, "boolean", `${label}: MCP envelope ok missing`);
  assert.equal(resultObj.isError, !envelope.ok, `${label}: MCP isError must mirror envelope.ok`);
  if (envelope.ok) {
    assert.deepStrictEqual(
      Object.keys(envelope).sort(),
      ["artifacts", "data", "next", "ok", "schema_version", "warnings"],
      `${label}: MCP success envelope keys mismatch`,
    );
  } else {
    assert.deepStrictEqual(
      Object.keys(envelope).sort(),
      ["artifacts", "error", "next", "ok", "schema_version", "warnings"],
      `${label}: MCP failure envelope keys mismatch`,
    );
  }
  assertEmptyEnvelopeArrays(envelope, label);
  return {
    envelope,
    isError: resultObj.isError,
    data: envelope.data,
    error: envelope.error,
  };
}

function copyRepoFile(root, rel) {
  const source = path.join(repoRoot, ...rel.split("/"));
  const target = path.join(root, ...rel.split("/"));
  fs.mkdirSync(path.dirname(target), { recursive: true });
  fs.copyFileSync(source, target);
}

function copyRepoDir(root, rel) {
  const source = path.join(repoRoot, ...rel.split("/"));
  const target = path.join(root, ...rel.split("/"));
  fs.mkdirSync(path.dirname(target), { recursive: true });
  fs.cpSync(source, target, {
    recursive: true,
    filter: (entry) => {
      const base = path.basename(entry);
      return base !== "__pycache__" && base !== ".zig-cache" && base !== "zig-out";
    },
  });
}

function populateFixtureWorkspace(root) {
  for (const rel of ["fixtures/slugify/python", "fixtures/echo/python"]) {
    copyRepoDir(root, rel);
  }
  for (const rel of [
    "fixtures/slugify/cases/cases.jsonl",
    "fixtures/slugify/cases/cases.recorded.jsonl",
    "fixtures/slugify/evidence/gate.json",
    "fixtures/echo/cases/cases.jsonl",
    "fixtures/echo/cases/cases.recorded.jsonl",
    "fixtures/echo/cases/cases.echo-bool.recorded.jsonl",
    "fixtures/echo/cases/cases.echo-float.recorded.jsonl",
    "fixtures/echo/evidence/gate.json",
    "fixtures/echo/evidence/gate.echo-bool.json",
    "fixtures/echo/evidence/gate.echo-float.json",
  ]) {
    copyRepoFile(root, rel);
  }
  const slugifyPort = process.platform === "win32" ? "slugify-port.exe" : "slugify-port";
  const echoPort = process.platform === "win32" ? "echo-port.exe" : "echo-port";
  for (const [rel, bytes] of [
    [`fixtures/slugify/zig/zig-out/bin/${slugifyPort}`, "placeholder slugify port\n"],
    [`fixtures/echo/zig/zig-out/bin/${echoPort}`, "placeholder echo port\n"],
  ]) {
    const target = path.join(root, ...rel.split("/"));
    fs.mkdirSync(path.dirname(target), { recursive: true });
    fs.writeFileSync(target, bytes);
  }
}

function populateProfileWorkspace(root, failSecret) {
  fs.mkdirSync(root, { recursive: true });
  fs.writeFileSync(
    path.join(root, "sample.py"),
    [
      "def helper(n):",
      "    total = 0",
      "    for i in range(n):",
      "        total += i * i",
      "    return total",
      "",
      "def compute(n):",
      "    total = 0",
      "    for i in range(n):",
      "        total += helper(40)",
      "    return total",
      "",
    ].join("\n"),
  );
  fs.writeFileSync(
    path.join(root, "test_extra.py"),
    [
      "def exercise(n):",
      "    total = 0",
      "    for i in range(n):",
      "        total += i",
      "    return total",
      "",
    ].join("\n"),
  );
  fs.writeFileSync(
    path.join(root, "bench.py"),
    [
      "import json",
      "import sys",
      "import sample",
      "import test_extra",
      "",
      "def main():",
      "    iterations = int(sys.argv[1]) if len(sys.argv) > 1 else 250",
      "    total = 0",
      "    for _ in range(iterations):",
      "        total += sample.compute(20)",
      "        total += test_extra.exercise(5)",
      "    json.dumps({\"total\": total})",
      "",
      "if __name__ == \"__main__\":",
      "    main()",
      "",
    ].join("\n"),
  );
  fs.writeFileSync(
    path.join(root, "modbench.py"),
    [
      "import sample",
      "",
      "for _ in range(120):",
      "    sample.compute(10)",
      "",
    ].join("\n"),
  );
  fs.writeFileSync(
    path.join(root, "args_workload.py"),
    [
      "import sys",
      "import sample",
      "",
      "def main():",
      "    total = 0",
      "    for _ in range(20):",
      "        total += sample.compute(5)",
      "    return total",
      "",
      "if __name__ == \"__main__\":",
      "    main()",
      "",
    ].join("\n"),
  );
  fs.writeFileSync(
    path.join(root, "redact_stats_workload.py"),
    [
      "import sys",
      "",
      "def main():",
      "    for index in (1, 2):",
      "        if len(sys.orig_argv) > index:",
      "            sys.stderr.write(sys.orig_argv[index] + \"\\n\")",
      "    sys.stderr.write(sys.argv[0] + \"\\n\")",
      "    sys.exit(3)",
      "",
      "if __name__ == \"__main__\":",
      "    main()",
      "",
    ].join("\n"),
  );
  fs.writeFileSync(
    path.join(root, "fail_workload.py"),
    [
      "import sys",
      `sys.stderr.write(${JSON.stringify(`${failSecret}\n`)})`,
      "sys.exit(3)",
      "",
    ].join("\n"),
  );
  fs.writeFileSync(
    path.join(root, "timeout_workload.py"),
    [
      "import os",
      "import subprocess",
      "import sys",
      "import time",
      "",
      "child = subprocess.Popen([sys.executable, \"-c\", \"import time; time.sleep(30)\"])",
      "with open(\"profile-timeout.pid\", \"w\", encoding=\"utf-8\") as handle:",
      "    handle.write(f\"{os.getpid()} {child.pid}\")",
      "time.sleep(30)",
      "",
    ].join("\n"),
  );
}

function profileStructural(data) {
  // Timing values and the exact non-portable stdlib/runpy rows in the top-100
  // cutoff can jitter between runs; compare the stable portable repo rows,
  // pick, workload, and signals structurally instead of raw milliseconds.
  return {
    lang: data.lang,
    workload: data.workload,
    signals: data.signals,
    pickFunction: data.pick?.function ?? null,
    batch:
      data.pick && Object.prototype.hasOwnProperty.call(data.pick, "batch")
        ? data.pick.batch
        : "<missing>",
    hot: (data.hot ?? [])
      .filter((row) => row.portable === true)
      .map((row) => ({
        function: row.function,
        file: row.file,
        line: row.line,
        calls: row.calls,
        callers: row.callers,
        advice: row.advice,
        portable: row.portable,
      }))
      .sort((left, right) =>
        `${left.function}\n${left.file}\n${left.line}`.localeCompare(
          `${right.function}\n${right.file}\n${right.line}`,
        ),
      ),
  };
}

function processIsAlive(pid) {
  try {
    if (process.platform === "win32") {
      const output = spawnSync(
        "powershell",
        [
          "-NoProfile",
          "-Command",
          `(Get-Process -Id ${pid} -ErrorAction SilentlyContinue | Measure-Object).Count`,
        ],
        { encoding: "utf8" },
      );
      return output.status === 0 && Number(output.stdout.trim()) > 0;
    }
    process.kill(pid, 0);
    try {
      const stat = fs.readFileSync(`/proc/${pid}/stat`, "utf8");
      const closeParen = stat.lastIndexOf(")");
      const state = closeParen >= 0 ? stat.slice(closeParen + 2, closeParen + 3) : "";
      if (state === "Z" || state === "X" || state === "x") return false;
    } catch {
      // /proc is Linux-specific; process.kill(pid, 0) remains the fallback.
    }
    return true;
  } catch {
    return false;
  }
}

function assertCliMatchesMcp(label, toolName, mcpArgs, cliEnvelope) {
  const mcp = mcpCall(toolName, mcpArgs, `${label} (MCP)`);
  assert.equal(mcp.isError, false, `${label}: MCP expected success, got ${JSON.stringify(mcp.error)}`);
  assert.deepStrictEqual(
    cliEnvelope.data,
    mcp.data,
    `${label}: CLI data must deep-equal MCP data`,
  );
  return mcp.data;
}

function readReportArtifacts(root, outRel) {
  const outDir = path.join(root, ...outRel.split("/"));
  const files = {
    report: path.join(outDir, "REPORT.md"),
    card: path.join(outDir, "card.svg"),
    evidence: path.join(outDir, "EVIDENCE.json"),
  };
  return { outDir, files };
}

function checkAnalyze() {
  const rootRel = "fixtures/slugify";
  const rootAbs = path.join(repoRoot, "fixtures", "slugify");
  const base = expectSuccess(runCli(["analyze", "--root", rootRel]), "analyze base");
  const baseData = base.data;
  assert.ok(Array.isArray(baseData.units), "analyze base: data.units array missing");
  const slugifyUnit = baseData.units.find((unit) => unit.id === "slugify");
  assert.ok(slugifyUnit, `analyze base: slugify unit missing: ${JSON.stringify(baseData.units)}`);
  assert.ok(
    Array.isArray(baseData.start_here) && baseData.start_here.includes("slugify"),
    `analyze base: start_here missing slugify: ${JSON.stringify(baseData.start_here)}`,
  );
  assertCliMatchesMcp("analyze base", "analyze", { root: rootRel }, base);
  assert.ok(baseData.units.length > 1, "analyze base: fixture root should have >1 unit");

  const abs = expectSuccess(runCli(["analyze", "--root", rootAbs]), "analyze absolute root");
  assert.ok(
    abs.data.units.some((unit) => unit.id === "slugify"),
    "analyze absolute root: units missing slugify",
  );
  assertCliMatchesMcp("analyze absolute root", "analyze", { root: rootAbs }, abs);

  const py = expectSuccess(runCli(["analyze", "--root", rootRel, "--lang", "python"]), "analyze --lang python");
  assertCliMatchesMcp("analyze --lang python", "analyze", { root: rootRel, lang: "python" }, py);

  const globs = expectSuccess(
    runCli([
      "analyze",
      "--root",
      rootRel,
      "--unit-glob",
      "*.py",
      "--unit-glob",
      "python/*.py",
    ]),
    "analyze repeatable --unit-glob",
  );
  assertCliMatchesMcp(
    "analyze --unit-glob",
    "analyze",
    { root: rootRel, unit_globs: ["*.py", "python/*.py"] },
    globs,
  );
  assert.ok(
    globs.data.units.some((unit) => unit.id === "diff") &&
      globs.data.units.some((unit) => unit.id === "slugify"),
    `analyze --unit-glob did not apply both globs: ${JSON.stringify(globs.data.units.map((u) => u.id))}`,
  );

  const max = expectSuccess(runCli(["analyze", "--root", rootRel, "--max-units", "1"]), "analyze --max-units 1");
  assert.equal(max.data.units.length, 1, "analyze --max-units 1 must return exactly one unit");
  assert.ok(
    Array.isArray(max.data.warnings) && max.data.warnings.some((warning) => warning?.code === "truncated"),
    `analyze --max-units 1 missing truncated warning: ${JSON.stringify(max.data.warnings)}`,
  );
  assertCliMatchesMcp("analyze --max-units 1", "analyze", { root: rootRel, max_units: 1 }, max);

  const noTests = expectSuccess(
    runCli(["analyze", "--root", rootRel, "--no-include-tests"]),
    "analyze --no-include-tests",
  );
  const noTestsUnit = noTests.data.units.find((unit) => unit.id === "slugify");
  assert.ok(
    noTestsUnit && !Object.prototype.hasOwnProperty.call(noTestsUnit, "tests"),
    `analyze --no-include-tests should omit the tests key entirely: ${JSON.stringify(noTestsUnit)}`,
  );
  assertCliMatchesMcp(
    "analyze --no-include-tests",
    "analyze",
    { root: rootRel, include_tests: false },
    noTests,
  );

  const whole = expectSuccess(
    runCli(["analyze", "--root", rootRel, "--whole-app"]),
    "analyze --whole-app",
  );
  assert.ok(
    Array.isArray(whole.data.warnings) &&
      whole.data.warnings.some((warning) => warning?.code === "whole_app_unsupported"),
    `analyze --whole-app missing warning: ${JSON.stringify(whole.data.warnings)}`,
  );
  assertCliMatchesMcp("analyze --whole-app", "analyze", { root: rootRel, whole_app: true }, whole);

  expectUsageError(runCli(["analyze"]), "analyze missing --root");
  const outside = expectToolFailure(runCli(["analyze", "--root", ".."]), "ZA_E_USAGE", "analyze root escape");
  assert.ok(outside.error.message.length > 0, "analyze root escape error.message missing");
  const outsideTemp = makeTemp("za-cli-analyze-outside-");
  const outsideAbs = expectToolFailure(
    runCli(["analyze", "--root", outsideTemp]),
    "ZA_E_USAGE",
    "analyze absolute outside root",
  );
  assert.ok(outsideAbs.error.message.length > 0, "analyze outside root error.message missing");
  expectUsageError(
    runCli(["analyze", "--root", rootRel, "--max-units", "abc"]),
    "analyze invalid integer --max-units abc",
  );
  expectToolFailure(
    runCli(["analyze", "--root", rootRel, "--max-units", "0"]),
    "ZA_E_USAGE",
    "analyze --max-units 0",
  );
}

function checkReport() {
  const reportCli = makeTemp("za-cli-report-cli-");
  const reportMcp = makeTemp("za-cli-report-mcp-");
  populateFixtureWorkspace(reportCli);
  populateFixtureWorkspace(reportMcp);

  const base = expectSuccess(
    runCli(["report", "--root", reportCli, "--unit", "slugify", "--out", "out/report"]),
    "report base",
  );
  const data = base.data;
  assert.equal(data.unit, "slugify", "report base: data.unit mismatch");
  assert.equal(data.report, "out/report/REPORT.md", "report base: data.report mismatch");
  assert.equal(data.card, "out/report/card.svg", "report base: data.card mismatch");
  assert.equal(data.evidence, "out/report/EVIDENCE.json", "report base: data.evidence mismatch");
  assert.equal(data.proof_level, "L5", `report base: proof_level mismatch: ${data.proof_level}`);
  assert.deepStrictEqual(data.cases, { passed: 21, total: 21 }, "report base: cases mismatch");
  assert.deepStrictEqual(data.fuzz, { generated: 0, mismatches: 0 }, "report base: fuzz mismatch");
  assert.equal(data.bench?.verdict, "not_run", "report base: bench verdict mismatch");
  assert.equal(data.bench?.per_call, null, "report base: bench per_call mismatch");
  assert.equal(data.bench?.batch, null, "report base: bench batch mismatch");
  assert.ok(data.binary?.bytes > 0, "report base: binary bytes must be >0");
  assert.equal(data.binary?.static, false, "report base: binary static must be false");
  assertCliMatchesMcp("report base", "report", { root: reportMcp, unit: "slugify", out: "out/report" }, base);

  const cliArtifacts = readReportArtifacts(reportCli, "out/report");
  const mcpArtifacts = readReportArtifacts(reportMcp, "out/report");
  for (const name of ["report", "card", "evidence"]) {
    assert.ok(fs.existsSync(cliArtifacts.files[name]), `report base: CLI artifact missing: ${name}`);
    assert.ok(fs.existsSync(mcpArtifacts.files[name]), `report base: MCP artifact missing: ${name}`);
    assert.ok(
      fs.readFileSync(cliArtifacts.files[name]).equals(fs.readFileSync(mcpArtifacts.files[name])),
      `report base: CLI/MCP artifact bytes differ for ${name}`,
    );
  }
  assert.deepStrictEqual(
    fs.readdirSync(cliArtifacts.outDir).sort(),
    ["EVIDENCE.json", "REPORT.md", "card.svg"],
    "report base: unexpected CLI output files",
  );
  for (const name of ["REPORT.md.bak", "card.svg.bak", "EVIDENCE.json.bak"]) {
    assert.ok(!fs.existsSync(path.join(cliArtifacts.outDir, name)), `report base: unexpected backup ${name}`);
  }
  const reportText = fs.readFileSync(cliArtifacts.files.report, "utf8");
  assert.ok(reportText.includes("# Report: slugify"), "report base: REPORT.md title missing");
  assert.ok(reportText.includes("Proof level: **L5**"), "report base: REPORT.md proof level missing");
  assert.ok(reportText.includes("Cases: 21/21 passed"), "report base: REPORT.md cases line missing");
  assert.ok(reportText.includes("## Limitations"), "report base: REPORT.md limitations missing");
  for (const rootAbs of [reportCli, reportMcp]) {
    assert.ok(!reportText.includes(rootAbs), "report base: REPORT.md leaked absolute workspace path");
  }
  const cardText = fs.readFileSync(cliArtifacts.files.card, "utf8");
  assert.ok(cardText.startsWith("<svg"), "report base: card.svg must start with <svg");
  assert.ok(cardText.trimEnd().endsWith("</svg>"), "report base: card.svg must end with </svg>");
  assert.ok(cardText.includes("Proof L5") && cardText.includes("slugify"), "report base: card.svg content mismatch");
  const bundle = JSON.parse(fs.readFileSync(cliArtifacts.files.evidence, "utf8"));
  assert.equal(bundle.v, 1, "report base: EVIDENCE.json v mismatch");
  assert.equal(bundle.tool, "report", "report base: EVIDENCE.json tool mismatch");
  assert.equal(bundle.unit, "slugify", "report base: EVIDENCE.json unit mismatch");
  assert.equal(bundle.proof_level, "L5", "report base: EVIDENCE.json proof_level mismatch");
  assert.equal(bundle.stale, false, "report base: EVIDENCE.json stale mismatch");
  assert.deepStrictEqual(bundle.cases, { passed: 21, total: 21 }, "report base: EVIDENCE.json cases mismatch");
  assert.equal(bundle.gate?.passed, true, "report base: EVIDENCE.json gate.passed mismatch");

  const artifactBytes = Object.fromEntries(
    ["report", "card", "evidence"].map((name) => [name, fs.readFileSync(cliArtifacts.files[name])]),
  );
  const rerun = expectSuccess(
    runCli([
      "report",
      "--root",
      reportCli,
      "--unit",
      "slugify",
      "--out",
      "out/report",
      "--include-evidence",
    ]),
    "report deterministic explicit --include-evidence",
  );
  assert.deepStrictEqual(rerun.data, data, "report rerun data must match first run");
  for (const name of ["report", "card", "evidence"]) {
    assert.ok(
      fs.readFileSync(cliArtifacts.files[name]).equals(artifactBytes[name]),
      `report rerun artifact bytes changed for ${name}`,
    );
  }

  const noEvidence = expectSuccess(
    runCli([
      "report",
      "--root",
      reportCli,
      "--unit",
      "slugify",
      "--out",
      "out/noev",
      "--no-include-evidence",
      "--min-ms",
      "0",
    ]),
    "report --no-include-evidence --min-ms 0",
  );
  assert.equal(noEvidence.data.evidence, null, "report no-evidence: data.evidence must be null");
  assertCliMatchesMcp(
    "report --no-include-evidence",
    "report",
    { root: reportMcp, unit: "slugify", out: "out/noev", include_evidence: false, min_ms: 0 },
    noEvidence,
  );
  const noevDir = path.join(reportCli, "out", "noev");
  assert.ok(fs.existsSync(path.join(noevDir, "REPORT.md")), "report no-evidence: REPORT.md missing");
  assert.ok(fs.existsSync(path.join(noevDir, "card.svg")), "report no-evidence: card.svg missing");
  assert.ok(!fs.existsSync(path.join(noevDir, "EVIDENCE.json")), "report no-evidence: EVIDENCE.json should be omitted");
  assert.deepStrictEqual(
    fs.readdirSync(noevDir).sort(),
    ["REPORT.md", "card.svg"],
    "report no-evidence: unexpected output files",
  );

  expectUsageError(runCli(["report", "--root", reportCli]), "report missing --unit");
  expectUsageError(runCli(["report", "--unit", "slugify"]), "report missing --root");
  const escapeOut = path.join("..", `${path.basename(reportCli)}-escape`);
  const escapeOutAbs = path.resolve(reportCli, escapeOut);
  assert.ok(!fs.existsSync(escapeOutAbs), "report escape path unexpectedly exists before test");
  expectToolFailure(
    runCli(["report", "--root", reportCli, "--unit", "slugify", "--out", escapeOut]),
    "ZA_E_USAGE",
    "report out outside root",
  );
  assert.ok(!fs.existsSync(escapeOutAbs), "report created an output path outside workspace root");

  const syntheticUnit = ["password", "CLI_SMOKE_SYNTHETIC_1234"].join("=");
  const redacted = expectToolFailure(
    runCli(["report", "--root", reportCli, "--unit", syntheticUnit]),
    "ZA_E_NOT_FOUND",
    "report tool failure envelope redaction",
  );
  assert.ok(
    !JSON.stringify(redacted).includes("CLI_SMOKE_SYNTHETIC_1234"),
    `report failure envelope leaked synthetic secret: ${JSON.stringify(redacted.error)}`,
  );
  assert.ok(
    String(redacted.error.message).includes("[REDACTED:credential]"),
    `report failure envelope missing redaction placeholder: ${JSON.stringify(redacted.error)}`,
  );
}

function snapshotTree(root) {
  const entries = [];
  const walk = (dir, prefix) => {
    for (const name of fs.readdirSync(dir).sort()) {
      const full = path.join(dir, name);
      const rel = prefix ? `${prefix}/${name}` : name;
      const stat = fs.lstatSync(full);
      if (stat.isDirectory()) {
        entries.push(`${rel}/`);
        walk(full, rel);
      } else {
        entries.push(`${rel}:${stat.size}`);
      }
    }
  };
  if (fs.existsSync(root)) walk(root, "");
  return entries;
}

function checkMap() {
  const repoMapPath = path.join(repoRoot, "zig", "PORT_MAP.md");
  assert.ok(!fs.existsSync(repoMapPath), "map repo read-only: PORT_MAP.md unexpectedly exists before test");
  const repoMap = expectSuccess(runCli(["map", "--root", "."]), "map repo read-only");
  assert.ok(Array.isArray(repoMap.data.units), "map repo read-only: data.units array missing");
  assert.equal(repoMap.data.units.length, 4, `map repo read-only: expected 4 units, got ${repoMap.data.units?.length}`);
  const repoIds = repoMap.data.units.map((unit) => unit.id).sort();
  assert.deepStrictEqual(
    repoIds,
    ["echo", "echo-bool", "echo-float", "slugify"],
    `map repo read-only: unit ids mismatch: ${JSON.stringify(repoIds)}`,
  );
  for (const unit of repoMap.data.units) {
    assert.equal(typeof unit.status, "string", `map repo read-only: unit ${unit.id} status missing`);
    assert.equal(typeof unit.stale, "boolean", `map repo read-only: unit ${unit.id} stale missing`);
  }
  assertCliMatchesMcp("map repo read-only", "map", { root: "." }, repoMap);
  assert.ok(!fs.existsSync(repoMapPath), "map repo read-only created zig/PORT_MAP.md in repository");

  const mapCli = makeTemp("za-cli-map-cli-");
  const mapMcp = makeTemp("za-cli-map-mcp-");
  populateFixtureWorkspace(mapCli);
  populateFixtureWorkspace(mapMcp);
  const beforeRead = snapshotTree(mapCli);
  const readClean = expectSuccess(runCli(["map", "--root", mapCli]), "map temp read-only");
  assert.deepStrictEqual(snapshotTree(mapCli), beforeRead, "map temp read-only modified workspace");
  assert.equal(readClean.data.units.length, 4, "map temp read-only: expected 4 units");
  assert.equal(readClean.data.app?.pure_zig, true, "map temp read-only: pure_zig should be true");
  assert.deepStrictEqual(readClean.data.changed_upstream, [], "map temp read-only: changed_upstream should be empty");
  assertCliMatchesMcp("map temp read-only", "map", { root: mapMcp }, readClean);

  const mapCliPath = path.join(mapCli, "zig", "PORT_MAP.md");
  const mapCliBackup = `${mapCliPath}.bak`;
  assert.ok(!fs.existsSync(mapCliPath), "map temp: PORT_MAP.md exists before write");
  const written = expectSuccess(runCli(["map", "--root", mapCli, "--write"]), "map temp --write");
  assert.deepStrictEqual(written.data, readClean.data, "map write data should match read-only data");
  assertCliMatchesMcp("map temp write", "map", { root: mapMcp, write: true }, written);
  assert.ok(fs.existsSync(mapCliPath), "map --write did not create zig/PORT_MAP.md");
  assert.ok(!fs.existsSync(mapCliBackup), "first map --write must not create PORT_MAP.md.bak");
  const markdown = fs.readFileSync(mapCliPath, "utf8");
  assert.ok(markdown.startsWith("# Port map\n"), "map PORT_MAP.md header mismatch");
  assert.ok(
    markdown.includes("| Unit | Source | Port | Status | Proof | Cases | Gate | Stale | Fallback |"),
    "map PORT_MAP.md table header missing",
  );
  for (const id of ["slugify", "echo", "echo-bool", "echo-float"]) {
    assert.ok(markdown.includes(`| ${id} |`), `map PORT_MAP.md missing unit ${id}`);
  }
  const mcpMarkdownPath = path.join(mapMcp, "zig", "PORT_MAP.md");
  assert.ok(fs.existsSync(mcpMarkdownPath), "map MCP write did not create PORT_MAP.md");
  assert.equal(
    markdown,
    fs.readFileSync(mcpMarkdownPath, "utf8"),
    "map CLI/MCP PORT_MAP.md bytes differ",
  );

  const writtenAgain = expectSuccess(
    runCli(["map", "--root", mapCli, "--write"]),
    "map temp --write repeat",
  );
  assert.deepStrictEqual(writtenAgain.data, written.data, "map repeat write data changed");
  assert.equal(fs.readFileSync(mapCliPath, "utf8"), markdown, "map repeat write markdown changed");
  assert.ok(fs.existsSync(mapCliBackup), "map repeat --write did not create PORT_MAP.md.bak");
  assert.equal(fs.readFileSync(mapCliBackup, "utf8"), markdown, "PORT_MAP.md.bak content mismatch");

  const checkClean = expectSuccess(runCli(["map", "--root", mapCli, "--check"]), "map --check clean");
  assert.deepStrictEqual(checkClean.data.changed_upstream, [], "map --check clean: changed_upstream not empty");

  const mapStale = makeTemp("za-cli-map-stale-");
  populateFixtureWorkspace(mapStale);
  fs.appendFileSync(
    path.join(mapStale, "fixtures", "slugify", "python", "slugify.py"),
    "\n# cli smoke stale probe\n",
  );
  const staleRead = expectSuccess(runCli(["map", "--root", mapStale]), "map stale read");
  assert.ok(
    Array.isArray(staleRead.data.changed_upstream) &&
      staleRead.data.changed_upstream.includes("slugify"),
    `map stale read changed_upstream mismatch: ${JSON.stringify(staleRead.data.changed_upstream)}`,
  );
  const staleUnit = staleRead.data.units.find((unit) => unit.id === "slugify");
  assert.equal(staleUnit?.stale, true, "map stale: slugify unit should be stale");
  assert.equal(staleUnit?.proof_level, "L0", "map stale: slugify proof_level should be L0");
  assertCliMatchesMcp("map stale read", "map", { root: mapStale }, staleRead);
  const staleCheck = expectToolFailure(
    runCli(["map", "--root", mapStale, "--check"]),
    "ZA_E_STALE",
    "map --check stale",
  );
  assert.ok(
    String(staleCheck.error.message).includes("map check failed"),
    `map --check stale message mismatch: ${JSON.stringify(staleCheck.error)}`,
  );
  assert.equal(typeof staleCheck.error.hint, "string", "map --check stale hint missing");

  expectToolFailure(
    runCli(["map", "--root", ""]),
    "ZA_E_USAGE",
    "map empty root",
  );
  const escapeRoot = makeTemp("za-cli-map-escape-root-");
  const escapeOutside = makeTemp("za-cli-map-escape-outside-");
  const escapeLink = path.join(escapeRoot, "zig");
  fs.symlinkSync(
    escapeOutside,
    escapeLink,
    process.platform === "win32" ? "junction" : "dir",
  );
  expectToolFailure(
    runCli(["map", "--root", escapeRoot, "--write"]),
    "ZA_E_USAGE",
    "map root symlink escape --write",
  );
  assert.ok(
    !fs.existsSync(path.join(escapeOutside, "PORT_MAP.md")),
    "map --write escaped symlink root and created PORT_MAP.md outside workspace",
  );
}

function readTextFile(pathname) {
  return fs.readFileSync(pathname, "utf8").replaceAll("\r\n", "\n");
}

function checkRules() {
  const rulesCli = makeTemp("za-cli-rules-cli-");
  const rulesMcp = makeTemp("za-cli-rules-mcp-");
  const cliPath = path.join(rulesCli, "zig", "RULES.md");
  const cliBackup = `${cliPath}.bak`;
  const mcpPath = path.join(rulesMcp, "zig", "RULES.md");

  const empty = expectSuccess(runCli(["rules", "--root", rulesCli]), "rules empty read");
  assert.deepStrictEqual(empty.data, {
    rules: [],
    path: "zig/RULES.md",
    added: 0,
    skipped_duplicates: 0,
  }, "rules empty read data mismatch");
  assert.ok(!fs.existsSync(cliPath), "rules read on empty workspace must not create RULES.md");
  assertCliMatchesMcp("rules empty read", "rules", { root: rulesMcp }, empty);
  assert.ok(!fs.existsSync(mcpPath), "MCP rules read on empty workspace must not create RULES.md");

  const first = expectSuccess(
    runCli(["rules", "--root", rulesCli, "--add", "Rule one", "--add", "Rule two"]),
    "rules add two",
  );
  assert.deepStrictEqual(first.data, {
    rules: ["Rule one", "Rule two"],
    path: "zig/RULES.md",
    added: 2,
    skipped_duplicates: 0,
  }, "rules add two data mismatch");
  assertCliMatchesMcp(
    "rules add two",
    "rules",
    { root: rulesMcp, add: ["Rule one", "Rule two"] },
    first,
  );
  const contentTwo = readTextFile(cliPath);
  assert.ok(contentTwo.startsWith("# Project rules\n"), "rules file header mismatch");
  assert.ok(contentTwo.includes("- Rule one\n") && contentTwo.includes("- Rule two\n"), "rules bullets missing");
  assert.ok(!fs.existsSync(cliBackup), "first rules write must not create RULES.md.bak");

  const duplicate = expectSuccess(
    runCli(["rules", "--root", rulesCli, "--add", "Rule two"]),
    "rules duplicate only",
  );
  assert.deepStrictEqual(duplicate.data, {
    rules: ["Rule one", "Rule two"],
    path: "zig/RULES.md",
    added: 0,
    skipped_duplicates: 1,
  }, "rules duplicate data mismatch");
  assert.equal(readTextFile(cliPath), contentTwo, "duplicate-only rules add changed RULES.md");
  assert.ok(!fs.existsSync(cliBackup), "duplicate-only rules add must not create backup");
  assertCliMatchesMcp(
    "rules duplicate only",
    "rules",
    { root: rulesMcp, add: ["Rule two"] },
    duplicate,
  );

  const append = expectSuccess(
    runCli(["rules", "--root", rulesCli, "--add", "Rule two", "--add", "Rule three"]),
    "rules append with duplicate",
  );
  assert.deepStrictEqual(append.data, {
    rules: ["Rule one", "Rule two", "Rule three"],
    path: "zig/RULES.md",
    added: 1,
    skipped_duplicates: 1,
  }, "rules append data mismatch");
  assertCliMatchesMcp(
    "rules append with duplicate",
    "rules",
    { root: rulesMcp, add: ["Rule two", "Rule three"] },
    append,
  );
  assert.ok(fs.existsSync(cliBackup), "rules rewrite did not create RULES.md.bak");
  assert.equal(readTextFile(cliBackup), contentTwo, "RULES.md.bak must contain pre-overwrite content");
  const contentThree = readTextFile(cliPath);
  assert.ok(contentThree.includes("- Rule three\n"), "rules appended bullet missing");
  assert.equal(contentThree, readTextFile(mcpPath), "CLI/MCP RULES.md bytes differ");

  const beforeRejectFile = fs.readFileSync(cliPath);
  const beforeRejectBackup = fs.readFileSync(cliBackup);
  for (const [label, badRule] of [
    ["rules newline", "bad\nline"],
    ["rules carriage return", "bad\rline"],
  ]) {
    expectToolFailure(
      runCli(["rules", "--root", rulesCli, "--add", badRule]),
      "ZA_E_USAGE",
      label,
    );
  }
  assert.ok(fs.readFileSync(cliPath).equals(beforeRejectFile), "rejected newline rule changed RULES.md");
  assert.ok(fs.readFileSync(cliBackup).equals(beforeRejectBackup), "rejected newline rule changed RULES.md.bak");

  expectUsageError(runCli(["rules"]), "rules missing --root");
  expectUsageError(runCli(["rules", "--add", "Rule x"]), "rules --add missing --root");
  expectToolFailure(
    runCli(["rules", "--root", path.join(rulesCli, "missing-root")]),
    "ZA_E_NOT_FOUND",
    "rules missing root dir",
  );
}

function checkProfile() {
  const profileCliRoot = makeTemp("za-cli-profile-cli-");
  const profileMcpRoot = makeTemp("za-cli-profile-mcp-");
  const profileOutside = makeTemp("za-cli-profile-outside-");
  const profileSecretValue = `CLI_PROFILE_SYNTHETIC_${syntheticLetters(10)}`;
  const profileSecret = `password=${profileSecretValue}`;
  populateProfileWorkspace(profileCliRoot, profileSecret);
  populateProfileWorkspace(profileMcpRoot, profileSecret);
  fs.writeFileSync(path.join(profileOutside, "outside.py"), "print('outside')\n");
  const profileCliBefore = snapshotTree(profileCliRoot);
  const profileMcpBefore = snapshotTree(profileMcpRoot);
  const profileRounded = (value) =>
    typeof value === "number" &&
    Number.isFinite(value) &&
    value >= 0 &&
    Math.abs(value * 1000 - Math.round(value * 1000)) < 1e-6;
  const profileTmpBefore = new Set(
    fs.readdirSync(os.tmpdir()).filter((name) => name.startsWith("za-profile-")),
  );
  const assertNoNewProfileTemps = (label) => {
    const leftover = fs
      .readdirSync(os.tmpdir())
      .filter((name) => name.startsWith("za-profile-") && !profileTmpBefore.has(name));
    assert.deepStrictEqual(leftover, [], `${label}: profile temp directories not cleaned`);
  };
  const assertProfileRedacted = (label, result, envelope, forbidden) => {
    const error = envelope?.error ?? {};
    const text = [
      result.stdout ?? "",
      result.stderr ?? "",
      String(error.message ?? ""),
      String(error.hint ?? ""),
      JSON.stringify(error),
    ].join("\n");
    for (const raw of forbidden) {
      if (typeof raw !== "string" || raw.length === 0) continue;
      for (const variant of [raw, raw.split("\\").join("/")]) {
        const escaped = JSON.stringify(variant).slice(1, -1);
        assert.ok(
          !text.includes(variant) && !text.includes(escaped),
          `${label}: leaked raw path ${JSON.stringify(variant)} in ${JSON.stringify(text.slice(0, 600))}`,
        );
      }
    }
  };

  const baseCommand = [profilePython, "bench.py", "120"];
  const base = expectSuccess(
    runCli([
      "profile",
      "--root",
      profileCliRoot,
      "--command",
      profilePython,
      "--command",
      "bench.py",
      "--command",
      "120",
    ]),
    "profile base",
  );
  const data = base.data;
  assert.equal(data.lang, "python", `profile base: lang mismatch: ${data.lang}`);
  assert.deepStrictEqual(
    data.workload,
    baseCommand,
    "profile base: workload must match exact --command argv",
  );
  assert.deepStrictEqual(data.signals, [], "profile base: signals should be []");
  assert.ok(
    Array.isArray(data.hot) && data.hot.length > 0 && data.hot.length <= 100,
    `profile base: hot length invalid: ${data.hot?.length}`,
  );
  for (let index = 1; index < data.hot.length; index += 1) {
    assert.ok(
      data.hot[index - 1].inclusive_ms >= data.hot[index].inclusive_ms,
      `profile base: hot not sorted at ${index}`,
    );
  }
  for (const row of data.hot) {
    assert.ok(profileRounded(row.inclusive_ms), `profile row inclusive_ms invalid: ${JSON.stringify(row)}`);
    assert.ok(profileRounded(row.self_ms), `profile row self_ms invalid: ${JSON.stringify(row)}`);
    assert.ok(Number.isInteger(row.calls) && row.calls >= 0, `profile row calls invalid: ${JSON.stringify(row)}`);
    assert.ok(Number.isInteger(row.line) && row.line >= 0, `profile row line invalid: ${JSON.stringify(row)}`);
    assert.ok(
      Array.isArray(row.callers) && row.callers.every((name) => typeof name === "string"),
      `profile row callers invalid: ${JSON.stringify(row)}`,
    );
    assert.ok(typeof row.advice === "string" && row.advice.length > 0, "profile row advice");
    assert.equal(typeof row.portable, "boolean", "profile row portable");
    if (row.portable) {
      assert.ok(
        row.file === "sample.py" && !row.file.startsWith("<") && !path.isAbsolute(row.file) && !row.file.includes("\\"),
        `profile portable row file invalid: ${JSON.stringify(row)}`,
      );
    }
  }
  const computeRow = data.hot.find((row) => row.function === "compute" && row.file === "sample.py");
  const helperRow = data.hot.find((row) => row.function === "helper" && row.file === "sample.py");
  const driverRow = data.hot.find((row) => row.function === "main" && row.file === "bench.py");
  const testExtraRow = data.hot.find((row) => row.function === "exercise" && row.file === "test_extra.py");
  const syntheticRow = data.hot.find((row) => row.file.startsWith("<"));
  assert.ok(computeRow, `profile base: missing compute row: ${JSON.stringify(data.hot)}`);
  assert.ok(helperRow, `profile base: missing helper row: ${JSON.stringify(data.hot)}`);
  assert.ok(driverRow, `profile base: missing workload driver row: ${JSON.stringify(data.hot)}`);
  assert.ok(testExtraRow, `profile base: missing test-file row: ${JSON.stringify(data.hot)}`);
  assert.ok(syntheticRow, `profile base: missing synthetic/stdlib row: ${JSON.stringify(data.hot)}`);
  assert.equal(computeRow.portable, true, "profile base: compute should be portable");
  assert.equal(helperRow.portable, true, "profile base: helper should be portable");
  assert.equal(driverRow.portable, false, "profile base: driver script should not be portable");
  assert.equal(testExtraRow.portable, false, "profile base: test file should not be portable");
  assert.equal(syntheticRow.portable, false, "profile base: synthetic frame should not be portable");
  assert.ok(computeRow.calls >= 1 && computeRow.callers.length > 0, "profile base: compute calls/callers");
  assert.ok(helperRow.calls >= 1 && helperRow.callers.includes("compute"), "profile base: helper calls/callers");
  assert.ok(String(computeRow.advice).includes("outermost"), `profile base: compute advice mismatch: ${computeRow.advice}`);
  assert.ok(
    String(helperRow.advice).includes("called by a portable repo function"),
    `profile base: helper advice mismatch: ${helperRow.advice}`,
  );
  assert.equal(data.pick?.function, "compute", `profile base: pick mismatch: ${JSON.stringify(data.pick)}`);
  assert.ok(
    new RegExp(`^outermost portable function with ${computeRow.calls} calls and \\d+\\.\\d% inclusive time$`).test(
      String(data.pick?.why),
    ),
    `profile base: pick.why mismatch: ${data.pick?.why}`,
  );
  assert.equal(data.pick?.batch, null, "profile base: pick.batch should be null");
  const mcpBase = mcpCall(
    "profile",
    { root: profileMcpRoot, command: baseCommand },
    "profile base MCP",
  );
  assert.equal(mcpBase.isError, false, `profile base MCP failed: ${JSON.stringify(mcpBase.error)}`);
  assert.deepStrictEqual(
    profileStructural(data),
    profileStructural(mcpBase.data),
    "profile base: CLI/MCP structural data mismatch (timings excluded)",
  );
  assert.deepStrictEqual(
    snapshotTree(profileCliRoot),
    profileCliBefore,
    "profile base: CLI modified the workspace root",
  );
  assert.deepStrictEqual(
    snapshotTree(profileMcpRoot),
    profileMcpBefore,
    "profile base: MCP modified the workspace root",
  );
  assertNoNewProfileTemps("profile base");

  const moduleEnv = expectSuccess(
    runCli([
      "profile",
      "--root",
      profileCliRoot,
      "--command",
      profilePython,
      "--command",
      "-m",
      "--command",
      "modbench",
      "--lang",
      "python",
      "--timeout-ms",
      "60000",
    ]),
    "profile module",
  );
  assert.deepStrictEqual(
    moduleEnv.data.workload,
    [profilePython, "-m", "modbench"],
    "profile module: workload mismatch",
  );
  assert.equal(
    moduleEnv.data.pick?.function,
    "compute",
    `profile module: pick mismatch: ${JSON.stringify(moduleEnv.data.pick)}`,
  );
  const mcpModule = mcpCall(
    "profile",
    {
      root: profileMcpRoot,
      command: [profilePython, "-m", "modbench"],
      lang: "python",
      timeout_ms: 60000,
    },
    "profile module MCP",
  );
  assert.equal(mcpModule.isError, false, `profile module MCP failed: ${JSON.stringify(mcpModule.error)}`);
  assert.deepStrictEqual(
    profileStructural(moduleEnv.data),
    profileStructural(mcpModule.data),
    "profile module: CLI/MCP structural data mismatch (timings excluded)",
  );
  assert.deepStrictEqual(
    snapshotTree(profileCliRoot),
    profileCliBefore,
    "profile module: CLI modified the workspace root",
  );
  assert.deepStrictEqual(
    snapshotTree(profileMcpRoot),
    profileMcpBefore,
    "profile module: MCP modified the workspace root",
  );
  assertNoNewProfileTemps("profile module");

  const codeCommand = [profilePython, "-c", "print('profile-cli-ok')"];
  const codeEnv = expectSuccess(
    runCli([
      "profile",
      "--root",
      profileCliRoot,
      "--command",
      profilePython,
      "--command",
      "-c",
      "--command",
      "print('profile-cli-ok')",
      "--lang",
      "auto",
    ]),
    "profile -c",
  );
  assert.deepStrictEqual(codeEnv.data.workload, codeCommand, "profile -c: workload mismatch");
  assert.equal(codeEnv.data.pick, null, `profile -c: pick should be null: ${JSON.stringify(codeEnv.data.pick)}`);
  assert.deepStrictEqual(codeEnv.data.signals, [], "profile -c: signals should be []");
  assert.ok(
    Array.isArray(codeEnv.data.hot) && codeEnv.data.hot.every((row) => row.portable === false),
    `profile -c: should contain no portable rows: ${JSON.stringify(codeEnv.data.hot)}`,
  );
  const mcpCode = mcpCall(
    "profile",
    { root: profileMcpRoot, command: codeCommand, lang: "auto" },
    "profile -c MCP",
  );
  assert.equal(mcpCode.isError, false, `profile -c MCP failed: ${JSON.stringify(mcpCode.error)}`);
  assert.deepStrictEqual(
    profileStructural(codeEnv.data),
    profileStructural(mcpCode.data),
    "profile -c: CLI/MCP structural data mismatch (timings excluded)",
  );
  assert.deepStrictEqual(
    snapshotTree(profileCliRoot),
    profileCliBefore,
    "profile -c: CLI modified the workspace root",
  );
  assert.deepStrictEqual(
    snapshotTree(profileMcpRoot),
    profileMcpBefore,
    "profile -c: MCP modified the workspace root",
  );
  assertNoNewProfileTemps("profile -c");

  const exactArgsCommand = [profilePython, "args_workload.py", "--vendor", "--count=5", ""];
  const exactArgs = expectSuccess(
    runCli([
      "profile",
      "--root",
      profileCliRoot,
      "--command",
      profilePython,
      "--command",
      "args_workload.py",
      "--command=--vendor",
      "--command=--count=5",
      "--command=",
    ]),
    "profile --command= exact args",
  );
  assert.deepStrictEqual(
    exactArgs.data.workload,
    exactArgsCommand,
    `profile --command= exact args workload mismatch: ${JSON.stringify(exactArgs.data.workload)}`,
  );
  assert.equal(
    exactArgs.data.pick?.function,
    "compute",
    `profile --command= exact args pick mismatch: ${JSON.stringify(exactArgs.data.pick)}`,
  );
  const mcpExact = mcpCall(
    "profile",
    { root: profileMcpRoot, command: exactArgsCommand },
    "profile exact args MCP",
  );
  assert.equal(mcpExact.isError, false, `profile exact args MCP failed: ${JSON.stringify(mcpExact.error)}`);
  assert.deepStrictEqual(
    profileStructural(exactArgs.data),
    profileStructural(mcpExact.data),
    "profile exact args: CLI/MCP structural data mismatch (timings excluded)",
  );
  assert.deepStrictEqual(
    snapshotTree(profileCliRoot),
    profileCliBefore,
    "profile exact args: CLI modified the workspace root",
  );
  assert.deepStrictEqual(
    snapshotTree(profileMcpRoot),
    profileMcpBefore,
    "profile exact args: MCP modified the workspace root",
  );
  assertNoNewProfileTemps("profile --command= exact args");

  expectToolFailure(
    runCli([
      "profile",
      "--root",
      profileCliRoot,
      "--command",
      profilePython,
      "--command",
      "bench.py",
      "--lang",
      "node",
    ]),
    "ZA_E_USAGE",
    "profile unsupported lang",
  );
  expectToolFailure(
    runCli([
      "profile",
      "--root",
      profileCliRoot,
      "--command",
      profilePython,
      "--command",
      "bench.py",
      "--allow-network",
    ]),
    "ZA_E_USAGE",
    "profile allow-network",
  );
  const nonPythonEnvelope = expectToolFailure(
    runCli([
      "profile",
      "--root",
      profileCliRoot,
      "--command",
      "node",
      "--command",
      "bench.js",
    ]),
    "ZA_E_USAGE",
    "profile non-python command",
  );
  assert.ok(
    String(nonPythonEnvelope.error.message).includes("[python, -c, code ...]"),
    `profile non-python message missing -c form: ${JSON.stringify(nonPythonEnvelope.error)}`,
  );
  for (const badExecutable of ["python3evil", "python-config", "pythonx"]) {
    const badExeEnvelope = expectToolFailure(
      runCli([
        "profile",
        "--root",
        profileCliRoot,
        "--command",
        badExecutable,
        "--command",
        "bench.py",
      ]),
      "ZA_E_USAGE",
      `profile loose python executable ${badExecutable}`,
    );
    assert.ok(
      String(badExeEnvelope.error.message).includes("[python, -c, code ...]"),
      `profile bad executable message missing -c form (${badExecutable}): ${JSON.stringify(badExeEnvelope.error)}`,
    );
  }
  const outsideRelative = path.relative(
    profileCliRoot,
    path.join(profileOutside, "outside.py"),
  );
  expectToolFailure(
    runCli([
      "profile",
      "--root",
      profileCliRoot,
      "--command",
      profilePython,
      "--command",
      outsideRelative,
    ]),
    "ZA_E_USAGE",
    "profile script escape",
  );
  const missingScript = expectToolFailure(
    runCli([
      "profile",
      "--root",
      profileCliRoot,
      "--command",
      profilePython,
      "--command",
      "missing_profile_script.py",
    ]),
    "ZA_E_NOT_FOUND",
    "profile missing script",
  );
  assert.ok(missingScript.error.message.length > 0, "profile missing script error.message missing");
  expectToolFailure(
    runCli([
      "profile",
      "--root",
      path.join(profileCliRoot, "missing-root"),
      "--command",
      profilePython,
      "--command",
      "bench.py",
    ]),
    "ZA_E_NOT_FOUND",
    "profile missing root dir",
  );
  const missingAbsRoot = path.join(profileCliRoot, "missing-abs-root");
  const missingAbsRootResult = runCli([
    "profile",
    "--root",
    missingAbsRoot,
    "--command",
    profilePython,
    "--command",
    "bench.py",
  ]);
  const missingAbsRootEnvelope = expectToolFailure(
    missingAbsRootResult,
    "ZA_E_NOT_FOUND",
    "profile missing absolute root dir",
  );
  assert.ok(
    String(missingAbsRootEnvelope.error.message).includes("<root>"),
    `profile missing absolute root should use <root>: ${JSON.stringify(missingAbsRootEnvelope.error)}`,
  );
  assertProfileRedacted(
    "profile missing absolute root redaction",
    missingAbsRootResult,
    missingAbsRootEnvelope,
    [missingAbsRoot, profileCliRoot, os.tmpdir()],
  );
  const missingAbsScript = path.join(profileCliRoot, "missing-abs-script.py");
  const missingAbsScriptResult = runCli([
    "profile",
    "--root",
    profileCliRoot,
    "--command",
    profilePython,
    "--command",
    missingAbsScript,
  ]);
  const missingAbsScriptEnvelope = expectToolFailure(
    missingAbsScriptResult,
    "ZA_E_NOT_FOUND",
    "profile missing absolute script",
  );
  assert.ok(
    String(missingAbsScriptEnvelope.error.message).includes("<root>/missing-abs-script.py"),
    `profile missing absolute script should use <root>/relative: ${JSON.stringify(missingAbsScriptEnvelope.error)}`,
  );
  assertProfileRedacted(
    "profile missing absolute script redaction",
    missingAbsScriptResult,
    missingAbsScriptEnvelope,
    [missingAbsScript, profileCliRoot, os.tmpdir()],
  );
  const statsRedactResult = runCli([
    "profile",
    "--root",
    profileCliRoot,
    "--command",
    profilePython,
    "--command",
    "redact_stats_workload.py",
  ]);
  const statsRedactEnvelope = expectToolFailure(
    statsRedactResult,
    "ZA_E_ABORT",
    "profile temp stats path redaction",
  );
  const statsRedactMessage = String(statsRedactEnvelope.error.message);
  assert.ok(
    statsRedactMessage.includes("<profile-temp>/profile_helper.py"),
    `profile temp redaction missing helper placeholder: ${JSON.stringify(statsRedactEnvelope.error)}`,
  );
  assert.ok(
    statsRedactMessage.includes("<profile-temp>/profile.json"),
    `profile temp redaction missing stats placeholder: ${JSON.stringify(statsRedactEnvelope.error)}`,
  );
  assert.ok(
    statsRedactMessage.includes("<root>"),
    `profile temp redaction missing root placeholder: ${JSON.stringify(statsRedactEnvelope.error)}`,
  );
  assertProfileRedacted(
    "profile temp stats path redaction",
    statsRedactResult,
    statsRedactEnvelope,
    [profileCliRoot, os.tmpdir(), "za-profile-"],
  );
  expectToolFailure(
    runCli([
      "profile",
      "--root",
      profileCliRoot,
      "--command",
      profilePython,
    ]),
    "ZA_E_USAGE",
    "profile command missing target",
  );
  expectToolFailure(
    runCli([
      "profile",
      "--root",
      profileCliRoot,
      "--command",
      profilePython,
      "--command",
      "bench.py",
      "--timeout-ms",
      "0",
    ]),
    "ZA_E_USAGE",
    "profile timeout range",
  );
  assert.deepStrictEqual(
    snapshotTree(profileCliRoot),
    profileCliBefore,
    "profile tool failures modified the workspace root",
  );
  assertNoNewProfileTemps("profile tool failures");

  const failResult = runCli([
    "profile",
    "--root",
    profileCliRoot,
    "--command",
    profilePython,
    "--command",
    "fail_workload.py",
  ]);
  const failEnvelope = expectToolFailure(failResult, "ZA_E_ABORT", "profile nonzero workload");
  assert.ok(
    String(failEnvelope.error.message).includes("[REDACTED:credential]"),
    `profile failure missing credential placeholder: ${JSON.stringify(failEnvelope.error)}`,
  );
  assert.ok(
    typeof failEnvelope.error.hint === "string" && failEnvelope.error.hint.length > 0,
    `profile failure hint missing: ${JSON.stringify(failEnvelope.error)}`,
  );
  assert.ok(
    !failResult.stdout.includes(profileSecretValue) &&
      !failResult.stderr.includes(profileSecretValue) &&
      !failResult.stdout.includes(profileSecret),
    "profile failure leaked synthetic secret",
  );
  assert.deepStrictEqual(
    snapshotTree(profileCliRoot),
    profileCliBefore,
    "profile nonzero failure modified the workspace root",
  );
  assertNoNewProfileTemps("profile failure");

  const timeoutResult = runCli(
    [
      "profile",
      "--root",
      profileCliRoot,
      "--command",
      profilePython,
      "--command",
      "timeout_workload.py",
      "--timeout-ms",
      "2000",
    ],
    { timeoutMs: 30_000 },
  );
  const timeoutEnvelope = expectToolFailure(timeoutResult, "ZA_E_TIMEOUT", "profile timeout");
  assert.ok(
    String(timeoutEnvelope.error.message).toLowerCase().includes("timed out"),
    `profile timeout message mismatch: ${JSON.stringify(timeoutEnvelope.error)}`,
  );
  const pidPath = path.join(profileCliRoot, "profile-timeout.pid");
  let pidText = "";
  for (let attempt = 0; attempt < 30 && !pidText; attempt += 1) {
    if (fs.existsSync(pidPath)) pidText = fs.readFileSync(pidPath, "utf8").trim();
    if (!pidText) sleepMs(100);
  }
  assert.match(pidText, /^\d+ \d+$/, `profile timeout workload did not record parent+child pids: ${JSON.stringify(pidText)}`);
  const timeoutPids = pidText.split(/\s+/).map(Number);
  assert.notEqual(timeoutPids[0], timeoutPids[1], "profile timeout parent/child pids should differ");
  let timeoutAlive = timeoutPids.filter(processIsAlive);
  for (let attempt = 0; attempt < 40 && timeoutAlive.length > 0; attempt += 1) {
    sleepMs(100);
    timeoutAlive = timeoutPids.filter(processIsAlive);
  }
  assert.deepStrictEqual(
    timeoutAlive,
    [],
    `profile timeout left workload process tree alive: pids=${JSON.stringify(timeoutAlive)}`,
  );
  assertNoNewProfileTemps("profile timeout");
}

function syntheticLetters(length) {
  // Deterministic runtime-only letters for synthetic redaction probes.
  let state = 0x13579bdf;
  const letters = "ABCDEFGHJKLMNPQRSTUVWXYZ";
  let out = "";
  for (let i = 0; i < length; i += 1) {
    state = (Math.imul(state, 1664525) + 1013904223) >>> 0;
    out += letters[state % letters.length];
  }
  return out;
}

function parsePlainJsonOutput(result, label) {
  assert.equal(
    result.status,
    0,
    `${label}: expected exit 0, got ${result.status} stdout=${result.stdout.slice(0, 400)} stderr=${result.stderr.slice(0, 400)}`,
  );
  assert.ok(result.stdout.trim().length > 0, `${label}: stdout is empty`);
  const trimmed = result.stdout.trim();
  assert.ok(trimmed.startsWith("{") && trimmed.endsWith("}"), `${label}: stdout must be a single JSON object`);
  let parsed;
  try {
    parsed = JSON.parse(trimmed);
  } catch (error) {
    throw new Error(`${label}: stdout is not valid JSON (${error.message}): ${trimmed.slice(0, 400)}`);
  }
  assert.ok(parsed && typeof parsed === "object" && !Array.isArray(parsed), `${label}: JSON root must be object`);
  return parsed;
}

function checkUsageAndHelp() {
  const helpRoot = makeTemp("za-cli-help-");
  assert.deepStrictEqual(snapshotTree(helpRoot), [], "help workspace should start empty");

  const globalHelp = runCli(["help"], { cwd: helpRoot });
  expectHelp(
    globalHelp,
    "zig-anything",
    ["analyze", "profile", "report", "map", "rules", "mcp", "doctor", "zig-api", "version"],
    "global help",
  );
  const globalHelpFlag = runCli(["--help"], { cwd: helpRoot });
  expectHelp(
    globalHelpFlag,
    "zig-anything",
    ["analyze", "profile", "report", "map", "rules"],
    "global --help",
  );

  for (const [command, tokens] of [
    ["analyze", ["--root", "--lang", "--whole-app", "--unit-glob", "--include-tests", "--no-include-tests", "--max-units"]],
    ["profile", ["--root", "--command", "--command=ARG", "--lang", "--timeout-ms", "--allow-network"]],
    ["report", ["--root", "--unit", "--out", "--min-ms", "--include-evidence", "--no-include-evidence"]],
    ["map", ["--root", "--write", "--check"]],
    ["rules", ["--root", "--add"]],
  ]) {
    expectHelp(runCli([command, "--help"], { cwd: helpRoot }), command, tokens, `${command} --help`);
  }
  assert.deepStrictEqual(snapshotTree(helpRoot), [], "help commands must not create files in cwd");

  const usageCases = [
    ["unknown command", ["definitely-not-a-command"]],
    ["unknown global flag", ["--definitely-not-a-flag"]],
    ["analyze unknown flag", ["analyze", "--root", "fixtures/slugify", "--nope"]],
    ["report unknown flag", ["report", "--root", helpRoot, "--unit", "slugify", "--nope"]],
    ["map unknown flag", ["map", "--root", ".", "--nope"]],
    ["rules unknown flag", ["rules", "--root", helpRoot, "--nope"]],
    ["analyze missing value --root", ["analyze", "--root"]],
    ["analyze missing value --unit-glob", ["analyze", "--root", "fixtures/slugify", "--unit-glob"]],
    ["report missing value --unit", ["report", "--root", helpRoot, "--unit"]],
    ["report missing value --out", ["report", "--root", helpRoot, "--unit", "slugify", "--out"]],
    ["map missing value --root", ["map", "--root"]],
    ["rules missing value --root", ["rules", "--root"]],
    ["rules missing value --add", ["rules", "--root", helpRoot, "--add"]],
    ["analyze duplicate --root", ["analyze", "--root", "fixtures/slugify", "--root", "fixtures/slugify"]],
    ["analyze duplicate --max-units", ["analyze", "--root", "fixtures/slugify", "--max-units", "1", "--max-units", "2"]],
    ["report duplicate --root", ["report", "--root", helpRoot, "--root", helpRoot, "--unit", "slugify"]],
    ["report duplicate --unit", ["report", "--root", helpRoot, "--unit", "slugify", "--unit", "slugify"]],
    ["report duplicate --out", ["report", "--root", helpRoot, "--unit", "slugify", "--out", "a", "--out", "b"]],
    ["map duplicate --root", ["map", "--root", ".", "--root", "."]],
    ["rules duplicate --root", ["rules", "--root", helpRoot, "--root", helpRoot]],
    ["analyze duplicate bool --whole-app", ["analyze", "--root", "fixtures/slugify", "--whole-app", "--whole-app"]],
    ["report duplicate bool --include-evidence", ["report", "--root", helpRoot, "--unit", "slugify", "--include-evidence", "--include-evidence"]],
    ["map duplicate bool --write", ["map", "--root", ".", "--write", "--write"]],
    ["map duplicate bool --check", ["map", "--root", ".", "--check", "--check"]],
    ["analyze positional", ["analyze", "fixtures/slugify"]],
    ["analyze extra positional", ["analyze", "--root", "fixtures/slugify", "extra"]],
    ["report positional", ["report", "--root", helpRoot, "--unit", "slugify", "extra"]],
    ["map positional", ["map", "extra"]],
    ["rules positional", ["rules", "--root", helpRoot, "extra"]],
    ["analyze invalid --max-units abc", ["analyze", "--root", "fixtures/slugify", "--max-units", "abc"]],
    ["analyze invalid --max-units float", ["analyze", "--root", "fixtures/slugify", "--max-units", "1.5"]],
    ["report invalid --min-ms", ["report", "--root", helpRoot, "--unit", "slugify", "--min-ms", "nope"]],
    ["report invalid --min-ms suffix", ["report", "--root", helpRoot, "--unit", "slugify", "--min-ms", "12x"]],
    ["profile unknown flag", ["profile", "--root", helpRoot, "--command", "python", "--nope"]],
    ["profile missing value --root", ["profile", "--root"]],
    ["profile missing value --command", ["profile", "--root", helpRoot, "--command"]],
    ["profile missing value --lang", ["profile", "--root", helpRoot, "--command", "python", "--lang"]],
    ["profile missing value --timeout-ms", ["profile", "--root", helpRoot, "--command", "python", "--timeout-ms"]],
    ["profile missing required --root", ["profile", "--command", "python", "--command", "bench.py"]],
    ["profile missing required --command", ["profile", "--root", helpRoot]],
    ["profile duplicate --root", ["profile", "--root", helpRoot, "--root", helpRoot, "--command", "python"]],
    ["profile duplicate --lang", ["profile", "--root", helpRoot, "--command", "python", "--lang", "python", "--lang", "auto"]],
    ["profile duplicate --timeout-ms", ["profile", "--root", helpRoot, "--command", "python", "--timeout-ms", "1", "--timeout-ms", "2"]],
    ["profile duplicate bool --allow-network", ["profile", "--root", helpRoot, "--command", "python", "--allow-network", "--allow-network"]],
    ["profile positional extra", ["profile", "--root", helpRoot, "--command", "python", "extra"]],
    ["profile invalid --timeout-ms abc", ["profile", "--root", helpRoot, "--command", "python", "--timeout-ms", "abc"]],
    ["profile invalid --timeout-ms float", ["profile", "--root", helpRoot, "--command", "python", "--timeout-ms", "1.5"]],
    ["profile flag-as-value --root --command", ["profile", "--root", "--command", "python"]],
    ["profile flag-as-value --command --help", ["profile", "--root", helpRoot, "--command", "--help"]],
    ["profile flag-as-value --command --vendor", ["profile", "--root", helpRoot, "--command", "python", "--command", "--vendor"]],
    ["profile flag-as-value --lang --help", ["profile", "--root", helpRoot, "--command", "python", "--lang", "--help"]],
    ["profile flag-as-value --timeout-ms --root", ["profile", "--root", helpRoot, "--command", "python", "--timeout-ms", "--root"]],
    ["profile unknown flag --root=value", ["profile", "--root=ws", "--command", "python"]],
    ["profile unknown flag --lang=python", ["profile", "--root", helpRoot, "--command", "python", "--lang=python"]],
    ["profile unknown flag --timeout-ms=1", ["profile", "--root", helpRoot, "--command", "python", "--timeout-ms=1"]],
    ["profile unknown flag --allow-network=true", ["profile", "--root", helpRoot, "--command", "python", "--allow-network=true"]],
    ["profile missing required --root with exact command", ["profile", "--command="]],
    ["map flag-as-value --root --write", ["map", "--root", "--write"]],
    ["map flag-as-value --root --check", ["map", "--root", "--check"]],
    ["analyze flag-as-value --root --help", ["analyze", "--root", "--help"]],
    ["analyze flag-as-value --lang --help", ["analyze", "--root", "fixtures/slugify", "--lang", "--help"]],
    ["analyze flag-as-value --unit-glob --whole-app", ["analyze", "--root", "fixtures/slugify", "--unit-glob", "--whole-app"]],
    ["analyze flag-as-value --max-units --root", ["analyze", "--root", "fixtures/slugify", "--max-units", "--root"]],
    ["report flag-as-value --root --unit", ["report", "--root", "--unit", "slugify"]],
    ["report flag-as-value --unit --help", ["report", "--root", helpRoot, "--unit", "--help"]],
    ["report flag-as-value --out --help", ["report", "--root", helpRoot, "--unit", "slugify", "--out", "--help"]],
    ["report flag-as-value --min-ms --unit", ["report", "--root", helpRoot, "--unit", "slugify", "--min-ms", "--unit"]],
    ["rules flag-as-value --root --add", ["rules", "--root", "--add"]],
    ["rules flag-as-value --root --help", ["rules", "--root", "--help"]],
    ["rules flag-as-value --add --help", ["rules", "--root", helpRoot, "--add", "--help"]],
  ];
  for (const [label, args] of usageCases) {
    expectUsageError(runCli(args, { cwd: helpRoot }), label);
  }
  assert.deepStrictEqual(snapshotTree(helpRoot), [], "usage error commands must not create files in cwd");

  const flagCwd = makeTemp("za-cli-flag-cwd-");
  const reportFlagRoot = makeTemp("za-cli-flag-report-");
  populateFixtureWorkspace(reportFlagRoot);
  const reportFlagBefore = snapshotTree(reportFlagRoot);
  expectUsageError(
    runCli(
      ["report", "--root", reportFlagRoot, "--unit", "slugify", "--out", "--no-include-evidence"],
      { cwd: flagCwd },
    ),
    "report --out --no-include-evidence flag-as-value",
  );
  assert.deepStrictEqual(
    snapshotTree(reportFlagRoot),
    reportFlagBefore,
    "report --out --no-include-evidence modified temp workspace",
  );
  assert.deepStrictEqual(
    snapshotTree(flagCwd),
    [],
    "report --out --no-include-evidence created files in cwd",
  );
  assert.ok(
    !fs.existsSync(path.join(reportFlagRoot, "--no-include-evidence")) &&
      !fs.existsSync(path.join(flagCwd, "--no-include-evidence")),
    "report --out --no-include-evidence created a --no-include-evidence directory",
  );

  const rulesFlagRoot = makeTemp("za-cli-flag-rules-");
  const rulesFlagBefore = snapshotTree(rulesFlagRoot);
  expectUsageError(
    runCli(["rules", "--root", rulesFlagRoot, "--add", "--help"], { cwd: flagCwd }),
    "rules --add --help flag-as-value",
  );
  assert.deepStrictEqual(snapshotTree(rulesFlagRoot), rulesFlagBefore, "rules --add --help modified temp workspace");
  assert.ok(
    !fs.existsSync(path.join(rulesFlagRoot, "zig", "RULES.md")),
    "rules --add --help created zig/RULES.md",
  );
  expectUsageError(
    runCli(["map", "--root", "--write"], { cwd: flagCwd }),
    "map --root --write no side effects",
  );
  assert.deepStrictEqual(snapshotTree(flagCwd), [], "map --root --write created files in cwd");

  const literalReportRoot = makeTemp("za-cli-literal-report-");
  populateFixtureWorkspace(literalReportRoot);
  const literalReport = expectSuccess(
    runCli(
      ["report", "--root", literalReportRoot, "--unit", "slugify", "--out", "./--out-ok"],
      { cwd: flagCwd },
    ),
    "report --out ./--out-ok literal value",
  );
  assert.equal(
    literalReport.data.report,
    "--out-ok/REPORT.md",
    `report literal --out data.report mismatch: ${literalReport.data.report}`,
  );
  for (const name of ["REPORT.md", "card.svg", "EVIDENCE.json"]) {
    assert.ok(
      fs.existsSync(path.join(literalReportRoot, "--out-ok", name)),
      `report literal --out missing artifact ${name}`,
    );
  }
  assert.deepStrictEqual(snapshotTree(flagCwd), [], "report literal --out wrote outside workspace root");

  const literalRulesRoot = makeTemp("za-cli-literal-rules-");
  const literalRules = expectSuccess(
    runCli(["rules", "--root", literalRulesRoot, "--add", "./--rule-ok"], { cwd: flagCwd }),
    "rules --add ./--rule-ok literal value",
  );
  assert.deepStrictEqual(literalRules.data.rules, ["./--rule-ok"], "rules literal value mismatch");
  assert.ok(
    readTextFile(path.join(literalRulesRoot, "zig", "RULES.md")).includes("- ./--rule-ok\n"),
    "rules literal value missing from RULES.md",
  );

  const syntheticCredentialValue = `CLI_PROBE_SECRET_${syntheticLetters(8)}`;
  const syntheticCredential = `password=${syntheticCredentialValue}`;
  const credentialResult = runCli(
    ["analyze", "--root", "fixtures/slugify", "--max-units", syntheticCredential],
    { cwd: helpRoot },
  );
  expectUsageError(credentialResult, "usage-error credential redaction");
  assert.ok(
    credentialResult.stderr.includes("[REDACTED:credential]"),
    `usage-error credential stderr missing placeholder: ${credentialResult.stderr}`,
  );
  for (const raw of [syntheticCredentialValue, syntheticCredential]) {
    assert.ok(
      !credentialResult.stderr.includes(raw) && !credentialResult.stdout.includes(raw),
      `usage-error credential leaked raw value '${raw}': stderr=${credentialResult.stderr}`,
    );
  }

  const syntheticGithub = `ghp_${syntheticLetters(28)}`;
  const tokenFlagResult = runCli(["analyze", `--token=${syntheticGithub}`], { cwd: helpRoot });
  expectUsageError(tokenFlagResult, "usage-error unknown flag token redaction");
  assert.ok(
    tokenFlagResult.stderr.includes("[REDACTED:github_token]"),
    `usage-error unknown flag stderr missing placeholder: ${tokenFlagResult.stderr}`,
  );
  assert.ok(
    !tokenFlagResult.stderr.includes(syntheticGithub) && !tokenFlagResult.stdout.includes(syntheticGithub),
    `usage-error unknown flag leaked raw token: stderr=${tokenFlagResult.stderr}`,
  );
  const globalTokenFlagResult = runCli([`--token=${syntheticGithub}`], { cwd: helpRoot });
  expectUsageError(globalTokenFlagResult, "usage-error global unknown flag token redaction");
  assert.ok(
    globalTokenFlagResult.stderr.includes("[REDACTED:github_token]"),
    `usage-error global flag stderr missing placeholder: ${globalTokenFlagResult.stderr}`,
  );
  assert.ok(
    !globalTokenFlagResult.stderr.includes(syntheticGithub) &&
      !globalTokenFlagResult.stdout.includes(syntheticGithub),
    `usage-error global flag leaked raw token: stderr=${globalTokenFlagResult.stderr}`,
  );
  assert.deepStrictEqual(snapshotTree(helpRoot), [], "redaction usage errors must not create files in cwd");

  const controlRoot = makeTemp("za-cli-control-");
  assert.deepStrictEqual(snapshotTree(controlRoot), [], "control-char temp workspace should start empty");
  const controlSecretValue = `CLI_CONTROL_SECRET_${syntheticLetters(8)}`;
  const controlCombined = `abc\ndef password=${controlSecretValue}`;
  const controlCases = [
    [
      "control newline in analyze integer",
      ["analyze", "--root", "fixtures/slugify", "--max-units", "abc\ndef"],
      ["abc\\ndef"],
      ["abc\ndef"],
    ],
    [
      "control carriage return in analyze integer",
      ["analyze", "--root", "fixtures/slugify", "--max-units", "abc\rdef"],
      ["abc\\rdef"],
      ["abc\rdef"],
    ],
    [
      "control tab in analyze integer",
      ["analyze", "--root", "fixtures/slugify", "--max-units", "abc\tdef"],
      ["abc\\tdef"],
      ["abc\tdef"],
    ],
    [
      "control DEL in analyze integer",
      ["analyze", "--root", "fixtures/slugify", "--max-units", "abc\x7fdef"],
      ["abc\\x7fdef"],
      ["abc\x7fdef", "\x7f"],
    ],
    [
      "control ESC/ANSI in unknown flag",
      ["analyze", "--bad\x1b[31mred"],
      ["\\x1b[31mred"],
      ["\x1b[31mred", "\x1b"],
    ],
    [
      "control newline in profile unknown flag",
      ["profile", "--root", helpRoot, "--command", "python", "--bad\nflag"],
      ["--bad\\nflag"],
      ["--bad\nflag"],
    ],
    [
      "control ESC plus secret in profile unknown flag",
      ["profile", "--root", helpRoot, "--command", "python", `--bad\x1bpassword=${controlSecretValue}`],
      ["\\x1b", "[REDACTED:credential]"],
      [controlSecretValue, `password=${controlSecretValue}`, "\x1b"],
    ],
    [
      "control newline plus secret in profile invalid timeout",
      ["profile", "--root", helpRoot, "--command", "python", "--timeout-ms", `x\ny password=${controlSecretValue}`],
      ["x\\ny", "[REDACTED:credential]"],
      [controlSecretValue, `password=${controlSecretValue}`, "x\ny"],
    ],
    [
      "control newline in global unknown command",
      ["evil\nline"],
      ["evil\\nline"],
      ["evil\nline"],
    ],
    [
      "control newline in rules positional",
      ["rules", "--root", controlRoot, "line1\nline2"],
      ["line1\\nline2"],
      ["line1\nline2"],
    ],
    [
      "control newline plus secret in malformed integer",
      ["analyze", "--root", "fixtures/slugify", "--max-units", controlCombined],
      ["abc\\ndef", "[REDACTED:credential]"],
      [controlSecretValue, `password=${controlSecretValue}`, "abc\ndef"],
    ],
    [
      "control ESC plus secret in unknown flag",
      ["analyze", `--bad\x1bpassword=${controlSecretValue}`],
      ["\\x1b", "[REDACTED:credential]"],
      [controlSecretValue, `password=${controlSecretValue}`, "\x1b"],
    ],
  ];
  for (const [label, args, expectedEscapes, forbiddenRaw] of controlCases) {
    const result = runCli(args, { cwd: helpRoot });
    expectEscapedUsageError(result, label, expectedEscapes, forbiddenRaw);
  }
  assert.deepStrictEqual(snapshotTree(controlRoot), [], "control-char usage errors must not create files in rules root");
  assert.deepStrictEqual(snapshotTree(helpRoot), [], "control-char usage errors must not create files in cwd");
}

function checkLegacyAndEnvelope() {
  const version = runCli(["version"]);
  assert.equal(version.status, 0, `version: expected exit 0, got ${version.status}`);
  assert.match(
    version.stdout.trim(),
    /^zig-anything \d+\.\d+\.\d+ \(Zig \d+\.\d+\.\d+\)$/,
    `version: unexpected output: ${JSON.stringify(version.stdout)}`,
  );
  const versionFlag = runCli(["--version"]);
  assert.equal(versionFlag.status, 0, `--version: expected exit 0, got ${versionFlag.status}`);
  assert.equal(versionFlag.stdout, version.stdout, "--version output should match version output");

  const doctor = runCli(["doctor", "--root", "."]);
  const doctorData = parsePlainJsonOutput(doctor, "legacy doctor");
  assert.ok(!("schema_version" in doctorData), "legacy doctor must remain data-only (no schema_version)");
  assert.equal(doctorData.server?.name, "zig-anything", "legacy doctor server.name mismatch");
  assert.ok(doctorData.workspace && doctorData.sandbox, "legacy doctor workspace/sandbox missing");
  assert.equal(doctorData.sandbox?.tier, "off", "legacy doctor sandbox tier mismatch");
  assert.equal(doctorData.workspace?.trusted, false, "legacy doctor workspace trust mismatch");

  assert.ok(zigExe, "pinned Zig 0.17.1 executable not found for legacy zig-api test");
  const apiResult = runCli(["zig-api", "--symbol", "std.heap.ArenaAllocator", "--limit", "2"], {
    env: { ...baseEnv, ZIG_EXE: zigExe },
  });
  const apiData = parsePlainJsonOutput(apiResult, "legacy zig-api");
  assert.ok(!("schema_version" in apiData), "legacy zig-api must remain data-only (no schema_version)");
  assert.equal(apiData.version, "0.17.1", `legacy zig-api version mismatch: ${apiData.version}`);
  assert.ok(
    Array.isArray(apiData.matches) && apiData.matches.some((match) => match?.symbol === "ArenaAllocator"),
    "legacy zig-api matches missing ArenaAllocator",
  );
}

const sections = [
  ["analyze", checkAnalyze],
  ["profile", checkProfile],
  ["report", checkReport],
  ["map", checkMap],
  ["rules", checkRules],
  ["usage_help", checkUsageAndHelp],
  ["legacy_envelope", checkLegacyAndEnvelope],
];

const failures = [];
try {
  for (const [name, run] of sections) {
    try {
      run();
      console.log(`[PASS] ${name}`);
    } catch (error) {
      failures.push([name, error]);
      console.log(`[FAIL] ${name}: ${error.message}`);
    }
  }
} finally {
  if (!cleanupTempRoots()) {
    failures.push(["cleanup", new Error("temporary workspace cleanup failed")]);
  }
}

if (failures.length > 0) {
  console.error(`cli smoke: FAIL (${sections.length - failures.filter(([name]) => name !== "cleanup").length}/${sections.length} sections passed)`);
  for (const [name, error] of failures) {
    console.error(`  ${name}: ${error.message}`);
  }
  process.exitCode = 1;
} else {
  console.log(`cli smoke: PASS (${sections.length}/${sections.length} sections)`);
}
