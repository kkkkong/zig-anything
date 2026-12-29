// End-to-end CLI parity smoke test for zig-anything (Wave 15).
//
// Usage: node tests/cli_smoke.mjs <zig-anything-binary>
//
// Stdlib-only Node ESM test. Covers CLI subcommands analyze, report, map, and
// rules; success/tool-failure/usage envelopes and exit codes 0/1/2; help and
// argv validation; parity of CLI data with MCP structuredContent.data; and
// legacy version/doctor/zig-api behavior.
//
// Covered contract:
// - Success exit 0: stdout is one pretty JSON envelope
//   {schema_version:1, ok:true, data, warnings:[], next:[], artifacts:[]}.
// - Tool failure exit 1: stdout is one pretty JSON error envelope with
//   error {code, message, hint?, retryable:false, details:{}}; no logs on stdout.
// - Argv/usage failure exit 2: stderr non-empty, stdout empty, no ZA_E_* JSON.
// - --help exits 0 to stdout; global help lists all new commands.
// - analyze/report/map/rules flags, repeatables, duplicates, missing values,
//   invalid integers, positional arguments, and help are exercised.
// - Value-taking flags reject a following token that begins with "--" as a
//   missing value (exit 2, stdout empty, no side effects, including no report
//   artifacts for "--out --no-include-evidence"); literal values beginning
//   with "--" work via a "./" prefix (e.g. --out ./--out-ok).
// - Usage-error stderr is secret-redacted: synthetic password=/ghp_ tokens in
//   malformed integers or unknown flags never appear raw on stderr or stdout.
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
    ["analyze", "report", "map", "rules", "mcp", "doctor", "zig-api", "version"],
    "global help",
  );
  const globalHelpFlag = runCli(["--help"], { cwd: helpRoot });
  expectHelp(
    globalHelpFlag,
    "zig-anything",
    ["analyze", "report", "map", "rules"],
    "global --help",
  );

  for (const [command, tokens] of [
    ["analyze", ["--root", "--lang", "--whole-app", "--unit-glob", "--include-tests", "--no-include-tests", "--max-units"]],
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
