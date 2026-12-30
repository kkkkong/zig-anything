import { execFileSync, spawn, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import readline from "node:readline";

const binary = process.argv[2];
if (!binary) {
  console.error("usage: node tests/protocol_smoke.mjs <zig-anything-binary>");
  process.exit(2);
}

const zigProbe = (() => {
  const exe = process.env.ZIG_EXE || "zig";
  return spawnSync(exe, ["version"], { encoding: "utf8" });
})();
const hasZig = zigProbe.status === 0;
const zigVersion = hasZig ? zigProbe.stdout.trim() : null;
const hasPinnedZig = hasZig && zigVersion === "0.17.1";
const pythonExe =
  process.env.PYTHON || (process.platform === "win32" ? "python" : "python3");
const allowHangTest = process.argv.includes("--allow-hang-test")
  ? true
  : process.argv.includes("--no-hang-test")
    ? false
    : process.env.ZA_ALLOW_HANG_TEST === "1";

const child = spawn(binary, ["mcp"], {
  stdio: ["pipe", "pipe", "pipe"],
  env: { ...process.env, PYTHONDONTWRITEBYTECODE: "1" },
});

let stderr = "";
child.stderr.setEncoding("utf8");
child.stderr.on("data", (chunk) => {
  stderr += chunk;
});

const pending = new Map();
let rawCapture = null;
let nextId = 1;
const timeoutMs = process.env.ZA_FIXTURE_SMOKE === "1" ? 120_000 : 30_000;

const rl = readline.createInterface({ input: child.stdout });
rl.on("line", (line) => {
  let message;
  try {
    message = JSON.parse(line);
  } catch (error) {
    console.error("non-JSON line from server:", line);
    process.exitCode = 1;
    return;
  }
  if (rawCapture) {
    rawCapture.messages.push(message);
    if (rawCapture.messages.length >= rawCapture.count && !rawCapture.reached) {
      rawCapture.reached = true;
      rawCapture.settleTimer = setTimeout(rawCapture.finish, 120);
    }
    return;
  }
  if (message.id === undefined || message.id === null) return;
  const waiter = pending.get(message.id);
  if (!waiter) return;
  pending.delete(message.id);
  waiter.resolve(message);
});

child.on("exit", (code, signal) => {
  for (const waiter of pending.values()) {
    waiter.reject(new Error(`server exited before response (code=${code}, signal=${signal})\n${stderr}`));
  }
  pending.clear();
});

function request(method, params, customTimeoutMs) {
  const id = nextId++;
  const message = { jsonrpc: "2.0", id, method };
  if (params !== undefined) message.params = params;

  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      pending.delete(id);
      reject(new Error(`timeout waiting for ${method}\n${stderr}`));
    }, customTimeoutMs ?? timeoutMs);

    pending.set(id, {
      resolve: (value) => {
        clearTimeout(timer);
        resolve(value);
      },
      reject: (error) => {
        clearTimeout(timer);
        reject(error);
      },
    });

    child.stdin.write(JSON.stringify(message) + "\n");
  });
}

function notify(method, params) {
  const message = { jsonrpc: "2.0", method };
  if (params !== undefined) message.params = params;
  child.stdin.write(JSON.stringify(message) + "\n");
}

function captureRawMessages(payload, count, label, customTimeoutMs) {
  return new Promise((resolve, reject) => {
    if (rawCapture) {
      reject(new Error(`raw capture already active while starting ${label}`));
      return;
    }
    const state = {
      messages: [],
      count,
      reached: false,
      settleTimer: null,
      done: false,
      finish: null,
    };
    const timer = setTimeout(() => {
      if (state.done) return;
      state.done = true;
      rawCapture = null;
      reject(
        new Error(
          `timeout waiting for ${label}: received ${state.messages.length}/${count} messages\n${stderr}`,
        ),
      );
    }, customTimeoutMs ?? timeoutMs);
    state.finish = () => {
      if (state.done) return;
      state.done = true;
      clearTimeout(timer);
      rawCapture = null;
      resolve(state.messages);
    };
    rawCapture = state;
    child.stdin.write(Buffer.isBuffer(payload) ? payload : Buffer.from(payload));
  });
}

function nestedArrayPingLine(totalDepth, id) {
  const arrayDepth = totalDepth - 2;
  assert(arrayDepth >= 0, `nested ping depth too small: ${totalDepth}`);
  return Buffer.from(
    `{"jsonrpc":"2.0","id":${JSON.stringify(id)},"method":"ping","params":{"x":${"[".repeat(arrayDepth)}0${"]".repeat(arrayDepth)}}}\n`,
    "utf8",
  );
}

function paddedPingLine(totalLen, id) {
  const prefix = `{"jsonrpc":"2.0","id":${id},"method":"ping","params":{"pad":"`;
  const suffix = '"}}';
  const padLen = totalLen - Buffer.byteLength(prefix, "utf8") - Buffer.byteLength(suffix, "utf8");
  assert(padLen >= 0, `padded ping line too short: ${totalLen}`);
  return Buffer.concat([Buffer.from(prefix, "utf8"), Buffer.alloc(padLen, 0x41), Buffer.from(suffix, "utf8")]);
}

function assertContractError(message, code, expectedMessage, label) {
  assert(message?.jsonrpc === "2.0", `${label}: jsonrpc must be 2.0`);
  assert(message?.id === null, `${label}: id should be null, got ${JSON.stringify(message?.id)}`);
  assert(message?.error?.code === code, `${label}: expected code ${code}, got ${message?.error?.code}`);
  assert(
    message?.error?.message === expectedMessage,
    `${label}: expected message ${expectedMessage}, got ${message?.error?.message}`,
  );
  assert(!("data" in (message?.error ?? {})), `${label}: error must not include data`);
}

function runLoneCrEofSmoke() {
  return new Promise((resolve, reject) => {
    const smokeChild = spawn(binary, ["mcp"], {
      stdio: ["pipe", "pipe", "pipe"],
      env: process.env,
    });
    let smokeStderr = "";
    smokeChild.stderr.setEncoding("utf8");
    smokeChild.stderr.on("data", (chunk) => {
      smokeStderr += chunk;
    });
    const smokeRl = readline.createInterface({ input: smokeChild.stdout });
    const lines = [];
    let stage = 0;
    let finished = false;
    const finish = (error) => {
      if (finished) return;
      finished = true;
      clearTimeout(timer);
      try {
        smokeRl.close();
      } catch {}
      if (error) {
        try {
          smokeChild.kill();
        } catch {}
        reject(error);
      } else {
        resolve();
      }
    };
    const timer = setTimeout(() => {
      finish(new Error(`lone CR EOF smoke timeout\n${smokeStderr}`));
    }, 60_000);
    smokeRl.on("line", (line) => {
      let message;
      try {
        message = JSON.parse(line);
      } catch (error) {
        finish(new Error(`lone CR EOF smoke non-JSON line: ${line}`));
        return;
      }
      lines.push(message);
      if (stage === 0) {
        if (message?.result?.protocolVersion !== "2025-06-18") {
          finish(new Error(`lone CR EOF smoke initialize mismatch: ${JSON.stringify(message)}`));
          return;
        }
        stage = 1;
        const contentLen = 4_194_304;
        const prefix = '{"jsonrpc":"2.0","id":9002,"method":"ping","params":{"pad":"';
        const suffix = '"}}';
        const padLen =
          contentLen - Buffer.byteLength(prefix, "utf8") - Buffer.byteLength(suffix, "utf8");
        const content = Buffer.concat([
          Buffer.from(prefix, "utf8"),
          Buffer.alloc(padLen, 0x41),
          Buffer.from(suffix, "utf8"),
        ]);
        assert(
          content.length === contentLen,
          `lone CR EOF payload content length should be ${contentLen}, got ${content.length}`,
        );
        // 4 MiB valid JSON content plus one lone CR at EOF: total 4 MiB + 1
        // bytes, so it must be rejected as Request too large (CR is content).
        smokeChild.stdin.end(Buffer.concat([content, Buffer.from("\r", "utf8")]));
      }
    });
    smokeChild.on("error", (error) => {
      finish(new Error(`lone CR EOF smoke spawn error: ${error.message}`));
    });
    let childClosed = false;
    let childExitCode = null;
    let childExitSignal = null;
    let rlClosed = false;
    let verified = false;
    const verifyAfterClose = () => {
      if (finished || verified || !childClosed || !rlClosed) return;
      verified = true;
      if (childExitCode !== 0) {
        finish(
          new Error(
            `lone CR EOF smoke exit code=${childExitCode} signal=${childExitSignal}\n${smokeStderr}`,
          ),
        );
        return;
      }
      if (lines.length !== 2) {
        finish(
          new Error(
            `lone CR EOF smoke expected 2 stdout lines, got ${lines.length}: ${JSON.stringify(lines)}`,
          ),
        );
        return;
      }
      try {
        assertContractError(lines[1], -32600, "Request too large", "lone CR EOF max+1");
      } catch (error) {
        finish(error);
        return;
      }
      finish(null);
    };
    smokeRl.on("close", () => {
      rlClosed = true;
      verifyAfterClose();
    });
    smokeChild.on("close", (code, signal) => {
      childClosed = true;
      childExitCode = code;
      childExitSignal = signal;
      verifyAfterClose();
    });
    smokeChild.stdin.write(
      '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"protocol-smoke","version":"0"}}}\n',
    );
  });
}

function assert(condition, message) {
  if (!condition) throw new Error(message);
}

function textOf(response) {
  return response?.result?.content?.[0]?.text ?? "";
}

function tempLeftovers(root, unit) {
  const dir = path.join(root, ".zig-anything", "tmp", unit);
  if (!fs.existsSync(dir)) return [];
  return fs.readdirSync(dir).filter((name) => /^(fuzz-|shrink-|keep-)/.test(name));
}

function cleanupEmptyTempDirs(root, units) {
  for (const unit of units) {
    const dir = path.join(root, ".zig-anything", "tmp", unit);
    try {
      if (fs.existsSync(dir) && fs.readdirSync(dir).length === 0) fs.rmdirSync(dir);
    } catch {}
  }
  const parent = path.join(root, ".zig-anything", "tmp");
  try {
    if (fs.existsSync(parent) && fs.readdirSync(parent).length === 0) fs.rmdirSync(parent);
  } catch {}
}

function snapshotTree(root) {
  const entries = [];
  const walk = (dir, prefix) => {
    const children = fs
      .readdirSync(dir, { withFileTypes: true })
      .sort((left, right) => (left.name < right.name ? -1 : left.name > right.name ? 1 : 0));
    for (const entry of children) {
      const rel = prefix ? `${prefix}/${entry.name}` : entry.name;
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        entries.push(`dir:${rel}`);
        walk(full, rel);
      } else if (entry.isFile()) {
        const bytes = fs.readFileSync(full);
        entries.push(
          `file:${rel}:${bytes.length}:${createHash("sha256").update(bytes).digest("hex")}`,
        );
      } else if (entry.isSymbolicLink()) {
        entries.push(`link:${rel}:${fs.readlinkSync(full)}`);
      } else {
        entries.push(`other:${rel}`);
      }
    }
  };
  walk(root, "");
  return entries;
}

function fixtureLineAt(root, relPath, line, context) {
  const rootAbs = path.resolve(root);
  const fileAbs = path.resolve(rootAbs, relPath);
  assert(
    fileAbs === rootAbs || fileAbs.startsWith(rootAbs + path.sep),
    `${context}: risk file escapes fixture root: ${relPath}`,
  );
  assert(
    fs.existsSync(fileAbs) && fs.statSync(fileAbs).isFile(),
    `${context}: risk file does not exist: ${relPath}`,
  );
  const lines = fs.readFileSync(fileAbs, "utf8").split(/\r?\n/);
  if (lines.length > 0 && lines[lines.length - 1] === "") lines.pop();
  assert(Number.isInteger(line) && line >= 1, `${context}: risk line must be >= 1, got ${line}`);
  assert(
    line <= lines.length,
    `${context}: risk line ${line} is outside ${relPath} (${lines.length} lines)`,
  );
  const text = lines[line - 1];
  assert(text.trim().length > 0, `${context}: risk line ${line} is empty in ${relPath}`);
  return text;
}

let smokeFailure = null;
try {
  // Pre-init notifications/initialized must be silent and must NOT unlock
  // the session: tools/list still fails with -32002 and ping remains allowed.
  {
    const preInitPayload = Buffer.from(
      '{"jsonrpc":"2.0","method":"notifications/initialized"}\n' +
        '{"jsonrpc":"2.0","id":"preinit-tools","method":"tools/list"}\n' +
        '{"jsonrpc":"2.0","id":"preinit-ping","method":"ping"}\n',
      "utf8",
    );
    const preInitMessages = await captureRawMessages(
      preInitPayload,
      2,
      "pre-init notification/tools-list/ping",
    );
    assert(
      preInitMessages.length === 2,
      `pre-init sequence should produce exactly 2 responses (notification silent), got ${preInitMessages.length}`,
    );
    const preInitTools = preInitMessages[0];
    assert(
      preInitTools?.id === "preinit-tools",
      `pre-init tools/list id mismatch: ${JSON.stringify(preInitTools)}`,
    );
    assert(
      preInitTools?.error?.code === -32002 &&
        preInitTools?.error?.message === "Server not initialized",
      `pre-init tools/list should fail with -32002 Server not initialized: ${JSON.stringify(preInitTools)}`,
    );
    assert(
      !("data" in (preInitTools?.error ?? {})),
      "pre-init tools/list error must not include data",
    );
    const preInitPing = preInitMessages[1];
    assert(
      preInitPing?.id === "preinit-ping" &&
        preInitPing?.result &&
        Object.keys(preInitPing.result).length === 0,
      `pre-init ping should still be allowed: ${JSON.stringify(preInitPing)}`,
    );
  }

  const init = await request("initialize", {
    protocolVersion: "2025-06-18",
    capabilities: {},
    clientInfo: { name: "protocol-smoke", version: "0" },
  });
  assert(init.result?.protocolVersion === "2025-06-18", "initialize did not negotiate 2025-06-18");
  assert(init.result?.serverInfo?.name === "zig-anything", "initialize serverInfo.name mismatch");
  assert(typeof init.result?.instructions === "string", "initialize instructions missing");

  notify("notifications/initialized");

  const list = await request("tools/list");
  const tools = list.result?.tools ?? [];
  const names = tools.map((tool) => tool.name);
  assert(names.includes("doctor"), "tools/list missing doctor");
  assert(names.includes("zig_api"), "tools/list missing zig_api");
  assert(names.includes("analyze"), "tools/list missing analyze");
  assert(names.includes("record"), "tools/list missing record");
  assert(names.includes("lock"), "tools/list missing lock");
  assert(names.includes("diff"), "tools/list missing diff");
  assert(names.includes("bench"), "tools/list missing bench");
  assert(names.includes("fuzz"), "tools/list missing fuzz");
  assert(names.includes("gate"), "tools/list missing gate");
  for (const tool of tools) {
    assert(tool.inputSchema?.type === "object", `${tool.name} inputSchema is not an object`);
    assert(tool.annotations && typeof tool.annotations.readOnlyHint === "boolean", `${tool.name} annotations missing`);
  }
  const gateTool = tools.find((tool) => tool.name === "gate");
  const lockTool = tools.find((tool) => tool.name === "lock");
  const benchTool = tools.find((tool) => tool.name === "bench");
  const analyzeTool = tools.find((tool) => tool.name === "analyze");
  assert(analyzeTool, "tools/list missing analyze tool entry");
  assert(analyzeTool?.annotations?.readOnlyHint === true, "analyze readOnlyHint should be true");
  assert(
    analyzeTool?.annotations?.destructiveHint === false,
    "analyze destructiveHint should be false",
  );
  assert(
    analyzeTool?.annotations?.idempotentHint === true,
    "analyze idempotentHint should be true",
  );
  assert(
    analyzeTool?.annotations?.openWorldHint === false,
    "analyze openWorldHint should be false",
  );
  assert(names.includes("profile"), "tools/list missing profile");
  const profileTool = tools.find((tool) => tool.name === "profile");
  assert(profileTool, "tools/list missing profile tool entry");
  assert(typeof profileTool?.description === "string" && profileTool.description.length > 0, "profile description missing");
  assert(profileTool?.annotations?.readOnlyHint === false, "profile readOnlyHint should be false");
  assert(profileTool?.annotations?.destructiveHint === false, "profile destructiveHint should be false");
  assert(profileTool?.annotations?.idempotentHint === false, "profile idempotentHint should be false");
  assert(profileTool?.annotations?.openWorldHint === true, "profile openWorldHint should be true");
  assert(profileTool?.inputSchema?.type === "object", "profile inputSchema type mismatch");
  assert(
    JSON.stringify(profileTool?.inputSchema?.required ?? []) === JSON.stringify(["root", "command"]),
    `profile required fields mismatch: ${JSON.stringify(profileTool?.inputSchema?.required)}`,
  );
  assert(profileTool?.inputSchema?.properties?.root?.type === "string", "profile root schema mismatch");
  assert(
    profileTool?.inputSchema?.properties?.command?.type === "array" &&
      profileTool?.inputSchema?.properties?.command?.items?.type === "string" &&
      profileTool?.inputSchema?.properties?.command?.minItems === 1,
    "profile command schema mismatch",
  );
  assert(
    profileTool?.inputSchema?.properties?.lang?.type === "string" &&
      profileTool?.inputSchema?.properties?.lang?.default === "auto",
    "profile lang schema/default mismatch",
  );
  assert(
    profileTool?.inputSchema?.properties?.timeout_ms?.type === "integer" &&
      profileTool?.inputSchema?.properties?.timeout_ms?.default === 300000 &&
      profileTool?.inputSchema?.properties?.timeout_ms?.minimum === 1 &&
      profileTool?.inputSchema?.properties?.timeout_ms?.maximum === 3600000,
    "profile timeout_ms schema mismatch",
  );
  assert(
    profileTool?.inputSchema?.properties?.allow_network?.type === "boolean" &&
      profileTool?.inputSchema?.properties?.allow_network?.default === false,
    "profile allow_network schema mismatch",
  );
  assert(profileTool?.inputSchema?.additionalProperties === false, "profile schema should reject additionalProperties");
  assert(
    lockTool?.inputSchema?.properties?.targets?.type === "array",
    "lock schema missing targets",
  );
  assert(lockTool?.annotations?.destructiveHint === true, "lock should be destructive");
  assert(
    gateTool?.inputSchema?.properties?.gate_timeout_ms?.default === 600_000,
    "gate schema missing gate_timeout_ms",
  );
  assert(
    gateTool?.inputSchema?.properties?.gate_timeout_ms?.maximum === 3_600_000,
    "gate_timeout_ms maximum mismatch",
  );
  assert(
    gateTool?.inputSchema?.properties?.build_timeout_ms?.maximum === 3_600_000,
    "build_timeout_ms maximum mismatch",
  );
  assert(
    gateTool?.inputSchema?.properties?.build_matrix?.type === "array",
    "gate schema missing build_matrix",
  );
  assert(
    benchTool?.inputSchema?.properties?.verify?.type === "boolean",
    "bench schema missing boolean verify",
  );
  assert(
    benchTool?.inputSchema?.properties?.verify?.default === false,
    "bench verify default should be false",
  );
  assert(
    benchTool?.inputSchema?.additionalProperties === false,
    "bench schema should reject additionalProperties",
  );
  assert(names.includes("report"), "tools/list missing report");
  assert(names.includes("map"), "tools/list missing map");
  assert(names.includes("rules"), "tools/list missing rules");
  const reportTool = tools.find((tool) => tool.name === "report");
  const mapTool = tools.find((tool) => tool.name === "map");
  const rulesTool = tools.find((tool) => tool.name === "rules");
  const recordTool = tools.find((tool) => tool.name === "record");
  assert(reportTool?.annotations?.readOnlyHint === false, "report readOnlyHint should be false");
  assert(reportTool?.annotations?.destructiveHint === false, "report destructiveHint should be false");
  assert(reportTool?.annotations?.idempotentHint === true, "report idempotentHint should be true");
  assert(reportTool?.annotations?.openWorldHint === true, "report openWorldHint should be true");
  assert(
    JSON.stringify(reportTool?.inputSchema?.required ?? []) === JSON.stringify(["root", "unit"]),
    `report required fields mismatch: ${JSON.stringify(reportTool?.inputSchema?.required)}`,
  );
  assert(reportTool?.inputSchema?.properties?.out?.type === "string", "report schema missing out");
  assert(
    reportTool?.inputSchema?.properties?.min_ms?.default === 200,
    "report min_ms default should be 200",
  );
  assert(
    reportTool?.inputSchema?.properties?.include_evidence?.default === true,
    "report include_evidence default should be true",
  );
  assert(mapTool?.annotations?.readOnlyHint === false, "map readOnlyHint should be false (write is opt-in)");
  assert(mapTool?.annotations?.destructiveHint === false, "map destructiveHint should be false");
  assert(mapTool?.annotations?.idempotentHint === true, "map idempotentHint should be true");
  assert(mapTool?.annotations?.openWorldHint === false, "map openWorldHint should be false");
  assert(mapTool?.inputSchema?.properties?.root?.default === ".", "map root default should be .");
  assert(mapTool?.inputSchema?.properties?.write?.default === false, "map write default should be false");
  assert(mapTool?.inputSchema?.properties?.check?.default === false, "map check default should be false");
  assert(rulesTool?.annotations?.readOnlyHint === false, "rules readOnlyHint should be false (add is opt-in)");
  assert(rulesTool?.annotations?.destructiveHint === true, "rules destructiveHint should be true");
  assert(rulesTool?.annotations?.idempotentHint === true, "rules idempotentHint should be true");
  assert(rulesTool?.annotations?.openWorldHint === false, "rules openWorldHint should be false");
  assert(recordTool?.annotations?.readOnlyHint === false, "record readOnlyHint should be false");
  assert(recordTool?.annotations?.destructiveHint === true, "record destructiveHint should be true");
  assert(recordTool?.annotations?.idempotentHint === false, "record idempotentHint should be false");
  assert(recordTool?.annotations?.openWorldHint === true, "record openWorldHint should be true");
  assert(
    JSON.stringify(rulesTool?.inputSchema?.required ?? []) === JSON.stringify(["root"]),
    `rules required fields mismatch: ${JSON.stringify(rulesTool?.inputSchema?.required)}`,
  );
  assert(rulesTool?.inputSchema?.properties?.add?.type === "array", "rules schema missing add array");
  for (const argName of ["count", "seed", "inputs", "dry_run"]) {
    assert(
      recordTool?.inputSchema?.properties?.[argName],
      `record schema missing ${argName}`,
    );
  }

  const doctor = await request("tools/call", {
    name: "doctor",
    arguments: { root: "." },
  });
  assert(doctor.result?.isError === false, `doctor returned isError: ${textOf(doctor)}`);
  const doctorEnvelope = doctor.result?.structuredContent;
  assert(doctorEnvelope?.schema_version === 1, "doctor envelope schema_version mismatch");
  assert(doctorEnvelope?.ok === true, "doctor envelope not ok");
  assert(doctorEnvelope?.data?.zig, "doctor data.zig missing");
  assert(doctorEnvelope?.data?.sandbox?.tier === "off", "doctor sandbox tier should be off in scaffold");

  const api = await request("tools/call", {
    name: "zig_api",
    arguments: { symbol: "std.heap.ArenaAllocator", limit: 5 },
  });
  const apiEnvelope = api.result?.structuredContent;
  if (hasPinnedZig) {
    assert(api.result?.isError === false, `zig_api returned isError: ${textOf(api)}`);
    assert(apiEnvelope?.ok === true, "zig_api envelope not ok");
    assert(apiEnvelope?.data?.version === "0.17.1", "zig_api version mismatch");
    assert(Array.isArray(apiEnvelope?.data?.matches), "zig_api matches missing");
    assert(apiEnvelope.data.matches.length > 0, "zig_api found no ArenaAllocator match");
    const match = apiEnvelope.data.matches[0];
    assert(match.symbol === "ArenaAllocator", `unexpected symbol: ${match.symbol}`);
    assert(typeof match.signature === "string" && match.signature.includes("ArenaAllocator"), "signature missing");
    assert(
      typeof apiEnvelope.data.bundle_hash === "string" &&
        /^sha256:[0-9a-f]{64}$/.test(apiEnvelope.data.bundle_hash),
      "bundle hash missing or malformed",
    );

    // Exercise the server-side cache path.
    const cached = await request("tools/call", {
      name: "zig_api",
      arguments: { symbol: "std.heap.ArenaAllocator", limit: 5 },
    });
    assert(cached.result?.isError === false, "cached zig_api call failed");
    assert(
      cached.result?.structuredContent?.data?.bundle_hash === apiEnvelope.data.bundle_hash,
      "cached bundle hash changed",
    );

    const searched = await request("tools/call", {
      name: "zig_api",
      arguments: { query: "arena allocator", limit: 3 },
    });
    assert(searched.result?.isError === false, "zig_api query failed");
    assert(
      searched.result?.structuredContent?.data?.matches?.[0]?.symbol === "ArenaAllocator",
      "zig_api natural-language query did not rank ArenaAllocator first",
    );
  } else {
    assert(api.result?.isError === true, "zig_api should fail cleanly without the pinned Zig");
    const expectedCode = hasZig ? "ZA_E_UNSUPPORTED" : "ZA_E_NOT_FOUND";
    assert(apiEnvelope?.error?.code === expectedCode, `expected ${expectedCode}, got ${apiEnvelope?.error?.code}`);
  }

  // analyze: read-only static mapping through the real stdio server.
  const analyzeFixtureRoot = "fixtures/slugify/python";
  const analyzeFixtureAbs = path.resolve(analyzeFixtureRoot);
  const analyzeSnapshotBefore = snapshotTree(analyzeFixtureAbs);
  const analyzeSchemaDir = fs.mkdtempSync(path.join(os.tmpdir(), "za-analyze-schema-"));
  try {
    let analyzeSchemaIndex = 0;
    const validateAnalyzeData = (label, data) => {
      analyzeSchemaIndex += 1;
      const dataPath = path.join(analyzeSchemaDir, `case-${analyzeSchemaIndex}.json`);
      fs.writeFileSync(dataPath, JSON.stringify(data, null, 2) + "\n");
      const schemaCheck = spawnSync(
        pythonExe,
        ["tests/validate_analyze.py", "schemas/analyze.result.schema.json", dataPath],
        { cwd: process.cwd(), encoding: "utf8" },
      );
      assert(
        schemaCheck.status === 0,
        `analyze schema failed for ${label}: ${schemaCheck.stdout}${schemaCheck.stderr}`,
      );
      console.log(`analyze schema [${label}]: ${schemaCheck.stdout.trim()}`);
    };
    const analyzeSuccess = async (label, args) => {
      const response = await request("tools/call", { name: "analyze", arguments: args });
      assert(
        response.result?.isError === false,
        `${label}: analyze returned isError: ${textOf(response)}`,
      );
      const envelope = response.result?.structuredContent;
      assert(envelope?.schema_version === 1, `${label}: analyze envelope schema_version mismatch`);
      assert(envelope?.ok === true, `${label}: analyze envelope not ok`);
      validateAnalyzeData(label, envelope.data);
      return envelope.data;
    };
    const expectAnalyzeError = async (label, args, code) => {
      const response = await request("tools/call", { name: "analyze", arguments: args });
      assert(
        response.result?.isError === true,
        `${label}: expected isError true, got ${textOf(response)}`,
      );
      const envelope = response.result?.structuredContent;
      assert(envelope?.ok === false, `${label}: expected envelope ok=false`);
      assert(
        envelope?.error?.code === code,
        `${label}: expected ${code}, got ${envelope?.error?.code}`,
      );
    };

    const analyzeRootData = await analyzeSuccess("root", { root: analyzeFixtureRoot });
    const analyzeRootUnits = analyzeRootData?.units ?? [];
    const analyzeSlugifyUnit = analyzeRootUnits.find((unit) => unit.id === "slugify");
    assert(analyzeSlugifyUnit, "analyze root did not return unit id 'slugify'");
    const analyzeSlugifyExport = analyzeSlugifyUnit.exports?.find((entry) => entry.name === "slugify");
    assert(analyzeSlugifyExport, "analyze slugify unit missing export 'slugify'");
    assert(
      JSON.stringify(analyzeSlugifyExport.args) === JSON.stringify(["str"]),
      `analyze slugify args mismatch: ${JSON.stringify(analyzeSlugifyExport.args)}`,
    );
    assert(
      analyzeSlugifyExport.returns === "str",
      `analyze slugify returns mismatch: ${analyzeSlugifyExport.returns}`,
    );
    assert(analyzeSlugifyExport.bridgeable === true, "analyze slugify export should be bridgeable");
    assert(
      Array.isArray(analyzeSlugifyUnit.tests) && analyzeSlugifyUnit.tests.includes("test_slugify.py"),
      `analyze slugify tests missing test_slugify.py: ${JSON.stringify(analyzeSlugifyUnit.tests)}`,
    );
    assert(
      Array.isArray(analyzeRootData.start_here) && analyzeRootData.start_here.includes("slugify"),
      `analyze start_here missing slugify: ${JSON.stringify(analyzeRootData.start_here)}`,
    );
    for (const unit of analyzeRootUnits) {
      assert(
        typeof unit.bridge === "string" && unit.bridge.length > 0,
        `analyze unit ${unit.id} bridge must be a non-empty string`,
      );
    }
    const analyzeSlugifyRisks = analyzeSlugifyUnit.risks ?? [];
    assert(analyzeSlugifyRisks.length > 0, "analyze slugify unit should report fixture risks");
    for (const risk of analyzeSlugifyRisks) {
      assert(
        Number.isInteger(risk.line) && risk.line >= 1,
        `analyze risk ${risk.id} line must be >= 1, got ${risk.line}`,
      );
      const sourceLine = fixtureLineAt(
        analyzeFixtureRoot,
        risk.file,
        risk.line,
        `analyze risk ${risk.id}`,
      );
      const patternMatch = typeof risk.note === "string" ? / \('(.+)'\)$/.exec(risk.note) : null;
      if (patternMatch) {
        assert(
          sourceLine.includes(patternMatch[1]),
          `analyze risk ${risk.id} line ${risk.line} does not contain '${patternMatch[1]}': ${sourceLine}`,
        );
      }
    }

    const analyzeRepeatData = await analyzeSuccess("determinism", {
      root: analyzeFixtureRoot,
    });
    assert(
      JSON.stringify(analyzeRepeatData) === JSON.stringify(analyzeRootData),
      "analyze repeated call returned different data",
    );

    const analyzeNoTestsData = await analyzeSuccess("include_tests=false", {
      root: analyzeFixtureRoot,
      include_tests: false,
    });
    const analyzeNoTestsUnit = (analyzeNoTestsData?.units ?? []).find(
      (unit) => unit.id === "slugify",
    );
    assert(analyzeNoTestsUnit, "analyze include_tests=false still should find slugify unit");
    const analyzeNoTestsEntries = analyzeNoTestsUnit.tests ?? [];
    assert(
      Array.isArray(analyzeNoTestsEntries) && analyzeNoTestsEntries.length === 0,
      `analyze include_tests=false should omit test entries: ${JSON.stringify(analyzeNoTestsUnit.tests)}`,
    );

    const analyzeGlobsData = await analyzeSuccess("unit_globs", {
      root: analyzeFixtureRoot,
      unit_globs: ["slugify.py"],
    });
    const analyzeGlobUnits = analyzeGlobsData?.units ?? [];
    assert(
      analyzeGlobUnits.length === 1,
      `analyze unit_globs should return 1 unit, got ${analyzeGlobUnits.length}`,
    );
    assert(
      analyzeGlobUnits[0]?.id === "slugify" && analyzeGlobUnits[0]?.path === "slugify.py",
      `analyze unit_globs returned unexpected unit: ${JSON.stringify(analyzeGlobUnits[0])}`,
    );

    assert(
      analyzeRootUnits.length > 1,
      "analyze fixture root should have more than one unit to exercise max_units",
    );
    const analyzeMaxData = await analyzeSuccess("max_units", {
      root: analyzeFixtureRoot,
      max_units: 1,
    });
    assert(
      Array.isArray(analyzeMaxData?.units) && analyzeMaxData.units.length === 1,
      `analyze max_units=1 should return 1 unit, got ${analyzeMaxData?.units?.length}`,
    );
    assert(
      Array.isArray(analyzeMaxData.warnings) &&
        analyzeMaxData.warnings.some((warning) => warning?.code === "truncated"),
      `analyze max_units=1 missing truncated warning: ${JSON.stringify(analyzeMaxData.warnings)}`,
    );

    const analyzeUnsupportedData = await analyzeSuccess("lang=rust", {
      root: analyzeFixtureRoot,
      lang: "rust",
    });
    assert(
      Array.isArray(analyzeUnsupportedData?.units) && analyzeUnsupportedData.units.length === 0,
      `analyze lang=rust should return no units, got ${analyzeUnsupportedData?.units?.length}`,
    );
    assert(
      Array.isArray(analyzeUnsupportedData.warnings) &&
        analyzeUnsupportedData.warnings.some(
          (warning) => warning?.code === "unsupported_language",
        ),
      `analyze lang=rust missing unsupported_language warning: ${JSON.stringify(analyzeUnsupportedData.warnings)}`,
    );

    await expectAnalyzeError("missing root", {}, "ZA_E_USAGE");
    await expectAnalyzeError(
      "unknown argument",
      { root: analyzeFixtureRoot, bogus: true },
      "ZA_E_USAGE",
    );
    const analyzeMissingRoot = `${analyzeFixtureRoot}/__za_missing_root__`;
    assert(
      !fs.existsSync(path.resolve(analyzeMissingRoot)),
      `analyze missing-root fixture unexpectedly exists: ${analyzeMissingRoot}`,
    );
    await expectAnalyzeError(
      "nonexistent root",
      { root: analyzeMissingRoot },
      "ZA_E_NOT_FOUND",
    );

    const analyzeRootDotData = await analyzeSuccess("root=.", { root: "." });
    assert(
      Array.isArray(analyzeRootDotData?.units) && analyzeRootDotData.units.length > 0,
      "analyze root '.' should return repository units",
    );
    const analyzeAbsInsideRoot = path.resolve(analyzeFixtureRoot);
    const analyzeAbsInsideData = await analyzeSuccess("root=abs-inside", {
      root: analyzeAbsInsideRoot,
    });
    assert(
      Array.isArray(analyzeAbsInsideData?.units) &&
        analyzeAbsInsideData.units.some((unit) => unit.id === "slugify"),
      "analyze absolute root inside workspace should include slugify",
    );

    await expectAnalyzeError("outside relative root", { root: "../.." }, "ZA_E_USAGE");
    const analyzeOutsideDir = fs.mkdtempSync(path.join(os.tmpdir(), "za-analyze-outside-"));
    try {
      const outsideRelative = path.relative(
        path.resolve(process.cwd()),
        path.resolve(analyzeOutsideDir),
      );
      assert(
        outsideRelative.startsWith("..") || path.isAbsolute(outsideRelative),
        `outside temp dir is unexpectedly inside workspace: ${analyzeOutsideDir}`,
      );
      fs.writeFileSync(
        path.join(analyzeOutsideDir, "outside.py"),
        "def outside(value: str) -> str:\n    return value\n",
      );
      await expectAnalyzeError(
        "outside absolute root",
        { root: path.resolve(analyzeOutsideDir) },
        "ZA_E_USAGE",
      );
    } finally {
      fs.rmSync(analyzeOutsideDir, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
    }

    const analyzeGlobRoot = "fixtures/slugify";
    const analyzeStarData = await analyzeSuccess("glob *.py", {
      root: analyzeGlobRoot,
      unit_globs: ["*.py"],
    });
    const analyzeStarUnits = analyzeStarData?.units ?? [];
    assert(
      analyzeStarUnits.length === 1 &&
        analyzeStarUnits[0]?.id === "diff" &&
        analyzeStarUnits[0]?.path === "diff.py",
      `glob *.py should match only diff.py: ${JSON.stringify(analyzeStarUnits)}`,
    );
    const analyzePythonGlobData = await analyzeSuccess("glob python/*.py", {
      root: analyzeGlobRoot,
      unit_globs: ["python/*.py"],
    });
    const analyzeBackslashGlobData = await analyzeSuccess("glob python\\*.py", {
      root: analyzeGlobRoot,
      unit_globs: ["python\\*.py"],
    });
    const analyzeDoubleStarData = await analyzeSuccess("glob **/*.py", {
      root: analyzeGlobRoot,
      unit_globs: ["**/*.py"],
    });
    const unitKeys = (data) =>
      (data?.units ?? []).map((unit) => `${unit.id}:${unit.path}`).sort();
    const expectedPythonUnits = ["driver:python/driver.py", "slugify:python/slugify.py"];
    assert(
      JSON.stringify(unitKeys(analyzePythonGlobData)) === JSON.stringify(expectedPythonUnits),
      `glob python/*.py units mismatch: ${JSON.stringify(unitKeys(analyzePythonGlobData))}`,
    );
    assert(
      JSON.stringify(unitKeys(analyzeBackslashGlobData)) === JSON.stringify(expectedPythonUnits),
      `glob python\\*.py units mismatch: ${JSON.stringify(unitKeys(analyzeBackslashGlobData))}`,
    );
    const analyzeDoubleStarPaths = (analyzeDoubleStarData?.units ?? [])
      .map((unit) => unit.path)
      .sort();
    assert(
      analyzeDoubleStarPaths.length >= expectedPythonUnits.length,
      `glob **/*.py should match at least the python/*.py units: ${JSON.stringify(analyzeDoubleStarPaths)}`,
    );
    for (const expectedPath of ["python/driver.py", "python/slugify.py", "diff.py"]) {
      assert(
        analyzeDoubleStarPaths.includes(expectedPath),
        `glob **/*.py missing ${expectedPath}: ${JSON.stringify(analyzeDoubleStarPaths)}`,
      );
    }

    const analyzeTempParent = path.join(process.cwd(), ".zig-anything", "tmp");
    const analyzeTempParentExisted = fs.existsSync(analyzeTempParent);
    let analyzeTempProject = null;
    try {
      fs.mkdirSync(analyzeTempParent, { recursive: true });
      analyzeTempProject = fs.mkdtempSync(path.join(analyzeTempParent, "analyze-e2e-"));
      fs.mkdirSync(path.join(analyzeTempProject, ".venv"), { recursive: true });
      fs.writeFileSync(
        path.join(analyzeTempProject, ".venv", "ignored.py"),
        "def leaked(value: str) -> str:\n    return value\n",
      );
      const analyzeTempSource = `import readline
from itertools import repeat

# fence marker: """ and text.lower() in a comment must not be scanned
FENCE = '"""'

"""Module docstring with value.lower() and value.encode("ascii") as plain text."""

def multiline(
    value: str,
    count: int,
) -> str:
    return value * count

async def async_multiline(
    left: int,
    right: bool,
) -> str:
    return str(left) if right else ""

class Widget(
    object,
):
    pass

def risky(
    value: str,
) -> str:
    return value.lower()
`;
      fs.writeFileSync(path.join(analyzeTempProject, "sample.py"), analyzeTempSource);
      const analyzeTempRel = path
        .relative(process.cwd(), analyzeTempProject)
        .split(path.sep)
        .join("/");
      assert(
        analyzeTempRel.startsWith(".zig-anything/tmp/analyze-e2e-"),
        `unexpected analyze temp project path: ${analyzeTempRel}`,
      );
      const analyzeTempData = await analyzeSuccess("temp project", { root: analyzeTempRel });
      const analyzeTempUnits = analyzeTempData?.units ?? [];
      assert(
        analyzeTempUnits.length === 1 && analyzeTempUnits[0]?.path === "sample.py",
        `temp project should analyze only sample.py: ${JSON.stringify(analyzeTempUnits)}`,
      );
      const analyzeTempUnit = analyzeTempUnits[0];
      const analyzeTempExports = analyzeTempUnit.exports ?? [];
      const tempExport = (name) => analyzeTempExports.find((entry) => entry.name === name);
      const analyzeMultiline = tempExport("multiline");
      assert(analyzeMultiline, "temp project missing multi-line export 'multiline'");
      assert(
        JSON.stringify(analyzeMultiline.args) === JSON.stringify(["str", "int"]) &&
          analyzeMultiline.returns === "str" &&
          analyzeMultiline.bridgeable === true,
        `temp project multi-line signature mismatch: ${JSON.stringify(analyzeMultiline)}`,
      );
      const analyzeAsyncMultiline = tempExport("async_multiline");
      assert(analyzeAsyncMultiline, "temp project missing async multi-line export 'async_multiline'");
      assert(
        JSON.stringify(analyzeAsyncMultiline.args) === JSON.stringify(["int", "bool"]) &&
          analyzeAsyncMultiline.returns === "str" &&
          analyzeAsyncMultiline.bridgeable === true,
        `temp project async multi-line signature mismatch: ${JSON.stringify(analyzeAsyncMultiline)}`,
      );
      const analyzeWidget = tempExport("Widget");
      assert(
        analyzeWidget && analyzeWidget.kind === "class" && analyzeWidget.bridgeable === false,
        `temp project multi-line class export mismatch: ${JSON.stringify(analyzeWidget)}`,
      );
      const analyzeRiskyExport = tempExport("risky");
      assert(
        analyzeRiskyExport &&
          JSON.stringify(analyzeRiskyExport.args) === JSON.stringify(["str"]) &&
          analyzeRiskyExport.returns === "str" &&
          analyzeRiskyExport.bridgeable === true,
        `temp project risky export mismatch: ${JSON.stringify(analyzeRiskyExport)}`,
      );
      assert(
        analyzeTempExports.length === 4,
        `temp project expected 4 exports, got ${analyzeTempExports.length}: ${JSON.stringify(analyzeTempExports)}`,
      );
      const analyzeTempRisks = analyzeTempUnit.risks ?? [];
      assert(
        analyzeTempRisks.length === 1 && analyzeTempRisks[0]?.id === "unicode-case",
        `temp project expected only real unicode-case risk: ${JSON.stringify(analyzeTempRisks)}`,
      );
      const analyzeTempRisk = analyzeTempRisks[0];
      assert(
        analyzeTempRisk.file === "sample.py",
        `temp project risk file mismatch: ${analyzeTempRisk.file}`,
      );
      const expectedRiskLine =
        analyzeTempSource.split("\n").findIndex((line) => line.includes("return value.lower()")) + 1;
      assert(
        analyzeTempRisk.line === expectedRiskLine,
        `temp project risk line mismatch: expected ${expectedRiskLine}, got ${analyzeTempRisk.line}`,
      );
      const analyzeRiskSourceLine = fixtureLineAt(
        analyzeTempProject,
        analyzeTempRisk.file,
        analyzeTempRisk.line,
        "analyze temp risk",
      );
      assert(
        analyzeRiskSourceLine.includes("value.lower()"),
        `temp project risk line does not contain value.lower(): ${analyzeRiskSourceLine}`,
      );
      assert(
        !analyzeTempRisks.some((risk) => risk.id === "regex"),
        `import readline/from itertools import repeat should not be flagged as regex: ${JSON.stringify(analyzeTempRisks)}`,
      );
    } finally {
      if (analyzeTempProject) {
        fs.rmSync(analyzeTempProject, {
          recursive: true,
          force: true,
          maxRetries: 10,
          retryDelay: 100,
        });
      }
      if (!analyzeTempParentExisted) {
        try {
          if (
            fs.existsSync(analyzeTempParent) &&
            fs.readdirSync(analyzeTempParent).length === 0
          ) {
            fs.rmdirSync(analyzeTempParent);
          }
        } catch {}
      }
    }

    const analyzeSnapshotAfter = snapshotTree(analyzeFixtureAbs);
    assert(
      JSON.stringify(analyzeSnapshotBefore) === JSON.stringify(analyzeSnapshotAfter),
      `analyze modified fixture tree:\nbefore=${JSON.stringify(analyzeSnapshotBefore)}\nafter=${JSON.stringify(analyzeSnapshotAfter)}`,
    );
  } finally {
    fs.rmSync(analyzeSchemaDir, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
  }

  // report / map / rules: MCP E2E on isolated temp workspaces (no repo writes).
  {
    const featureSchemaDir = fs.mkdtempSync(path.join(os.tmpdir(), "za-feature-schema-"));
    const featureRootA = fs.mkdtempSync(path.join(os.tmpdir(), "za-feature-a-"));
    const featureRootB = fs.mkdtempSync(path.join(os.tmpdir(), "za-feature-b-"));
    const featureRootC = fs.mkdtempSync(path.join(os.tmpdir(), "za-feature-c-"));
    const featureRootD = fs.mkdtempSync(path.join(os.tmpdir(), "za-feature-d-"));
    const featureRootE = fs.mkdtempSync(path.join(os.tmpdir(), "za-feature-e-"));
    const featureRulesRoot = fs.mkdtempSync(path.join(os.tmpdir(), "za-feature-rules-"));
    const featureProfileRoot = fs.mkdtempSync(path.join(os.tmpdir(), "za-feature-profile-"));
    const featureProfileOutside = fs.mkdtempSync(path.join(os.tmpdir(), "za-feature-profile-outside-"));
    const featureProfileShadowRoot = fs.mkdtempSync(path.join(os.tmpdir(), "za-feature-profile-shadow-"));
    const featurePortName = process.platform === "win32" ? "slugify-port.exe" : "slugify-port";
    const featureEchoPortName = process.platform === "win32" ? "echo-port.exe" : "echo-port";
    const populateFeatureWorkspace = (root) => {
      const copyFile = (rel) => {
        const source = path.join(process.cwd(), ...rel.split("/"));
        const target = path.join(root, ...rel.split("/"));
        fs.mkdirSync(path.dirname(target), { recursive: true });
        fs.copyFileSync(source, target);
      };
      const copyDir = (rel) => {
        const source = path.join(process.cwd(), ...rel.split("/"));
        const target = path.join(root, ...rel.split("/"));
        fs.mkdirSync(path.dirname(target), { recursive: true });
        fs.cpSync(source, target, {
          recursive: true,
          filter: (entry) => path.basename(entry) !== "__pycache__",
        });
      };
      for (const dir of ["fixtures/slugify/python", "fixtures/echo/python"]) copyDir(dir);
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
        copyFile(rel);
      }
      for (const [rel, bytes] of [
        [`fixtures/slugify/zig/zig-out/bin/${featurePortName}`, "placeholder slugify port\n"],
        [`fixtures/echo/zig/zig-out/bin/${featureEchoPortName}`, "placeholder echo port\n"],
      ]) {
        const target = path.join(root, ...rel.split("/"));
        fs.mkdirSync(path.dirname(target), { recursive: true });
        fs.writeFileSync(target, bytes);
      }
    };
    try {
      populateFeatureWorkspace(featureRootA);
      populateFeatureWorkspace(featureRootB);
      populateFeatureWorkspace(featureRootC);
      populateFeatureWorkspace(featureRootD);
      populateFeatureWorkspace(featureRootE);

      let featureSchemaIndex = 0;
      const featureValidate = (label, schemaRel, data) => {
        featureSchemaIndex += 1;
        const dataPath = path.join(featureSchemaDir, `case-${featureSchemaIndex}.json`);
        fs.writeFileSync(dataPath, JSON.stringify(data, null, 2) + "\n");
        const schemaCheck = spawnSync(
          pythonExe,
          ["tests/validate_result.py", schemaRel, dataPath, label],
          { cwd: process.cwd(), encoding: "utf8" },
        );
        assert(
          schemaCheck.status === 0,
          `feature schema failed for ${label}: ${schemaCheck.stdout}${schemaCheck.stderr}`,
        );
        console.log(`feature schema: ${schemaCheck.stdout.trim()}`);
      };
      const featureValidateProfile = (label, data) => {
        featureSchemaIndex += 1;
        const dataPath = path.join(featureSchemaDir, `profile-${featureSchemaIndex}.json`);
        fs.writeFileSync(dataPath, JSON.stringify(data, null, 2) + "\n");
        const schemaCheck = spawnSync(
          pythonExe,
          [
            "tests/validate_profile.py",
            "schemas/profile.result.schema.json",
            dataPath,
            label,
          ],
          { cwd: process.cwd(), encoding: "utf8" },
        );
        assert(
          schemaCheck.status === 0,
          `profile schema failed for ${label}: ${schemaCheck.stdout}${schemaCheck.stderr}`,
        );
        console.log(`profile schema [${label}]: ${schemaCheck.stdout.trim()}`);
      };
      const featureCall = async (label, toolName, args) => {
        const response = await request("tools/call", { name: toolName, arguments: args });
        assert(
          response.result?.isError === false,
          `${label}: ${toolName} returned isError: ${textOf(response)}`,
        );
        const envelope = response.result?.structuredContent;
        assert(envelope?.schema_version === 1, `${label}: envelope schema_version mismatch`);
        assert(envelope?.ok === true, `${label}: envelope not ok`);
        return envelope.data;
      };
      const featureError = async (label, toolName, args, code) => {
        const response = await request("tools/call", { name: toolName, arguments: args });
        assert(
          response.result?.isError === true,
          `${label}: expected isError true, got ${textOf(response)}`,
        );
        const envelope = response.result?.structuredContent;
        assert(envelope?.ok === false, `${label}: expected envelope ok=false`);
        assert(
          envelope?.error?.code === code,
          `${label}: expected ${code}, got ${envelope?.error?.code}`,
        );
        return envelope.error;
      };

      // rules: read empty, append, skip exact duplicates, trim, atomic rewrite.
      const featureRulesPath = path.join(featureRulesRoot, "zig", "RULES.md");
      const featureRulesEmpty = await featureCall("rules empty", "rules", { root: featureRulesRoot });
      assert(
        Array.isArray(featureRulesEmpty?.rules) && featureRulesEmpty.rules.length === 0,
        `empty rules mismatch: ${JSON.stringify(featureRulesEmpty)}`,
      );
      assert(featureRulesEmpty?.path === "zig/RULES.md", `rules path mismatch: ${featureRulesEmpty?.path}`);
      assert(
        featureRulesEmpty?.added === 0 && featureRulesEmpty?.skipped_duplicates === 0,
        "empty rules added/skipped mismatch",
      );
      assert(!fs.existsSync(featureRulesPath), "rules read on empty root should not create zig/RULES.md");
      featureValidate("rules empty", "schemas/rules.result.schema.json", featureRulesEmpty);

      const featureRuleOne = "Dates print in the local timezone, not UTC.";
      const featureRuleTwo = "An empty input prints nothing and exits 0.";
      const featureRulesAdd = await featureCall("rules add", "rules", {
        root: featureRulesRoot,
        add: [featureRuleOne, `  ${featureRuleTwo}  `, featureRuleOne],
      });
      assert(
        JSON.stringify(featureRulesAdd?.rules) === JSON.stringify([featureRuleOne, featureRuleTwo]),
        `rules add mismatch: ${JSON.stringify(featureRulesAdd?.rules)}`,
      );
      assert(
        featureRulesAdd?.added === 2 && featureRulesAdd?.skipped_duplicates === 1,
        `rules add counts mismatch: ${JSON.stringify(featureRulesAdd)}`,
      );
      featureValidate("rules add", "schemas/rules.result.schema.json", featureRulesAdd);
      const featureRulesBackup = `${featureRulesPath}.bak`;
      assert(
        !fs.existsSync(featureRulesBackup),
        "first rules write should not create a backup when no prior file exists",
      );
      const featureRulesBytes = fs.readFileSync(featureRulesPath, "utf8");
      assert(featureRulesBytes.startsWith("# Project rules"), "rules file missing header");
      assert(featureRulesBytes.includes(`- ${featureRuleOne}\n`), "rules file missing rule one");
      assert(featureRulesBytes.includes(`- ${featureRuleTwo}\n`), "rules file missing trimmed rule two");

      const featureRulesDuplicate = await featureCall("rules duplicate", "rules", {
        root: featureRulesRoot,
        add: [featureRuleTwo],
      });
      assert(
        featureRulesDuplicate?.added === 0 && featureRulesDuplicate?.skipped_duplicates === 1,
        "duplicate-only rules add should skip",
      );
      assert(
        fs.readFileSync(featureRulesPath, "utf8") === featureRulesBytes,
        "duplicate-only rules add changed zig/RULES.md",
      );
      assert(
        !fs.existsSync(featureRulesBackup),
        "duplicate-only rules add should not write a backup",
      );
      const featureRuleThree = "Trailing whitespace is trimmed.";
      const featureRulesMore = await featureCall("rules append", "rules", {
        root: featureRulesRoot,
        add: [featureRuleTwo, featureRuleThree],
      });
      assert(
        JSON.stringify(featureRulesMore?.rules) ===
          JSON.stringify([featureRuleOne, featureRuleTwo, featureRuleThree]),
        `rules append mismatch: ${JSON.stringify(featureRulesMore?.rules)}`,
      );
      assert(
        featureRulesMore?.added === 1 && featureRulesMore?.skipped_duplicates === 1,
        "rules append counts mismatch",
      );
      featureValidate("rules append", "schemas/rules.result.schema.json", featureRulesMore);
      assert(fs.existsSync(featureRulesBackup), "rules append should back up the previous RULES.md");
      assert(
        fs.readFileSync(featureRulesBackup, "utf8") === featureRulesBytes,
        "RULES.md.bak should contain the pre-overwrite bytes",
      );

      const featureRulesBeforeReject = fs.readFileSync(featureRulesPath, "utf8");
      const featureRulesBackupBeforeReject = fs.readFileSync(featureRulesBackup, "utf8");
      for (const [label, badRule] of [
        ["rules newline", "Rule with\n- forged bullet"],
        ["rules carriage return", "Rule with\r- forged bullet"],
      ]) {
        await featureError(label, "rules", { root: featureRulesRoot, add: [badRule] }, "ZA_E_USAGE");
      }
      assert(
        fs.readFileSync(featureRulesPath, "utf8") === featureRulesBeforeReject,
        "rejected newline rules changed zig/RULES.md",
      );
      assert(
        fs.readFileSync(featureRulesBackup, "utf8") === featureRulesBackupBeforeReject,
        "rejected newline rules changed zig/RULES.md.bak",
      );
      const featureRulesTooMany = Array.from(
        { length: 257 },
        (_, index) => `Generated rule ${index}`,
      );
      await featureError(
        "rules add cap",
        "rules",
        { root: featureRulesRoot, add: featureRulesTooMany },
        "ZA_E_USAGE",
      );
      assert(
        fs.readFileSync(featureRulesPath, "utf8") === featureRulesBeforeReject,
        "rejected oversized rules batch changed zig/RULES.md",
      );
      assert(
        fs.readFileSync(featureRulesBackup, "utf8") === featureRulesBackupBeforeReject,
        "rejected oversized rules batch changed zig/RULES.md.bak",
      );
      await featureError("rules missing root", "rules", {}, "ZA_E_USAGE");
      await featureError(
        "rules bad add type",
        "rules",
        { root: featureRulesRoot, add: "not-an-array" },
        "ZA_E_USAGE",
      );
      await featureError(
        "rules blank add entry",
        "rules",
        { root: featureRulesRoot, add: ["   "] },
        "ZA_E_USAGE",
      );
      await featureError(
        "rules missing root dir",
        "rules",
        { root: path.join(featureRulesRoot, "missing-root") },
        "ZA_E_NOT_FOUND",
      );

      // map: read-only status, optional write, stale check.
      const featureMapSnapshot = snapshotTree(featureRootA);
      const featureMap = await featureCall("map clean", "map", { root: featureRootA });
      assert(
        JSON.stringify(snapshotTree(featureRootA)) === JSON.stringify(featureMapSnapshot),
        "map without write modified the workspace",
      );
      assert(
        Array.isArray(featureMap?.units) && featureMap.units.length === 4,
        `map units mismatch: ${JSON.stringify(featureMap?.units)}`,
      );
      const featureMapUnits = new Map(featureMap.units.map((unit) => [unit.id, unit]));
      for (const [unitId, caseTotal] of [
        ["slugify", 21],
        ["echo", 5],
        ["echo-bool", 5],
        ["echo-float", 7],
      ]) {
        const unit = featureMapUnits.get(unitId);
        assert(unit, `map missing unit ${unitId}`);
        assert(unit.status === "enabled", `map ${unitId} status mismatch: ${unit.status}`);
        assert(unit.proof_level === "L5", `map ${unitId} proof_level mismatch: ${unit.proof_level}`);
        assert(unit.stale === false, `map ${unitId} should not be stale`);
        assert(unit.fallback === false, `map ${unitId} should not be fallback`);
        assert(unit.gate === "pass", `map ${unitId} gate mismatch: ${unit.gate}`);
        assert(
          unit.cases?.passed === caseTotal && unit.cases?.total === caseTotal,
          `map ${unitId} cases mismatch: ${JSON.stringify(unit.cases)}`,
        );
        assert(Array.isArray(unit.kept) && unit.kept.length === 0, `map ${unitId} kept mismatch`);
        assert(typeof unit.source === "string" && unit.source.length > 0, `map ${unitId} source missing`);
        assert(typeof unit.port === "string" && unit.port.length > 0, `map ${unitId} port missing`);
      }
      assert(featureMap?.app?.pure_zig === true, "map clean pure_zig should be true");
      assert(featureMap?.app?.fallback_rate === 0, "map clean fallback_rate should be 0");
      assert(
        Array.isArray(featureMap?.changed_upstream) && featureMap.changed_upstream.length === 0,
        "map clean changed_upstream should be empty",
      );
      assert(
        Array.isArray(featureMap?.next) && featureMap.next.length === 0,
        "map clean next should be empty",
      );
      featureValidate("map clean", "schemas/map.result.schema.json", featureMap);

      const featureMapPath = path.join(featureRootA, "zig", "PORT_MAP.md");
      const featureMapBackupPath = `${featureMapPath}.bak`;
      assert(!fs.existsSync(featureMapPath), "PORT_MAP.md should not exist before map write");
      const featureMapWrite = await featureCall("map write", "map", {
        root: featureRootA,
        write: true,
      });
      assert(fs.existsSync(featureMapPath), "map write did not create zig/PORT_MAP.md");
      assert(
        !fs.existsSync(featureMapBackupPath),
        "first map write should not create PORT_MAP.md.bak when no prior file exists",
      );
      const featureMapMarkdown = fs.readFileSync(featureMapPath, "utf8");
      assert(featureMapMarkdown.startsWith("# Port map\n"), "PORT_MAP.md header mismatch");
      assert(
        featureMapMarkdown.includes(
          "| Unit | Source | Port | Status | Proof | Cases | Gate | Stale | Fallback |",
        ),
        "PORT_MAP.md table header missing",
      );
      for (const unitId of ["slugify", "echo", "echo-bool", "echo-float"]) {
        assert(featureMapMarkdown.includes(`| ${unitId} |`), `PORT_MAP.md missing ${unitId}`);
      }
      assert(
        JSON.stringify(featureMapWrite) === JSON.stringify(featureMap),
        "map write data should match read-only map data",
      );
      featureValidate("map write", "schemas/map.result.schema.json", featureMapWrite);
      await featureCall("map write repeat", "map", { root: featureRootA, write: true });
      assert(
        fs.readFileSync(featureMapPath, "utf8") === featureMapMarkdown,
        "map write output is not deterministic",
      );
      assert(
        fs.existsSync(featureMapBackupPath),
        "map write repeat should back up the previous zig/PORT_MAP.md",
      );
      assert(
        fs.readFileSync(featureMapBackupPath, "utf8") === featureMapMarkdown,
        "PORT_MAP.md.bak should contain the pre-overwrite markdown",
      );
      const featureMapCheckClean = await featureCall("map check clean", "map", {
        root: featureRootA,
        check: true,
      });
      assert(
        Array.isArray(featureMapCheckClean?.changed_upstream) &&
          featureMapCheckClean.changed_upstream.length === 0,
        "map check clean should report no changed_upstream",
      );

      fs.appendFileSync(
        path.join(featureRootB, "fixtures", "slugify", "python", "slugify.py"),
        "\n# feature stale probe\n",
      );
      const featureMapStale = await featureCall("map stale", "map", { root: featureRootB });
      assert(
        JSON.stringify(featureMapStale?.changed_upstream) === JSON.stringify(["slugify"]),
        `map stale changed_upstream mismatch: ${JSON.stringify(featureMapStale?.changed_upstream)}`,
      );
      const featureStaleSlugify = (featureMapStale?.units ?? []).find((unit) => unit.id === "slugify");
      assert(featureStaleSlugify?.stale === true, "map stale slugify unit should be stale");
      assert(featureStaleSlugify?.proof_level === "L0", "map stale slugify proof_level should be L0");
      assert(
        featureMapStale?.app?.pure_zig === false,
        "map stale pure_zig should be false",
      );
      assert(
        Array.isArray(featureMapStale?.next) && featureMapStale.next.includes("slugify"),
        `map stale next should include slugify: ${JSON.stringify(featureMapStale?.next)}`,
      );
      featureValidate("map stale", "schemas/map.result.schema.json", featureMapStale);
      await featureError("map check stale", "map", { root: featureRootB, check: true }, "ZA_E_STALE");
      await featureError(
        "map bad write type",
        "map",
        { root: featureRootA, write: "yes" },
        "ZA_E_USAGE",
      );
      await featureError(
        "map missing root",
        "map",
        { root: path.join(featureRootA, "missing-root") },
        "ZA_E_NOT_FOUND",
      );

      // report: deterministic artifacts from existing evidence, options, stale/missing honesty.
      const featureRecordedPath = path.join(
        featureRootA,
        "fixtures",
        "slugify",
        "cases",
        "cases.recorded.jsonl",
      );
      const featureGatePath = path.join(
        featureRootA,
        "fixtures",
        "slugify",
        "evidence",
        "gate.json",
      );
      const featureRecordedBytes = fs.readFileSync(featureRecordedPath);
      const featureGateBytes = fs.readFileSync(featureGatePath);
      const featureFirstRecorded = JSON.parse(
        featureRecordedBytes.toString("utf8").trim().split(/\r?\n/)[0],
      );
      const featureReport = await featureCall("report", "report", {
        root: featureRootA,
        unit: "slugify",
        out: "out/report",
      });
      assert(featureReport?.unit === "slugify", `report unit mismatch: ${featureReport?.unit}`);
      assert(featureReport?.report === "out/report/REPORT.md", `report path mismatch: ${featureReport?.report}`);
      assert(featureReport?.card === "out/report/card.svg", `report card mismatch: ${featureReport?.card}`);
      assert(
        featureReport?.evidence === "out/report/EVIDENCE.json",
        `report evidence path mismatch: ${featureReport?.evidence}`,
      );
      assert(featureReport?.proof_level === "L5", `report proof_level mismatch: ${featureReport?.proof_level}`);
      assert(
        featureReport?.cases?.passed === 21 && featureReport?.cases?.total === 21,
        `report cases mismatch: ${JSON.stringify(featureReport?.cases)}`,
      );
      assert(
        featureReport?.fuzz?.generated === 0 && featureReport?.fuzz?.mismatches === 0,
        `report fuzz mismatch: ${JSON.stringify(featureReport?.fuzz)}`,
      );
      assert(
        featureReport?.bench?.verdict === "not_run" &&
          featureReport?.bench?.per_call === null &&
          featureReport?.bench?.batch === null,
        `report bench mismatch: ${JSON.stringify(featureReport?.bench)}`,
      );
      assert(
        featureReport?.binary?.bytes > 0 && featureReport?.binary?.static === false,
        `report binary mismatch: ${JSON.stringify(featureReport?.binary)}`,
      );
      featureValidate("report", "schemas/report.result.schema.json", featureReport);

      const featureReportPaths = [
        featureReport.report,
        featureReport.card,
        featureReport.evidence,
      ].map((rel) => path.join(featureRootA, ...rel.split("/")));
      for (const file of featureReportPaths) {
        assert(fs.existsSync(file), `report artifact missing: ${file}`);
      }
      const featureReportText = fs.readFileSync(featureReportPaths[0], "utf8");
      assert(featureReportText.includes("# Report: slugify"), "REPORT.md title missing");
      assert(featureReportText.includes("Proof level: **L5**"), "REPORT.md proof level missing");
      assert(featureReportText.includes("Cases: 21/21 passed"), "REPORT.md cases line missing");
      assert(featureReportText.includes("## Limitations"), "REPORT.md limitations missing");
      assert(
        !featureReportText.includes(featureRootA) &&
          !featureReportText.includes(featureRootA.split(path.sep).join("/")),
        "REPORT.md leaked the absolute workspace path",
      );
      const featureCardText = fs.readFileSync(featureReportPaths[1], "utf8");
      assert(featureCardText.startsWith("<svg"), "card.svg should start with <svg");
      assert(featureCardText.trimEnd().endsWith("</svg>"), "card.svg should end with </svg>");
      assert(featureCardText.includes("Proof L5"), "card.svg proof level missing");
      assert(featureCardText.includes("slugify"), "card.svg unit name missing");
      const featureBundle = JSON.parse(fs.readFileSync(featureReportPaths[2], "utf8"));
      assert(
        featureBundle.v === 1 &&
          featureBundle.tool === "report" &&
          featureBundle.unit === "slugify" &&
          featureBundle.proof_level === "L5" &&
          featureBundle.stale === false,
        "EVIDENCE.json header mismatch",
      );
      assert(
        featureBundle.cases?.passed === 21 && featureBundle.cases?.total === 21,
        "EVIDENCE.json cases mismatch",
      );
      assert(
        featureBundle.hashes?.source_hash === featureFirstRecorded.meta?.source_hash,
        "EVIDENCE.json source_hash does not match recorded cases",
      );
      assert(
        featureBundle.hashes?.cases_hash ===
          `sha256:${createHash("sha256").update(featureRecordedBytes).digest("hex")}`,
        "EVIDENCE.json cases_hash does not match recorded cases bytes",
      );
      assert(
        featureBundle.hashes?.evidence_hash ===
          `sha256:${createHash("sha256").update(featureGateBytes).digest("hex")}`,
        "EVIDENCE.json evidence_hash does not match gate evidence bytes",
      );
      assert(featureBundle.gate?.passed === true, "EVIDENCE.json should embed gate evidence");

      const featureReportArtifacts = featureReportPaths.map((file) => fs.readFileSync(file));
      const featureReportAgain = await featureCall("report repeat", "report", {
        root: featureRootA,
        unit: "slugify",
        out: "out/report",
      });
      assert(
        JSON.stringify(featureReportAgain) === JSON.stringify(featureReport),
        "report data changed on repeat",
      );
      featureReportPaths.forEach((file, index) => {
        assert(
          fs.readFileSync(file).equals(featureReportArtifacts[index]),
          `report artifact changed on repeat: ${file}`,
        );
      });
      for (const name of ["REPORT.md.bak", "card.svg.bak", "EVIDENCE.json.bak"]) {
        assert(
          !fs.existsSync(path.join(featureRootA, "out", "report", name)),
          `report artifacts must not be backed up: ${name}`,
        );
      }
      assert(
        JSON.stringify(
          fs.readdirSync(path.join(featureRootA, "out", "report")).sort(),
        ) === JSON.stringify(["EVIDENCE.json", "REPORT.md", "card.svg"]),
        `report output directory has unexpected files: ${JSON.stringify(
          fs.readdirSync(path.join(featureRootA, "out", "report")).sort(),
        )}`,
      );

      const featureNoEvidence = await featureCall("report no evidence", "report", {
        root: featureRootA,
        unit: "slugify",
        out: "out/noev",
        include_evidence: false,
      });
      assert(featureNoEvidence?.evidence === null, "report include_evidence=false should return null evidence");
      const featureNoEvidenceDir = path.join(featureRootA, "out", "noev");
      assert(fs.existsSync(path.join(featureNoEvidenceDir, "REPORT.md")), "noev REPORT.md missing");
      assert(fs.existsSync(path.join(featureNoEvidenceDir, "card.svg")), "noev card.svg missing");
      assert(
        !fs.existsSync(path.join(featureNoEvidenceDir, "EVIDENCE.json")),
        "include_evidence=false should not write EVIDENCE.json",
      );
      featureValidate("report no evidence", "schemas/report.result.schema.json", featureNoEvidence);

      const featureStaleReport = await featureCall("report stale", "report", {
        root: featureRootB,
        unit: "slugify",
        out: "out/stale",
      });
      assert(
        featureStaleReport?.proof_level === "L0",
        `stale report proof_level should be L0: ${featureStaleReport?.proof_level}`,
      );
      const featureStaleDir = path.join(featureRootB, "out", "stale");
      assert(
        fs.readFileSync(path.join(featureStaleDir, "REPORT.md"), "utf8").includes("Proof level: **L0**"),
        "stale REPORT.md should state L0",
      );
      const featureStaleBundle = JSON.parse(fs.readFileSync(path.join(featureStaleDir, "EVIDENCE.json"), "utf8"));
      assert(
        featureStaleBundle.stale === true && featureStaleBundle.proof_level === "L0",
        "stale EVIDENCE.json should record stale/L0",
      );
      featureValidate("report stale", "schemas/report.result.schema.json", featureStaleReport);

      fs.rmSync(
        path.join(featureRootB, "fixtures", "slugify", "evidence", "gate.json"),
      );
      const featureMissingGate = await featureCall("report missing gate", "report", {
        root: featureRootB,
        unit: "slugify",
        out: "out/missing-gate",
      });
      assert(
        featureMissingGate?.proof_level === "L0",
        "report without gate evidence should be L0",
      );
      const featureMissingDir = path.join(featureRootB, "out", "missing-gate");
      assert(
        fs
          .readFileSync(path.join(featureMissingDir, "REPORT.md"), "utf8")
          .includes("Gate: missing"),
        "report without gate evidence should state Gate: missing",
      );
      const featureMissingBundle = JSON.parse(
        fs.readFileSync(path.join(featureMissingDir, "EVIDENCE.json"), "utf8"),
      );
      assert(featureMissingBundle.gate === null, "missing gate EVIDENCE.json gate should be null");
      featureValidate("report missing gate", "schemas/report.result.schema.json", featureMissingGate);

      fs.rmSync(
        path.join(featureRootC, "fixtures", "slugify", "python", "slugify.py"),
      );
      const featureMissingSource = await featureCall("report missing source", "report", {
        root: featureRootC,
        unit: "slugify",
        out: "out/source-missing",
      });
      assert(
        featureMissingSource?.proof_level === "L0",
        `report with missing source should be L0: ${featureMissingSource?.proof_level}`,
      );
      const featureMissingSourceDir = path.join(featureRootC, "out", "source-missing");
      assert(
        fs
          .readFileSync(path.join(featureMissingSourceDir, "REPORT.md"), "utf8")
          .includes("Proof level: **L0**"),
        "missing-source REPORT.md should state L0",
      );
      const featureMissingSourceBundle = JSON.parse(
        fs.readFileSync(path.join(featureMissingSourceDir, "EVIDENCE.json"), "utf8"),
      );
      assert(
        featureMissingSourceBundle.stale === true &&
          featureMissingSourceBundle.proof_level === "L0",
        "missing-source EVIDENCE.json should record stale/L0",
      );
      featureValidate(
        "report missing source",
        "schemas/report.result.schema.json",
        featureMissingSource,
      );

      // mixed meta.source_hash across recorded lines must downgrade proof to L0/stale.
      const featureMixedRecordedPath = path.join(
        featureRootD,
        "fixtures",
        "slugify",
        "cases",
        "cases.recorded.jsonl",
      );
      const featureMixedBaseline = await featureCall("map clean mixed baseline", "map", {
        root: featureRootD,
      });
      const featureMixedBaselineUnit = (featureMixedBaseline?.units ?? []).find(
        (unit) => unit.id === "slugify",
      );
      assert(
        featureMixedBaselineUnit?.stale === false &&
          featureMixedBaselineUnit?.proof_level === "L5",
        `mixed baseline should be clean/L5: ${JSON.stringify(featureMixedBaselineUnit)}`,
      );
      const featureMixedLines = fs
        .readFileSync(featureMixedRecordedPath, "utf8")
        .trimEnd()
        .split(/\r?\n/)
        .map((line) => JSON.parse(line));
      assert(featureMixedLines.length === 21, "mixed baseline recorded cases should have 21 lines");
      const featureMixedFirstHash = featureMixedLines[0]?.meta?.source_hash;
      assert(
        typeof featureMixedFirstHash === "string" &&
          /^sha256:[0-9a-f]{64}$/.test(featureMixedFirstHash),
        `mixed first source_hash invalid: ${featureMixedFirstHash}`,
      );
      assert(
        featureMixedLines[1]?.meta?.source_hash === featureMixedFirstHash,
        "mixed baseline second source_hash should match the first",
      );
      const featureMixedSecondHash =
        featureMixedFirstHash === `sha256:${"1".repeat(64)}`
          ? `sha256:${"0".repeat(64)}`
          : `sha256:${"1".repeat(64)}`;
      assert(
        featureMixedSecondHash !== featureMixedFirstHash &&
          /^sha256:[0-9a-f]{64}$/.test(featureMixedSecondHash),
        "mixed replacement source_hash must be a different valid sha256",
      );
      featureMixedLines[1].meta.source_hash = featureMixedSecondHash;
      fs.writeFileSync(
        featureMixedRecordedPath,
        featureMixedLines.slice(0, 2).map((line) => JSON.stringify(line)).join("\n") + "\n",
      );

      const featureMapMixed = await featureCall("map mixed source hash", "map", {
        root: featureRootD,
      });
      const featureMixedUnit = (featureMapMixed?.units ?? []).find((unit) => unit.id === "slugify");
      assert(featureMixedUnit?.stale === true, "map mixed source_hash should mark slugify stale");
      assert(
        featureMixedUnit?.proof_level === "L0",
        `map mixed source_hash proof_level should be L0: ${featureMixedUnit?.proof_level}`,
      );
      assert(
        Array.isArray(featureMapMixed?.changed_upstream) &&
          featureMapMixed.changed_upstream.includes("slugify"),
        `map mixed source_hash changed_upstream should include slugify: ${JSON.stringify(
          featureMapMixed?.changed_upstream,
        )}`,
      );
      featureValidate("map mixed source hash", "schemas/map.result.schema.json", featureMapMixed);
      await featureError(
        "map check mixed source hash",
        "map",
        { root: featureRootD, check: true },
        "ZA_E_STALE",
      );

      const featureMixedReport = await featureCall("report mixed source hash", "report", {
        root: featureRootD,
        unit: "slugify",
        out: "out/mixed-hash",
      });
      assert(
        featureMixedReport?.proof_level === "L0",
        `report mixed source_hash proof_level should be L0: ${featureMixedReport?.proof_level}`,
      );
      const featureMixedDir = path.join(featureRootD, "out", "mixed-hash");
      assert(
        fs
          .readFileSync(path.join(featureMixedDir, "REPORT.md"), "utf8")
          .includes("Proof level: **L0**"),
        "mixed source_hash REPORT.md should state L0",
      );
      const featureMixedBundle = JSON.parse(
        fs.readFileSync(path.join(featureMixedDir, "EVIDENCE.json"), "utf8"),
      );
      assert(
        featureMixedBundle.stale === true && featureMixedBundle.proof_level === "L0",
        `mixed source_hash EVIDENCE.json should record stale/L0: ${JSON.stringify(featureMixedBundle)}`,
      );
      featureValidate(
        "report mixed source hash",
        "schemas/report.result.schema.json",
        featureMixedReport,
      );

      // deeply nested gate.checks[].details is invalid evidence, not a crash.
      const featureDeepGatePath = path.join(
        featureRootE,
        "fixtures",
        "slugify",
        "evidence",
        "gate.json",
      );
      const featureDeepGate =
        '{"v":1,"tool":"gate","unit":"slugify","passed":true,"checks":[{"id":"replay","status":"pass","details":' +
        '{"a":'.repeat(300) +
        "1" +
        "}".repeat(300) +
        '}],"cases_hash":null,"fuzz_cases_hash":null,"fuzz_passed":0,"fuzz_failed":0,"port_hash":null,"stale":false}\n';
      fs.writeFileSync(featureDeepGatePath, featureDeepGate);

      const featureMapDeep = await featureCall("map deep gate details", "map", {
        root: featureRootE,
      });
      const featureDeepUnit = (featureMapDeep?.units ?? []).find((unit) => unit.id === "slugify");
      assert(featureDeepUnit?.stale === true, "map deep gate details should mark slugify stale");
      assert(
        featureDeepUnit?.proof_level === "L0",
        `map deep gate details proof_level should be L0: ${featureDeepUnit?.proof_level}`,
      );
      assert(
        Array.isArray(featureMapDeep?.changed_upstream) &&
          featureMapDeep.changed_upstream.includes("slugify"),
        `map deep gate details changed_upstream should include slugify: ${JSON.stringify(
          featureMapDeep?.changed_upstream,
        )}`,
      );
      featureValidate("map deep gate details", "schemas/map.result.schema.json", featureMapDeep);

      const featureReportDeep = await featureCall("report deep gate details", "report", {
        root: featureRootE,
        unit: "slugify",
        out: "out/deep-gate",
      });
      assert(
        featureReportDeep?.proof_level === "L0",
        `report deep gate details proof_level should be L0: ${featureReportDeep?.proof_level}`,
      );
      const featureDeepDir = path.join(featureRootE, "out", "deep-gate");
      assert(
        fs
          .readFileSync(path.join(featureDeepDir, "REPORT.md"), "utf8")
          .includes("Proof level: **L0**"),
        "deep gate details REPORT.md should state L0",
      );
      const featureDeepBundle = JSON.parse(
        fs.readFileSync(path.join(featureDeepDir, "EVIDENCE.json"), "utf8"),
      );
      assert(
        featureDeepBundle.stale === true &&
          featureDeepBundle.proof_level === "L0" &&
          featureDeepBundle.gate === null,
        `deep gate details EVIDENCE.json should record stale/L0/gate=null: ${JSON.stringify(
          featureDeepBundle,
        )}`,
      );
      featureValidate(
        "report deep gate details",
        "schemas/report.result.schema.json",
        featureReportDeep,
      );

      await featureError(
        "report escape out",
        "report",
        { root: featureRootA, unit: "slugify", out: "../escape" },
        "ZA_E_USAGE",
      );
      const featureOutsideOut = path.resolve(featureRootA, "..", "za-feature-escape-out");
      await featureError(
        "report absolute outside out",
        "report",
        { root: featureRootA, unit: "slugify", out: featureOutsideOut },
        "ZA_E_USAGE",
      );
      assert(
        !fs.existsSync(featureOutsideOut),
        "report created an output directory outside the workspace root",
      );
      await featureError(
        "report missing unit",
        "report",
        { root: featureRootA, unit: "missing" },
        "ZA_E_NOT_FOUND",
      );
      const featureMissingCasesError = await featureError(
        "report missing cases",
        "report",
        { root: featureRulesRoot, unit: "slugify" },
        "ZA_E_NOT_FOUND",
      );
      const featureMissingCasesText = [
        String(featureMissingCasesError?.message ?? ""),
        String(featureMissingCasesError?.hint ?? ""),
        String(featureMissingCasesError?.stderr_tail ?? ""),
        JSON.stringify(featureMissingCasesError ?? {}),
      ].join("\n");
      const featureMissingCasesSecrets = [
        featureRulesRoot,
        path.resolve(featureRulesRoot),
        featureRulesRoot.split(path.sep).join("/"),
        path.resolve(featureRulesRoot).split(path.sep).join("/"),
        process.cwd(),
        process.cwd().split(path.sep).join("/"),
      ].filter((secret) => typeof secret === "string" && secret.length > 4);
      for (const secret of featureMissingCasesSecrets) {
        const escapedSecret = JSON.stringify(secret).slice(1, -1);
        assert(
          !featureMissingCasesText.includes(secret) &&
            !featureMissingCasesText.includes(escapedSecret),
          `report missing cases leaked absolute path '${secret}': ${JSON.stringify(
            featureMissingCasesError,
          )}`,
        );
      }
      assert(
        String(featureMissingCasesError?.message ?? "").includes(
          "cases file for unit 'slugify' not found under <root>",
        ),
        `unit_tool missing cases should redact root: ${JSON.stringify(featureMissingCasesError)}`,
      );

      // profile: Python cProfile E2E in a temp workspace (no committed fixture changes).
      {
        const profileSample = [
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
        ].join("\n");
        const profileBench = [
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
        ].join("\n");
        const profileModbench = [
          "import sample",
          "",
          "for _ in range(120):",
          "    sample.compute(10)",
          "",
        ].join("\n");
        const profileTestExtra = [
          "def exercise(n):",
          "    total = 0",
          "    for i in range(n):",
          "        total += i",
          "    return total",
          "",
        ].join("\n");
        const manyLines = [];
        for (let index = 0; index < 115; index += 1) {
          const name = `f${String(index).padStart(3, "0")}`;
          manyLines.push(`def ${name}(value):`, "    return value + 1", "");
        }
        manyLines.push("def main():", "    total = 0", "    for _ in range(3):");
        for (let index = 0; index < 115; index += 1) {
          const name = `f${String(index).padStart(3, "0")}`;
          manyLines.push(`        total += ${name}(${index})`);
        }
        manyLines.push(
          "    return total",
          "",
          "if __name__ == \"__main__\":",
          "    main()",
          "",
        );
        const profilePkgRun = [
          "import helper",
          "",
          "def main():",
          "    total = 0",
          "    for _ in range(40):",
          "        total += helper.compute(20)",
          "    return total",
          "",
          "if __name__ == \"__main__\":",
          "    main()",
          "",
        ].join("\n");
        const profileVendorLib = [
          "def vend(n):",
          "    total = 0",
          "    for i in range(n):",
          "        total += i * 3",
          "    return total",
          "",
        ].join("\n");
        const profileVendorWorkload = [
          "import sample",
          "import vendor.lib",
          "",
          "def main():",
          "    total = 0",
          "    for _ in range(120):",
          "        total += vendor.lib.vend(60)",
          "        total += sample.compute(2)",
          "    return total",
          "",
          "if __name__ == \"__main__\":",
          "    main()",
          "",
        ].join("\n");
        const profileRedactWorkload = [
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
        ].join("\n");
        const profileShadowPlain = [
          "import sample",
          "",
          "def main():",
          "    total = 0",
          "    for _ in range(40):",
          "        total += sample.compute(10)",
          "    return total",
          "",
          "if __name__ == \"__main__\":",
          "    main()",
          "",
        ].join("\n");
        const profileShadowMod = [
          "import sample",
          "",
          "total = 0",
          "for _ in range(40):",
          "    total += sample.compute(10)",
          "",
        ].join("\n");
        const profileShadowCode = [
          "import sample",
          "total = 0",
          "for _ in range(20):",
          "    total += sample.compute(10)",
          "",
        ].join("\n");
        fs.writeFileSync(path.join(featureProfileRoot, "sample.py"), profileSample);
        fs.writeFileSync(path.join(featureProfileRoot, "bench.py"), profileBench);
        fs.writeFileSync(path.join(featureProfileRoot, "modbench.py"), profileModbench);
        fs.writeFileSync(path.join(featureProfileRoot, "test_extra.py"), profileTestExtra);
        fs.writeFileSync(path.join(featureProfileRoot, "many.py"), manyLines.join("\n"));
        fs.writeFileSync(
          path.join(featureProfileRoot, "helper.py"),
          [
            "def compute(n):",
            "    raise RuntimeError('root helper.py should not shadow pkg/helper.py')",
            "",
          ].join("\n"),
        );
        fs.mkdirSync(path.join(featureProfileRoot, "pkg"), { recursive: true });
        fs.writeFileSync(
          path.join(featureProfileRoot, "pkg", "helper.py"),
          [
            "def compute(n):",
            "    total = 0",
            "    for i in range(n):",
            "        total += i * i",
            "    return total",
            "",
          ].join("\n"),
        );
        fs.writeFileSync(path.join(featureProfileRoot, "pkg", "run.py"), profilePkgRun);
        fs.mkdirSync(path.join(featureProfileRoot, "vendor"), { recursive: true });
        fs.writeFileSync(path.join(featureProfileRoot, "vendor", "__init__.py"), "");
        fs.writeFileSync(path.join(featureProfileRoot, "vendor", "lib.py"), profileVendorLib);
        fs.writeFileSync(
          path.join(featureProfileRoot, "vendor_workload.py"),
          profileVendorWorkload,
        );
        fs.writeFileSync(
          path.join(featureProfileRoot, "redact_stats_workload.py"),
          profileRedactWorkload,
        );
        fs.mkdirSync(path.join(featureProfileRoot, "script-dir"));
        fs.writeFileSync(
          path.join(featureProfileOutside, "outside.py"),
          "print('outside')\n",
        );
        for (const shadowName of ["json.py", "cProfile.py", "pstats.py", "runpy.py"]) {
          fs.writeFileSync(
            path.join(featureProfileShadowRoot, shadowName),
            "raise RuntimeError('repo shadow module imported')\n",
          );
        }
        fs.writeFileSync(
          path.join(featureProfileShadowRoot, "sample.py"),
          profileSample,
        );
        fs.writeFileSync(
          path.join(featureProfileShadowRoot, "plain.py"),
          profileShadowPlain,
        );
        fs.writeFileSync(
          path.join(featureProfileShadowRoot, "modplain.py"),
          profileShadowMod,
        );
        const profileShadowRootBefore = snapshotTree(featureProfileShadowRoot);
        const profileSecretValue =
          "CLI_PROFILE_SYNTHETIC_" +
          createHash("sha256").update("profile-smoke-secret").digest("hex").slice(0, 10);
        const profileSecret = `password=${profileSecretValue}`;
        fs.writeFileSync(
          path.join(featureProfileRoot, "fail_workload.py"),
          [
            "import sys",
            `sys.stderr.write(${JSON.stringify(`${profileSecret}\n`)})`,
            "sys.exit(3)",
            "",
          ].join("\n"),
        );
        fs.writeFileSync(
          path.join(featureProfileRoot, "loud_workload.py"),
          [
            "import sys",
            "sys.stdout.write('x' * (1024 * 1024 + 4096))",
            "sys.stdout.flush()",
            "",
          ].join("\n"),
        );
        fs.writeFileSync(
          path.join(featureProfileRoot, "timeout_workload.py"),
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
        const profileRootBefore = snapshotTree(featureProfileRoot);
        const profileTmpBefore = new Set(
          fs.readdirSync(os.tmpdir()).filter((name) => name.startsWith("za-profile-")),
        );
        const assertNoNewProfileTemps = (label) => {
          const leftover = fs
            .readdirSync(os.tmpdir())
            .filter((name) => name.startsWith("za-profile-") && !profileTmpBefore.has(name));
          assert(
            leftover.length === 0,
            `${label}: profile temp directories not cleaned: ${JSON.stringify(leftover)}`,
          );
        };
        const profileProcessAlive = (pid) => {
          try {
            if (process.platform === "win32") {
              const output = execFileSync(
                "powershell",
                [
                  "-NoProfile",
                  "-Command",
                  `(Get-Process -Id ${pid} -ErrorAction SilentlyContinue | Measure-Object).Count`,
                ],
                { encoding: "utf8" },
              );
              return Number(output.trim()) > 0;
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
        };
        const profileStructure = (data) => ({
          // cProfile timing values and which non-portable stdlib/runpy rows
          // fall into the top-100 cutoff can jitter between runs. Compare
          // stable portable repo rows, pick, workload, and signals instead.
          lang: data.lang,
          workload: data.workload,
          signals: data.signals,
          pickFunction: data.pick?.function ?? null,
          batch: data.pick && Object.prototype.hasOwnProperty.call(data.pick, "batch") ? data.pick.batch : "<missing>",
          hot: data.hot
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
        });

        const profileRounded = (value) =>
          typeof value === "number" &&
          Number.isFinite(value) &&
          value >= 0 &&
          Math.abs(value * 1000 - Math.round(value * 1000)) < 1e-6;
        const profileFailureResponse = async (label, args, code) => {
          const response = await request(
            "tools/call",
            { name: "profile", arguments: args },
            60_000,
          );
          assert(response.result?.isError === true, `${label}: expected failure: ${textOf(response)}`);
          const envelope = response.result?.structuredContent;
          assert(
            envelope?.schema_version === 1 && envelope?.ok === false,
            `${label}: failure envelope mismatch: ${JSON.stringify(envelope)}`,
          );
          assert(
            envelope?.error?.code === code,
            `${label}: expected ${code}, got ${JSON.stringify(envelope?.error)}`,
          );
          return { response, envelope, error: envelope.error };
        };
        const assertProfileRedacted = (label, response, error, forbidden) => {
          const text = [
            textOf(response),
            String(error?.message ?? ""),
            String(error?.hint ?? ""),
            JSON.stringify(error ?? {}),
          ].join("\n");
          for (const raw of forbidden) {
            if (typeof raw !== "string" || raw.length === 0) continue;
            for (const variant of [raw, raw.split("\\").join("/")]) {
              const escaped = JSON.stringify(variant).slice(1, -1);
              assert(
                !text.includes(variant) && !text.includes(escaped),
                `${label}: leaked raw path ${JSON.stringify(variant)} in ${JSON.stringify(text.slice(0, 600))}`,
              );
            }
          }
        };
        const baseCommand = [pythonExe, "bench.py", "120"];
        const baseProfile = await featureCall("profile base", "profile", {
          root: featureProfileRoot,
          command: baseCommand,
        });
        featureValidateProfile("profile base", baseProfile);
        assert(baseProfile.lang === "python", `profile base lang mismatch: ${baseProfile.lang}`);
        assert(
          JSON.stringify(baseProfile.workload) === JSON.stringify(baseCommand),
          `profile base workload mismatch: ${JSON.stringify(baseProfile.workload)}`,
        );
        assert(Array.isArray(baseProfile.signals) && baseProfile.signals.length === 0, "profile base signals should be []");
        assert(
          Array.isArray(baseProfile.hot) && baseProfile.hot.length > 0 && baseProfile.hot.length <= 100,
          `profile base hot length invalid: ${baseProfile.hot?.length}`,
        );
        for (let index = 1; index < baseProfile.hot.length; index += 1) {
          assert(
            baseProfile.hot[index - 1].inclusive_ms >= baseProfile.hot[index].inclusive_ms,
            `profile base hot not sorted at ${index}: ${baseProfile.hot[index - 1].inclusive_ms} < ${baseProfile.hot[index].inclusive_ms}`,
          );
        }
        for (const row of baseProfile.hot) {
          assert(profileRounded(row.inclusive_ms), `profile row inclusive_ms invalid: ${JSON.stringify(row)}`);
          assert(profileRounded(row.self_ms), `profile row self_ms invalid: ${JSON.stringify(row)}`);
          assert(Number.isInteger(row.calls) && row.calls >= 0, `profile row calls invalid: ${JSON.stringify(row)}`);
          assert(Number.isInteger(row.line) && row.line >= 0, `profile row line invalid: ${JSON.stringify(row)}`);
          assert(Array.isArray(row.callers) && row.callers.every((name) => typeof name === "string"), `profile row callers invalid: ${JSON.stringify(row)}`);
          assert(typeof row.advice === "string" && row.advice.length > 0, `profile row advice missing: ${JSON.stringify(row)}`);
          assert(typeof row.portable === "boolean", `profile row portable missing: ${JSON.stringify(row)}`);
          if (row.portable) {
            assert(
              row.file === "sample.py" &&
                !row.file.startsWith("<") &&
                !path.isAbsolute(row.file) &&
                !row.file.includes("\\") &&
                row.file !== "bench.py",
              `profile portable row file invalid: ${JSON.stringify(row)}`,
            );
          }
        }
        assert(baseProfile.hot.some((row) => row.portable === true), "profile base should include portable repo rows");
        assert(baseProfile.hot.some((row) => row.portable === false), "profile base should include non-portable rows");
        const computeRow = baseProfile.hot.find((row) => row.function === "compute" && row.file === "sample.py");
        const helperRow = baseProfile.hot.find((row) => row.function === "helper" && row.file === "sample.py");
        const driverRow = baseProfile.hot.find((row) => row.function === "main" && row.file === "bench.py");
        const testExtraRow = baseProfile.hot.find((row) => row.function === "exercise" && row.file === "test_extra.py");
        const syntheticRow = baseProfile.hot.find((row) => row.file.startsWith("<"));
        assert(computeRow, `profile base missing compute row: ${JSON.stringify(baseProfile.hot)}`);
        assert(helperRow, `profile base missing helper row: ${JSON.stringify(baseProfile.hot)}`);
        assert(driverRow, `profile base missing workload driver row: ${JSON.stringify(baseProfile.hot)}`);
        assert(testExtraRow, `profile base missing test-file row: ${JSON.stringify(baseProfile.hot)}`);
        assert(syntheticRow, `profile base missing synthetic/stdlib row: ${JSON.stringify(baseProfile.hot)}`);
        assert(computeRow.portable === true && computeRow.calls >= 1 && computeRow.callers.length > 0, `profile compute row invalid: ${JSON.stringify(computeRow)}`);
        assert(helperRow.portable === true && helperRow.calls >= 1 && helperRow.callers.includes("compute"), `profile helper row invalid: ${JSON.stringify(helperRow)}`);
        assert(driverRow.portable === false, `profile workload entry script should not be portable: ${JSON.stringify(driverRow)}`);
        assert(testExtraRow.portable === false, `profile test file should not be portable: ${JSON.stringify(testExtraRow)}`);
        assert(syntheticRow.portable === false, `profile synthetic frame should not be portable: ${JSON.stringify(syntheticRow)}`);
        assert(String(computeRow.advice).includes("outermost"), `profile compute advice mismatch: ${computeRow.advice}`);
        assert(
          String(helperRow.advice).includes("called by a portable repo function"),
          `profile helper advice mismatch: ${helperRow.advice}`,
        );
        assert(baseProfile.pick && typeof baseProfile.pick === "object", `profile base missing pick: ${JSON.stringify(baseProfile.pick)}`);
        assert(baseProfile.pick.function === "compute", `profile base pick mismatch: ${JSON.stringify(baseProfile.pick)}`);
        assert(
          new RegExp(`^outermost portable function with ${computeRow.calls} calls and \\d+\\.\\d% inclusive time$`).test(
            String(baseProfile.pick.why),
          ),
          `profile base pick.why mismatch: ${baseProfile.pick.why}`,
        );
        assert(baseProfile.pick.batch === null, `profile base pick.batch should be null: ${JSON.stringify(baseProfile.pick)}`);
        assert(
          JSON.stringify(snapshotTree(featureProfileRoot)) === JSON.stringify(profileRootBefore),
          "profile base modified the workspace root",
        );
        assertNoNewProfileTemps("profile base");

        const repeatProfile = await featureCall("profile repeat", "profile", {
          root: featureProfileRoot,
          command: baseCommand,
        });
        featureValidateProfile("profile repeat", repeatProfile);
        assert(
          JSON.stringify(profileStructure(repeatProfile)) === JSON.stringify(profileStructure(baseProfile)),
          "profile repeated structural data changed (ignoring timing fields)",
        );
        assert(
          JSON.stringify(snapshotTree(featureProfileRoot)) === JSON.stringify(profileRootBefore),
          "profile repeat modified the workspace root",
        );
        assertNoNewProfileTemps("profile repeat");

        const moduleCommand = [pythonExe, "-m", "modbench"];
        const moduleProfile = await featureCall("profile module", "profile", {
          root: featureProfileRoot,
          command: moduleCommand,
          lang: "python",
          allow_network: false,
        });
        featureValidateProfile("profile module", moduleProfile);
        assert(
          JSON.stringify(moduleProfile.workload) === JSON.stringify(moduleCommand),
          `profile module workload mismatch: ${JSON.stringify(moduleProfile.workload)}`,
        );
        assert(moduleProfile.pick?.function === "compute", `profile module pick mismatch: ${JSON.stringify(moduleProfile.pick)}`);
        assert(moduleProfile.pick?.batch === null, `profile module pick.batch mismatch: ${JSON.stringify(moduleProfile.pick)}`);
        assert(
          moduleProfile.hot.some((row) => row.function === "compute" && row.file === "sample.py" && row.portable === true),
          `profile module missing portable compute row: ${JSON.stringify(moduleProfile.hot)}`,
        );
        assert(
          JSON.stringify(snapshotTree(featureProfileRoot)) === JSON.stringify(profileRootBefore),
          "profile module modified the workspace root",
        );
        assertNoNewProfileTemps("profile module");

        const codeCommand = [pythonExe, "-c", "print('profile-ok')"];
        const codeProfile = await featureCall("profile -c", "profile", {
          root: featureProfileRoot,
          command: codeCommand,
        });
        featureValidateProfile("profile -c", codeProfile);
        assert(
          JSON.stringify(codeProfile.workload) === JSON.stringify(codeCommand),
          `profile -c workload mismatch: ${JSON.stringify(codeProfile.workload)}`,
        );
        assert(codeProfile.pick === null, `profile -c should have no portable pick: ${JSON.stringify(codeProfile.pick)}`);
        assert(Array.isArray(codeProfile.signals) && codeProfile.signals.length === 0, "profile -c signals should be []");
        assert(
          Array.isArray(codeProfile.hot) && codeProfile.hot.every((row) => row.portable === false),
          `profile -c should contain no portable rows: ${JSON.stringify(codeProfile.hot)}`,
        );
        assert(
          JSON.stringify(snapshotTree(featureProfileRoot)) === JSON.stringify(profileRootBefore),
          "profile -c modified the workspace root",
        );
        assertNoNewProfileTemps("profile -c");

        const manyProfile = await featureCall("profile top 100", "profile", {
          root: featureProfileRoot,
          command: [pythonExe, "many.py"],
        });
        featureValidateProfile("profile top 100", manyProfile);
        assert(
          JSON.stringify(manyProfile.workload) === JSON.stringify([pythonExe, "many.py"]),
          `profile top 100 workload mismatch: ${JSON.stringify(manyProfile.workload)}`,
        );
        assert(manyProfile.hot.length === 100, `profile top 100 should cap hot at 100 rows, got ${manyProfile.hot.length}`);
        assert(
          manyProfile.hot.every((row) => row.portable === false),
          `profile top 100 driver-file rows should be non-portable: ${JSON.stringify(manyProfile.hot.slice(0, 2))}`,
        );
        assert(manyProfile.pick === null, `profile top 100 driver-only workload should have pick null: ${JSON.stringify(manyProfile.pick)}`);
        assert(
          JSON.stringify(snapshotTree(featureProfileRoot)) === JSON.stringify(profileRootBefore),
          "profile top 100 modified the workspace root",
        );
        assertNoNewProfileTemps("profile top 100");

        const pkgCommand = [pythonExe, "pkg/run.py"];
        const pkgProfile = await featureCall("profile subdir sibling import", "profile", {
          root: featureProfileRoot,
          command: pkgCommand,
        });
        featureValidateProfile("profile subdir sibling import", pkgProfile);
        assert(
          JSON.stringify(pkgProfile.workload) === JSON.stringify(pkgCommand),
          `profile subdir sibling workload mismatch: ${JSON.stringify(pkgProfile.workload)}`,
        );
        const pkgComputeRow = pkgProfile.hot.find(
          (row) => row.function === "compute" && row.file === "pkg/helper.py",
        );
        const pkgDriverRow = pkgProfile.hot.find(
          (row) => row.function === "main" && row.file === "pkg/run.py",
        );
        assert(pkgComputeRow, `profile subdir missing pkg/helper.py compute row: ${JSON.stringify(pkgProfile.hot)}`);
        assert(pkgDriverRow, `profile subdir missing pkg/run.py driver row: ${JSON.stringify(pkgProfile.hot)}`);
        assert(pkgComputeRow.portable === true, `profile subdir compute should be portable: ${JSON.stringify(pkgComputeRow)}`);
        assert(pkgDriverRow.portable === false, `profile subdir driver should not be portable: ${JSON.stringify(pkgDriverRow)}`);
        assert(pkgProfile.pick?.function === "compute", `profile subdir pick mismatch: ${JSON.stringify(pkgProfile.pick)}`);
        assert(
          !pkgProfile.hot.some((row) => row.file === "helper.py"),
          `profile subdir imported root helper.py instead of sibling: ${JSON.stringify(pkgProfile.hot)}`,
        );
        assert(
          pkgProfile.hot.filter((row) => row.portable).every((row) => row.file === "pkg/helper.py"),
          `profile subdir portable rows should only come from pkg/helper.py: ${JSON.stringify(pkgProfile.hot)}`,
        );
        assert(
          JSON.stringify(snapshotTree(featureProfileRoot)) === JSON.stringify(profileRootBefore),
          "profile subdir sibling import modified the workspace root",
        );
        assertNoNewProfileTemps("profile subdir sibling import");

        const shadowCommands = [
          ["profile shadow stdlib script", [pythonExe, "plain.py"]],
          ["profile shadow stdlib -m", [pythonExe, "-m", "modplain"]],
          ["profile shadow stdlib -c", [pythonExe, "-c", profileShadowCode]],
        ];
        for (const [shadowLabel, shadowCommand] of shadowCommands) {
          const shadowProfile = await featureCall(shadowLabel, "profile", {
            root: featureProfileShadowRoot,
            command: shadowCommand,
          });
          featureValidateProfile(shadowLabel, shadowProfile);
          assert(
            JSON.stringify(shadowProfile.workload) === JSON.stringify(shadowCommand),
            `${shadowLabel}: workload mismatch: ${JSON.stringify(shadowProfile.workload)}`,
          );
          const shadowComputeRow = shadowProfile.hot.find(
            (row) => row.function === "compute" && row.file === "sample.py",
          );
          assert(
            shadowComputeRow && shadowComputeRow.portable === true,
            `${shadowLabel}: missing portable sample.py compute row: ${JSON.stringify(shadowProfile.hot)}`,
          );
          assert(
            shadowProfile.pick?.function === "compute",
            `${shadowLabel}: pick mismatch: ${JSON.stringify(shadowProfile.pick)}`,
          );
          assert(
            JSON.stringify(snapshotTree(featureProfileShadowRoot)) === JSON.stringify(profileShadowRootBefore),
            `${shadowLabel}: modified shadow workspace root`,
          );
          assertNoNewProfileTemps(shadowLabel);
        }

        const vendorCommand = [pythonExe, "vendor_workload.py"];
        const vendorProfile = await featureCall("profile vendor exclusion", "profile", {
          root: featureProfileRoot,
          command: vendorCommand,
        });
        featureValidateProfile("profile vendor exclusion", vendorProfile);
        assert(
          JSON.stringify(vendorProfile.workload) === JSON.stringify(vendorCommand),
          `profile vendor workload mismatch: ${JSON.stringify(vendorProfile.workload)}`,
        );
        const vendRow = vendorProfile.hot.find(
          (row) => row.function === "vend" && row.file === "vendor/lib.py",
        );
        assert(vendRow, `profile vendor missing vendor/lib.py vend row: ${JSON.stringify(vendorProfile.hot)}`);
        assert(vendRow.portable === false, `profile vendor row should not be portable: ${JSON.stringify(vendRow)}`);
        assert(
          !vendorProfile.hot.some((row) => row.file.startsWith("vendor/") && row.portable === true),
          `profile vendor rows should never be portable: ${JSON.stringify(vendorProfile.hot)}`,
        );
        assert(
          vendorProfile.hot.filter((row) => row.portable).every((row) => row.file === "sample.py"),
          `profile vendor portable rows should be repo sample.py only: ${JSON.stringify(vendorProfile.hot)}`,
        );
        assert(
          vendorProfile.pick?.function === "compute",
          `profile vendor pick should be repo compute, not vend: ${JSON.stringify(vendorProfile.pick)}`,
        );
        assert(
          JSON.stringify(snapshotTree(featureProfileRoot)) === JSON.stringify(profileRootBefore),
          "profile vendor exclusion modified the workspace root",
        );
        assertNoNewProfileTemps("profile vendor exclusion");

        const profileInterpreterCandidates = [
          ...new Set([pythonExe, "python", "python3", "python3.11", "python3.11.exe"]),
        ];
        const availableProfileInterpreters = profileInterpreterCandidates.filter((candidate) => {
          const probe = spawnSync(candidate, ["--version"], { encoding: "utf8" });
          return !probe.error && probe.status === 0;
        });
        assert(
          availableProfileInterpreters.includes(pythonExe),
          `default profile interpreter '${pythonExe}' is not runnable; tested=${JSON.stringify(availableProfileInterpreters)}`,
        );
        for (const interpreter of availableProfileInterpreters) {
          const interpreterCommand = [interpreter, "bench.py", "10"];
          const interpreterLabel = `profile interpreter ${interpreter}`;
          const interpreterProfile = await featureCall(interpreterLabel, "profile", {
            root: featureProfileRoot,
            command: interpreterCommand,
          });
          featureValidateProfile(interpreterLabel, interpreterProfile);
          assert(
            JSON.stringify(interpreterProfile.workload) === JSON.stringify(interpreterCommand),
            `${interpreterLabel}: workload mismatch: ${JSON.stringify(interpreterProfile.workload)}`,
          );
          assert(
            interpreterProfile.pick?.function === "compute",
            `${interpreterLabel}: pick mismatch: ${JSON.stringify(interpreterProfile.pick)}`,
          );
          assertNoNewProfileTemps(interpreterLabel);
        }
        assert(
          JSON.stringify(snapshotTree(featureProfileRoot)) === JSON.stringify(profileRootBefore),
          "profile interpreter checks modified the workspace root",
        );

        await featureError("profile missing root", "profile", {}, "ZA_E_USAGE");
        await featureError("profile missing command", "profile", { root: featureProfileRoot }, "ZA_E_USAGE");
        await featureError("profile empty root", "profile", { root: "", command: [pythonExe, "bench.py"] }, "ZA_E_USAGE");
        await featureError("profile non-string root", "profile", { root: 42, command: [pythonExe, "bench.py"] }, "ZA_E_USAGE");
        await featureError("profile command not array", "profile", { root: featureProfileRoot, command: `${pythonExe} bench.py` }, "ZA_E_USAGE");
        await featureError("profile command non-string item", "profile", { root: featureProfileRoot, command: [pythonExe, 123] }, "ZA_E_USAGE");
        await featureError("profile empty command", "profile", { root: featureProfileRoot, command: [] }, "ZA_E_USAGE");
        await featureError("profile command missing target", "profile", { root: featureProfileRoot, command: [pythonExe] }, "ZA_E_USAGE");
        await featureError("profile empty script target", "profile", { root: featureProfileRoot, command: [pythonExe, ""] }, "ZA_E_USAGE");
        await featureError("profile module missing name", "profile", { root: featureProfileRoot, command: [pythonExe, "-m"] }, "ZA_E_USAGE");
        await featureError("profile option-like script", "profile", { root: featureProfileRoot, command: [pythonExe, "--help"] }, "ZA_E_USAGE");
        await featureError("profile bad lang", "profile", { root: featureProfileRoot, command: [pythonExe, "bench.py"], lang: "node" }, "ZA_E_USAGE");
        await featureError("profile allow_network", "profile", { root: featureProfileRoot, command: [pythonExe, "bench.py"], allow_network: true }, "ZA_E_USAGE");
        const nonPythonError = await featureError(
          "profile non-python command",
          "profile",
          { root: featureProfileRoot, command: ["node", "bench.js"] },
          "ZA_E_USAGE",
        );
        assert(
          String(nonPythonError?.message ?? "").includes("[python, -c, code ...]"),
          `profile unsupported command message missing -c form: ${JSON.stringify(nonPythonError)}`,
        );
        for (const badExecutable of ["python3evil", "python-config", "pythonx"]) {
          const badExecError = await featureError(
            `profile loose python executable ${badExecutable}`,
            "profile",
            { root: featureProfileRoot, command: [badExecutable, "bench.py"] },
            "ZA_E_USAGE",
          );
          assert(
            String(badExecError?.message ?? "").includes("[python, -c, code ...]"),
            `profile bad executable message missing -c form (${badExecutable}): ${JSON.stringify(badExecError)}`,
          );
        }
        await featureError("profile unknown arg", "profile", { root: featureProfileRoot, command: [pythonExe, "bench.py"], nope: true }, "ZA_E_USAGE");
        await featureError("profile timeout zero", "profile", { root: featureProfileRoot, command: [pythonExe, "bench.py"], timeout_ms: 0 }, "ZA_E_USAGE");
        await featureError("profile timeout high", "profile", { root: featureProfileRoot, command: [pythonExe, "bench.py"], timeout_ms: 3600001 }, "ZA_E_USAGE");
        await featureError("profile timeout non-int", "profile", { root: featureProfileRoot, command: [pythonExe, "bench.py"], timeout_ms: "1000" }, "ZA_E_USAGE");
        const outsideRelative = path.relative(featureProfileRoot, path.join(featureProfileOutside, "outside.py"));
        await featureError("profile relative script escape", "profile", { root: featureProfileRoot, command: [pythonExe, outsideRelative] }, "ZA_E_USAGE");
        await featureError("profile absolute script escape", "profile", { root: featureProfileRoot, command: [pythonExe, path.join(featureProfileOutside, "outside.py")] }, "ZA_E_USAGE");
        const missingScriptError = await featureError("profile missing script", "profile", { root: featureProfileRoot, command: [pythonExe, "missing_profile_script.py"] }, "ZA_E_NOT_FOUND");
        assert(String(missingScriptError?.message ?? "").includes("missing_profile_script.py"), `profile missing script message mismatch: ${JSON.stringify(missingScriptError)}`);
        await featureError("profile directory script", "profile", { root: featureProfileRoot, command: [pythonExe, "script-dir"] }, "ZA_E_NOT_FOUND");
        await featureError("profile missing root dir", "profile", { root: path.join(featureProfileRoot, "missing-root"), command: [pythonExe, "bench.py"] }, "ZA_E_NOT_FOUND");
        const missingAbsRoot = path.join(featureProfileRoot, "missing-abs-root");
        const missingAbsRootResult = await profileFailureResponse(
          "profile missing absolute root redaction",
          { root: missingAbsRoot, command: [pythonExe, "bench.py"] },
          "ZA_E_NOT_FOUND",
        );
        assert(
          String(missingAbsRootResult.error?.message ?? "").includes("<root>"),
          `profile missing absolute root should use <root>: ${JSON.stringify(missingAbsRootResult.error)}`,
        );
        assertProfileRedacted(
          "profile missing absolute root redaction",
          missingAbsRootResult.response,
          missingAbsRootResult.error,
          [missingAbsRoot, featureProfileRoot, os.tmpdir()],
        );
        const missingAbsScript = path.join(featureProfileRoot, "missing-abs-script.py");
        const missingAbsScriptResult = await profileFailureResponse(
          "profile missing absolute script redaction",
          { root: featureProfileRoot, command: [pythonExe, missingAbsScript] },
          "ZA_E_NOT_FOUND",
        );
        assert(
          String(missingAbsScriptResult.error?.message ?? "").includes("<root>/missing-abs-script.py"),
          `profile missing absolute script should use <root>/relative: ${JSON.stringify(missingAbsScriptResult.error)}`,
        );
        assertProfileRedacted(
          "profile missing absolute script redaction",
          missingAbsScriptResult.response,
          missingAbsScriptResult.error,
          [missingAbsScript, featureProfileRoot, os.tmpdir()],
        );
        const loudError = await featureError(
          "profile output cap",
          "profile",
          { root: featureProfileRoot, command: [pythonExe, "loud_workload.py"], timeout_ms: 30_000 },
          "ZA_E_ABORT",
        );
        assert(String(loudError?.message ?? "").toLowerCase().includes("output cap"), `profile output cap message mismatch: ${JSON.stringify(loudError)}`);
        assert(
          JSON.stringify(snapshotTree(featureProfileRoot)) === JSON.stringify(profileRootBefore),
          "profile validation/output-cap failures modified the workspace root",
        );
        assertNoNewProfileTemps("profile validation and output cap");

        const statsRedactResult = await profileFailureResponse(
          "profile temp stats path redaction",
          { root: featureProfileRoot, command: [pythonExe, "redact_stats_workload.py"], timeout_ms: 30_000 },
          "ZA_E_ABORT",
        );
        const statsRedactMessage = String(statsRedactResult.error?.message ?? "");
        assert(
          statsRedactMessage.includes("<profile-temp>/profile_helper.py"),
          `profile temp redaction missing helper placeholder: ${JSON.stringify(statsRedactResult.error)}`,
        );
        assert(
          statsRedactMessage.includes("<profile-temp>/profile.json"),
          `profile temp redaction missing stats placeholder: ${JSON.stringify(statsRedactResult.error)}`,
        );
        assert(
          statsRedactMessage.includes("<root>"),
          `profile temp redaction missing root placeholder: ${JSON.stringify(statsRedactResult.error)}`,
        );
        assertProfileRedacted(
          "profile temp stats path redaction",
          statsRedactResult.response,
          statsRedactResult.error,
          [featureProfileRoot, os.tmpdir(), "za-profile-"],
        );
        assert(
          JSON.stringify(snapshotTree(featureProfileRoot)) === JSON.stringify(profileRootBefore),
          "profile temp redaction failure modified the workspace root",
        );
        assertNoNewProfileTemps("profile temp redaction failure");

        const failResponse = await request(
          "tools/call",
          {
            name: "profile",
            arguments: { root: featureProfileRoot, command: [pythonExe, "fail_workload.py"], timeout_ms: 30_000 },
          },
          60_000,
        );
        assert(failResponse.result?.isError === true, `profile nonzero workload should fail: ${textOf(failResponse)}`);
        const failEnvelope = failResponse.result?.structuredContent;
        assert(failEnvelope?.schema_version === 1 && failEnvelope?.ok === false, `profile failure envelope mismatch: ${JSON.stringify(failEnvelope)}`);
        assert(failEnvelope?.error?.code === "ZA_E_ABORT", `profile nonzero workload code mismatch: ${JSON.stringify(failEnvelope?.error)}`);
        assert(String(failEnvelope?.error?.message ?? "").includes("[REDACTED:credential]"), `profile failure missing credential placeholder: ${JSON.stringify(failEnvelope?.error)}`);
        assert(typeof failEnvelope?.error?.hint === "string" && failEnvelope.error.hint.length > 0, `profile failure hint missing: ${JSON.stringify(failEnvelope?.error)}`);
        assert(failEnvelope?.error?.retryable === false, `profile failure retryable should be false: ${JSON.stringify(failEnvelope?.error)}`);
        assert(
          failEnvelope?.error?.details &&
            typeof failEnvelope.error.details === "object" &&
            !Array.isArray(failEnvelope.error.details) &&
            Object.keys(failEnvelope.error.details).length === 0,
          `profile failure details should be {}: ${JSON.stringify(failEnvelope?.error)}`,
        );
        const failRaw = JSON.stringify(failResponse);
        assert(!failRaw.includes(profileSecretValue) && !failRaw.includes(profileSecret), "profile failure leaked synthetic secret");
        for (const key of ["warnings", "next", "artifacts"]) {
          assert(Array.isArray(failEnvelope?.[key]) && failEnvelope[key].length === 0, `profile failure envelope.${key} should be []`);
        }
        assert(
          JSON.stringify(snapshotTree(featureProfileRoot)) === JSON.stringify(profileRootBefore),
          "profile nonzero failure modified the workspace root",
        );
        assertNoNewProfileTemps("profile failure");

        const timeoutResponse = await request(
          "tools/call",
          {
            name: "profile",
            arguments: { root: featureProfileRoot, command: [pythonExe, "timeout_workload.py"], timeout_ms: 2000 },
          },
          30_000,
        );
        assert(timeoutResponse.result?.isError === true, `profile timeout should fail: ${textOf(timeoutResponse)}`);
        const timeoutEnvelope = timeoutResponse.result?.structuredContent;
        assert(timeoutEnvelope?.schema_version === 1 && timeoutEnvelope?.ok === false, `profile timeout envelope mismatch: ${JSON.stringify(timeoutEnvelope)}`);
        assert(timeoutEnvelope?.error?.code === "ZA_E_TIMEOUT", `profile timeout code mismatch: ${JSON.stringify(timeoutEnvelope?.error)}`);
        assert(String(timeoutEnvelope?.error?.message ?? "").includes("timed out"), `profile timeout message mismatch: ${JSON.stringify(timeoutEnvelope?.error)}`);
        assert(timeoutEnvelope?.error?.retryable === false, `profile timeout retryable should be false: ${JSON.stringify(timeoutEnvelope?.error)}`);
        for (const key of ["warnings", "next", "artifacts"]) {
          assert(Array.isArray(timeoutEnvelope?.[key]) && timeoutEnvelope[key].length === 0, `profile timeout envelope.${key} should be []`);
        }
        const pidPath = path.join(featureProfileRoot, "profile-timeout.pid");
        let pidText = "";
        for (let attempt = 0; attempt < 30 && !pidText; attempt += 1) {
          if (fs.existsSync(pidPath)) pidText = fs.readFileSync(pidPath, "utf8").trim();
          if (!pidText) await new Promise((resolve) => setTimeout(resolve, 100));
        }
        assert(/^\d+ \d+$/.test(pidText), `profile timeout workload did not record parent+child pids: ${JSON.stringify(pidText)}`);
        const timeoutPids = pidText.split(/\s+/).map(Number);
        assert(timeoutPids[0] !== timeoutPids[1], `profile timeout parent/child pids should differ: ${JSON.stringify(timeoutPids)}`);
        let timeoutAlive = timeoutPids.filter(profileProcessAlive);
        for (let attempt = 0; attempt < 40 && timeoutAlive.length > 0; attempt += 1) {
          await new Promise((resolve) => setTimeout(resolve, 100));
          timeoutAlive = timeoutPids.filter(profileProcessAlive);
        }
        assert(
          timeoutAlive.length === 0,
          `profile timeout left workload process tree alive: pids=${JSON.stringify(timeoutAlive)}`,
        );
        assertNoNewProfileTemps("profile timeout");
      }
    } finally {
      for (const dir of [
        featureSchemaDir,
        featureRootA,
        featureRootB,
        featureRootC,
        featureRootD,
        featureRootE,
        featureRulesRoot,
        featureProfileRoot,
        featureProfileOutside,
        featureProfileShadowRoot,
      ]) {
        fs.rmSync(dir, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
      }
    }
  }

  if (process.env.ZA_FIXTURE_SMOKE === "1") {
    const portName = process.platform === "win32" ? "slugify-port.exe" : "slugify-port";
    // Local runs restore committed evidence; artifact-mode runs keep the fresh
    // platform evidence for the CI artifact copy.
    const preserveEvidence = !process.env.ARTIFACTS;
    const diffResponse = await request("tools/call", {
      name: "diff",
      arguments: { root: ".", unit: "slugify", timeout_ms: 30_000 },
    });
    assert(diffResponse.result?.isError === false, `diff returned isError: ${textOf(diffResponse)}`);
    const diff = diffResponse.result?.structuredContent?.data;
    assert(diff?.unit === "slugify", "diff data.unit mismatch");
    assert(diff?.total === 21, `diff total should be 21, got ${diff?.total}`);
    assert(diff?.passed === 21, `diff passed should be 21, got ${diff?.passed}`);
    assert(diff?.failed === 0, `diff failed should be 0, got ${diff?.failed}`);
    assert(Array.isArray(diff?.mismatches) && diff.mismatches.length === 0, "diff mismatches should be empty");
    assert(typeof diff?.port_hash === "string" && /^sha256:[0-9a-f]{64}$/.test(diff.port_hash), "diff port_hash malformed");
    assert(diff?.stale === false, "diff stale should be false");

    const benchEchoPortName = process.platform === "win32" ? "echo-port.exe" : "echo-port";
    const makeBenchSlugifyWorkspace = (prefix) => {
      const root = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
      const sourceRoot = path.join(process.cwd(), "fixtures", "slugify");
      const targetRoot = path.join(root, "fixtures", "slugify");
      fs.cpSync(sourceRoot, targetRoot, {
        recursive: true,
        filter: (entry) => {
          const base = path.basename(entry);
          return base !== ".zig-cache" && base !== "zig-out" && base !== "__pycache__";
        },
      });
      const portDir = path.join(targetRoot, "zig", "zig-out", "bin");
      fs.mkdirSync(portDir, { recursive: true });
      const portPath = path.join(portDir, portName);
      fs.copyFileSync(
        path.join(process.cwd(), "fixtures", "slugify", "zig", "zig-out", "bin", portName),
        portPath,
      );
      if (process.platform !== "win32") fs.chmodSync(portPath, 0o755);
      return {
        root,
        portPath,
        driverPath: path.join(targetRoot, "python", "driver.py"),
        casesPath: path.join(targetRoot, "cases", "cases.jsonl"),
      };
    };
    const assertBenchSide = (label, side, expected = {}) => {
      const fields = [
        "cold_start_ms",
        "ipc_us",
        "per_case_us",
        "pure_execution_us",
        "throughput",
        "elapsed_ms",
        "samples",
      ];
      assert(side && typeof side === "object", `${label}: timing side missing`);
      for (const field of fields) {
        assert(
          Object.prototype.hasOwnProperty.call(side, field),
          `${label}: timing field ${field} missing`,
        );
      }
      for (const field of ["cold_start_ms", "throughput", "elapsed_ms"]) {
        assert(
          typeof side[field] === "number" && Number.isFinite(side[field]) && side[field] >= 0,
          `${label}: ${field} invalid: ${side[field]}`,
        );
      }
      assert(
        typeof side.pure_execution_us === "number" &&
          Number.isFinite(side.pure_execution_us) &&
          side.pure_execution_us >= 0,
        `${label}: pure_execution_us invalid: ${side.pure_execution_us}`,
      );
      for (const field of ["ipc_us", "per_case_us"]) {
        for (const percentile of ["p50", "p95", "p99"]) {
          const value = side[field]?.[percentile];
          assert(
            typeof value === "number" && Number.isFinite(value) && value >= 0,
            `${label}: ${field}.${percentile} invalid: ${value}`,
          );
        }
      }
      assert(side.samples && typeof side.samples === "object", `${label}: samples missing`);
      for (const field of ["cold_start", "ipc", "per_case"]) {
        assert(
          Number.isInteger(side.samples[field]) && side.samples[field] >= 1,
          `${label}: samples.${field} invalid: ${side.samples[field]}`,
        );
      }
      for (const field of ["cold_start", "ipc", "per_case"]) {
        if (expected[field] !== undefined) {
          assert(
            side.samples[field] === expected[field],
            `${label}: samples.${field} should be ${expected[field]}, got ${side.samples[field]}`,
          );
        }
      }
    };
    const makeBenchVerificationFailureWorkspace = (prefix, behavior) => {
      const workspace = makeBenchSlugifyWorkspace(prefix);
      const failureBody =
        behavior === "malformed"
          ? [
              '        sys.stdout.write("not-json\\n")',
              "        sys.stdout.flush()",
              "        continue",
            ].join("\n")
          : ["        time.sleep(10)", "        continue"].join("\n");
      const source = [
        "import json",
        "import pathlib",
        "import sys",
        "import time",
        "",
        'sys.stdin.reconfigure(encoding="utf-8")',
        'sys.stdout.reconfigure(encoding="utf-8")',
        "",
        'counter_path = pathlib.Path(__file__).with_name(".bench_verify_fail_count")',
        "try:",
        '    process_number = int(counter_path.read_text(encoding="utf-8")) + 1',
        "except Exception:",
        "    process_number = 1",
        'counter_path.write_text(str(process_number), encoding="utf-8")',
        "",
        "for line in sys.stdin:",
        "    line = line.strip()",
        "    if not line:",
        "        continue",
        "    request = json.loads(line)",
        '    request_id = request.get("id")',
        "    if process_number == 3:",
        failureBody,
        '    if request.get("fn") == "ping":',
        '        response = {"id": request_id, "ok": {"t": "string", "v": "pong"}}',
        "    else:",
        '        response = {"id": request_id, "ok": {"t": "string", "v": "stub"}}',
        '    sys.stdout.write(json.dumps(response, ensure_ascii=False, separators=(",", ":")) + "\\n")',
        "    sys.stdout.flush()",
        "",
      ].join("\n");
      fs.writeFileSync(workspace.driverPath, source);
      return workspace;
    };

    const benchResponse = await request("tools/call", {
      name: "bench",
      arguments: {
        root: ".",
        unit: "slugify",
        rounds: 1,
        warmup: 0,
        ping_samples: 2,
        cold_runs: 1,
        timeout_ms: 30_000,
      },
    });
    assert(benchResponse.result?.isError === false, `bench returned isError: ${textOf(benchResponse)}`);
    const bench = benchResponse.result?.structuredContent?.data;
    assert(bench?.unit === "slugify", "bench data.unit mismatch");
    assert(bench?.verified === false, "bench must report verified=false");
    assert(
      ["ship", "inconclusive", "keep_original"].includes(bench?.verdict),
      `bench unverified verdict should be a timing verdict: ${bench?.verdict}`,
    );
    assert(
      bench?.verification === "bench measures speed only; run diff to compare outputs",
      `bench unverified verification mismatch: ${bench?.verification}`,
    );
    assert(bench?.total_cases === 21, `bench unverified total_cases should be 21, got ${bench?.total_cases}`);
    assert(bench?.verified_cases === 0, `bench unverified verified_cases should be 0, got ${bench?.verified_cases}`);
    assert(
      bench?.mismatched_cases === 0,
      `bench unverified mismatched_cases should be 0, got ${bench?.mismatched_cases}`,
    );
    assert(bench?.original?.samples?.per_case === 21, "bench original per_case samples should be 21");
    assert(bench?.port?.samples?.per_case === 21, "bench port per_case samples should be 21");
    assertBenchSide("bench unverified original", bench?.original, {
      cold_start: 1,
      ipc: 2,
      per_case: 21,
    });
    assertBenchSide("bench unverified port", bench?.port, {
      cold_start: 1,
      ipc: 2,
      per_case: 21,
    });

    const verifiedBenchResponse = await request("tools/call", {
      name: "bench",
      arguments: {
        root: ".",
        unit: "slugify",
        rounds: 1,
        warmup: 0,
        ping_samples: 2,
        cold_runs: 1,
        timeout_ms: 30_000,
        verify: true,
      },
    });
    assert(
      verifiedBenchResponse.result?.isError === false,
      `bench verify returned isError: ${textOf(verifiedBenchResponse)}`,
    );
    const verifiedBench = verifiedBenchResponse.result?.structuredContent?.data;
    assert(verifiedBench?.unit === "slugify", "bench verify data.unit mismatch");
    assert(verifiedBench?.verified === true, `bench verify should be verified=true: ${JSON.stringify(verifiedBench)}`);
    assert(
      ["ship", "inconclusive", "keep_original"].includes(verifiedBench?.verdict),
      `bench verify verdict should be the timing verdict, got ${verifiedBench?.verdict}`,
    );
    assert(
      verifiedBench?.verification === "outputs matched for 21 cases (live diff)",
      `bench verify verification mismatch: ${verifiedBench?.verification}`,
    );
    assert(verifiedBench?.total_cases === 21, `bench verify total_cases should be 21, got ${verifiedBench?.total_cases}`);
    assert(
      verifiedBench?.verified_cases === 21,
      `bench verify verified_cases should be 21, got ${verifiedBench?.verified_cases}`,
    );
    assert(
      verifiedBench?.mismatched_cases === 0,
      `bench verify mismatched_cases should be 0, got ${verifiedBench?.mismatched_cases}`,
    );
    assert(verifiedBench?.original?.samples?.per_case === 21, "bench verify original per_case samples should be 21");
    assert(verifiedBench?.port?.samples?.per_case === 21, "bench verify port per_case samples should be 21");
    assertBenchSide("bench verified original", verifiedBench?.original, {
      cold_start: 1,
      ipc: 2,
      per_case: 21,
    });
    assertBenchSide("bench verified port", verifiedBench?.port, {
      cold_start: 1,
      ipc: 2,
      per_case: 21,
    });

    for (const [label, verifyValue] of [
      ["string", "yes"],
      ["number", 1],
    ]) {
      const response = await request("tools/call", {
        name: "bench",
        arguments: {
          root: ".",
          unit: "slugify",
          verify: verifyValue,
        },
      });
      assert(
        response.result?.isError === true,
        `bench verify ${label} should fail: ${textOf(response)}`,
      );
      const envelope = response.result?.structuredContent;
      assert(envelope?.ok === false, `bench verify ${label} should return ok=false`);
      assert(
        envelope?.error?.code === "ZA_E_USAGE",
        `bench verify ${label} should return ZA_E_USAGE, got ${envelope?.error?.code}`,
      );
      assert(
        String(envelope?.error?.message ?? "").includes("verify"),
        `bench verify ${label} error should mention verify: ${JSON.stringify(envelope?.error)}`,
      );
    }

    const benchMismatch = makeBenchSlugifyWorkspace("za-bench-mismatch-");
    try {
      fs.copyFileSync(
        path.join(process.cwd(), "fixtures", "echo", "zig", "zig-out", "bin", benchEchoPortName),
        benchMismatch.portPath,
      );
      if (process.platform !== "win32") fs.chmodSync(benchMismatch.portPath, 0o755);
      const response = await request("tools/call", {
        name: "bench",
        arguments: {
          root: benchMismatch.root,
          unit: "slugify",
          rounds: 1,
          warmup: 0,
          ping_samples: 2,
          cold_runs: 1,
          timeout_ms: 30_000,
          verify: true,
        },
      });
      assert(
        response.result?.isError === false,
        `bench verify mismatch returned isError: ${textOf(response)}`,
      );
      const data = response.result?.structuredContent?.data;
      assert(data?.unit === "slugify", "bench verify mismatch unit mismatch");
      assert(data?.verified === false, "bench verify mismatch must not report verified=true");
      assert(data?.verdict === "mismatch", `bench verify mismatch verdict should be mismatch: ${data?.verdict}`);
      assert(data?.total_cases === 21, `bench verify mismatch total_cases should be 21: ${data?.total_cases}`);
      const mismatched = data?.mismatched_cases;
      assert(
        Number.isInteger(mismatched) && mismatched > 0,
        `bench verify mismatch mismatched_cases should be > 0: ${mismatched}`,
      );
      assert(
        Number.isInteger(data?.verified_cases) && data.verified_cases + mismatched === data.total_cases,
        `bench verify mismatch counts mismatch: ${JSON.stringify(data)}`,
      );
      assert(
        data?.verification ===
          `outputs differed for ${mismatched} of ${data.total_cases} cases; run diff for details`,
        `bench verify mismatch verification string mismatch: ${data?.verification}`,
      );
    } finally {
      fs.rmSync(benchMismatch.root, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
    }

    const benchMalformed = makeBenchVerificationFailureWorkspace(
      "za-bench-verify-malformed-",
      "malformed",
    );
    try {
      const response = await request("tools/call", {
        name: "bench",
        arguments: {
          root: benchMalformed.root,
          unit: "slugify",
          rounds: 1,
          warmup: 0,
          ping_samples: 1,
          cold_runs: 1,
          timeout_ms: 30_000,
          verify: true,
        },
      });
      assert(
        response.result?.isError === true,
        `bench malformed verification should fail: ${textOf(response)}`,
      );
      const envelope = response.result?.structuredContent;
      assert(envelope?.ok === false, "bench malformed verification should return ok=false");
      assert(
        envelope?.error?.code === "ZA_E_ABORT",
        `bench malformed verification should return ZA_E_ABORT, got ${envelope?.error?.code}`,
      );
      assert(envelope?.data?.verified !== true, "bench malformed verification returned verified=true");
      assert(
        String(envelope?.error?.message ?? "").includes("malformed JSON response"),
        `bench malformed verification message mismatch: ${JSON.stringify(envelope?.error)}`,
      );
      assert(
        String(envelope?.error?.hint ?? "").includes("case "),
        `bench malformed verification hint should name the case: ${JSON.stringify(envelope?.error)}`,
      );
    } finally {
      fs.rmSync(benchMalformed.root, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
    }

    const benchTimeout = makeBenchVerificationFailureWorkspace(
      "za-bench-verify-timeout-",
      "timeout",
    );
    try {
      const response = await request("tools/call", {
        name: "bench",
        arguments: {
          root: benchTimeout.root,
          unit: "slugify",
          rounds: 1,
          warmup: 0,
          ping_samples: 1,
          cold_runs: 1,
          timeout_ms: 3_000,
          verify: true,
        },
      });
      assert(
        response.result?.isError === true,
        `bench timeout verification should fail: ${textOf(response)}`,
      );
      const envelope = response.result?.structuredContent;
      assert(envelope?.ok === false, "bench timeout verification should return ok=false");
      assert(
        envelope?.error?.code === "ZA_E_TIMEOUT",
        `bench timeout verification should return ZA_E_TIMEOUT, got ${envelope?.error?.code}`,
      );
      assert(envelope?.data?.verified !== true, "bench timeout verification returned verified=true");
      assert(
        String(envelope?.error?.hint ?? "").includes("case "),
        `bench timeout verification hint should name the case: ${JSON.stringify(envelope?.error)}`,
      );
    } finally {
      fs.rmSync(benchTimeout.root, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
    }

    const benchCanonical = makeBenchSlugifyWorkspace("za-bench-canonical-");
    try {
      const originalDriver = fs.readFileSync(benchCanonical.driverPath, "utf8");
      const reverseHelper = [
        "def _reverse_keys(value: Any) -> Any:",
        "    if isinstance(value, dict):",
        "        return {key: _reverse_keys(value[key]) for key in reversed(list(value.keys()))}",
        "    if isinstance(value, list):",
        "        return [_reverse_keys(item) for item in value]",
        "    return value",
      ].join("\n");
      const patchedDriver = originalDriver
        .replace("def main() -> None:", `${reverseHelper}\n\n\ndef main() -> None:`)
        .replace(
          'sys.stdout.write(json.dumps(response, ensure_ascii=False, separators=(",", ":")) + "\\n")',
          'sys.stdout.write(json.dumps(_reverse_keys(response), ensure_ascii=False, separators=(",", ":")) + "\\n")',
        );
      assert(
        patchedDriver !== originalDriver &&
          patchedDriver.includes("_reverse_keys(response)") &&
          patchedDriver.includes("def _reverse_keys"),
        "failed to patch canonical key-order driver",
      );
      fs.writeFileSync(benchCanonical.driverPath, patchedDriver);
      const canonicalCases = fs
        .readFileSync(benchCanonical.casesPath, "utf8")
        .trimEnd()
        .split(/\r?\n/)
        .map((line) => JSON.parse(line));
      assert(canonicalCases.length === 21, "canonical workspace cases should be 21");
      assert(
        canonicalCases.some((item) => item.fn === "nope") &&
          canonicalCases.some((item) => !("fn" in item)) &&
          canonicalCases.some((item) => Array.isArray(item.args) && item.args.length === 0) &&
          canonicalCases.some((item) => item.args?.[0]?.t === "int"),
        "canonical workspace should include error outcome cases",
      );
      const response = await request("tools/call", {
        name: "bench",
        arguments: {
          root: benchCanonical.root,
          unit: "slugify",
          rounds: 1,
          warmup: 0,
          ping_samples: 2,
          cold_runs: 1,
          timeout_ms: 30_000,
          verify: true,
        },
      });
      assert(
        response.result?.isError === false,
        `bench canonical key-order verification returned isError: ${textOf(response)}`,
      );
      const data = response.result?.structuredContent?.data;
      assert(data?.verified === true, `reordered keys/error outcomes should verify=true: ${JSON.stringify(data)}`);
      assert(
        ["ship", "inconclusive", "keep_original"].includes(data?.verdict),
        `canonical verification verdict should be the timing verdict: ${data?.verdict}`,
      );
      assert(data?.total_cases === 21, `canonical verification total_cases should be 21: ${data?.total_cases}`);
      assert(
        data?.verified_cases === 21,
        `canonical verification verified_cases should be 21: ${data?.verified_cases}`,
      );
      assert(
        data?.mismatched_cases === 0,
        `canonical verification mismatched_cases should be 0: ${data?.mismatched_cases}`,
      );
      assert(
        data?.verification === "outputs matched for 21 cases (live diff)",
        `canonical verification string mismatch: ${data?.verification}`,
      );
    } finally {
      fs.rmSync(benchCanonical.root, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
    }

    const fuzzResponse = await request("tools/call", {
      name: "fuzz",
      arguments: {
        root: ".",
        unit: "slugify",
        count: 100,
        rounds: 2,
        seed: 424242,
        keep_temp: false,
        temp_limit: 0,
        timeout_ms: 30_000,
      },
    });
    assert(fuzzResponse.result?.isError === false, `fuzz returned isError: ${textOf(fuzzResponse)}`);
    const fuzzData = fuzzResponse.result?.structuredContent?.data;
    assert(fuzzData?.generated === 200, "fuzz generated should be 200");
    assert(fuzzData?.rounds === 2, "fuzz rounds should be 2");
    assert(fuzzData?.passed === 200, "fuzz should pass 200 generated cases");
    assert(fuzzData?.failed === 0, "fuzz should have no mismatches for slugify");
    assert(fuzzData?.verdict === "pass", "fuzz verdict should be pass");
    assert(fuzzData?.provenance === "fuzz", "fuzz provenance missing");
    assert(Array.isArray(fuzzData?.mismatches) && fuzzData.mismatches.length === 0, "fuzz mismatches should be empty");
    assert(
      typeof fuzzData?.cases_hash === "string" && /^sha256:[0-9a-f]{64}$/.test(fuzzData.cases_hash),
      "fuzz cases_hash malformed",
    );
    assert(!("cases" in fuzzData), "no-temp root fuzz should omit cases path");
    assert(tempLeftovers(".", "slugify").length === 0, "slugify fuzz left temp files");

    const noTempFuzz = await request("tools/call", {
      name: "fuzz",
      arguments: {
        root: ".",
        unit: "slugify",
        count: 1,
        seed: 1,
        keep_temp: false,
        temp_limit: 0,
        timeout_ms: 30_000,
      },
    });
    assert(noTempFuzz.result?.isError === false, "no-temp fuzz failed");
    const noTempData = noTempFuzz.result?.structuredContent?.data;
    assert(noTempData?.temp_kept === false, "fuzz temp_kept should be false");
    assert(!("cases" in noTempData), "no-temp fuzz should omit cases path");

    const echoInt = await request("tools/call", {
      name: "fuzz",
      arguments: {
        root: ".",
        unit: "echo",
        count: 20,
        seed: 11,
        keep_temp: false,
        temp_limit: 0,
        timeout_ms: 30_000,
      },
    });
    assert(echoInt.result?.isError === false, `echo int fuzz failed: ${textOf(echoInt)}`);
    const echoIntData = echoInt.result?.structuredContent?.data;
    assert(echoIntData?.generator === "int", "echo should use the int generator");
    assert(echoIntData?.generated === 20 && echoIntData?.passed === 20, "echo int fuzz should pass 20");
    assert(tempLeftovers(".", "echo").length === 0, "echo fuzz left temp files");

    const echoBool = await request("tools/call", {
      name: "fuzz",
      arguments: {
        root: ".",
        unit: "echo-bool",
        count: 2,
        seed: 12,
        keep_temp: false,
        temp_limit: 0,
        timeout_ms: 30_000,
      },
    });
    assert(echoBool.result?.isError === false, `echo bool fuzz failed: ${textOf(echoBool)}`);
    const echoBoolData = echoBool.result?.structuredContent?.data;
    assert(echoBoolData?.generator === "bool", "echo bool run should use the bool generator");
    assert(echoBoolData?.generated === 2 && echoBoolData?.passed === 2, "echo bool fuzz should pass 2");
    assert(tempLeftovers(".", "echo-bool").length === 0, "echo-bool fuzz left temp files");

    const echoFloat = await request("tools/call", {
      name: "fuzz",
      arguments: {
        root: ".",
        unit: "echo-float",
        count: 20,
        seed: 13,
        keep_temp: false,
        temp_limit: 0,
        timeout_ms: 30_000,
      },
    });
    assert(echoFloat.result?.isError === false, `echo float fuzz failed: ${textOf(echoFloat)}`);
    const echoFloatData = echoFloat.result?.structuredContent?.data;
    assert(echoFloatData?.generator === "float", "echo float run should use the float generator");
    assert(echoFloatData?.generated === 20 && echoFloatData?.passed === 20, "echo float fuzz should pass 20");
    assert(tempLeftovers(".", "echo-float").length === 0, "echo-float fuzz left temp files");

    const keepWorkspace = makeFuzzWorkspace("za-fuzz-keep-");
    try {
      const seededRecord = await request("tools/call", {
        name: "record",
        arguments: { root: keepWorkspace.root, unit: "slugify", timeout_ms: 30_000 },
      });
      assert(seededRecord.result?.isError === false, "temp workspace record failed");

      const keepArgs = {
        root: keepWorkspace.root,
        unit: "slugify",
        count: 5,
        seed: 7,
        keep: "all",
        timeout_ms: 30_000,
      };
      const firstKeep = await request("tools/call", { name: "fuzz", arguments: keepArgs });
      assert(firstKeep.result?.isError === false, `fuzz keep returned isError: ${textOf(firstKeep)}`);
      const firstKeepData = firstKeep.result?.structuredContent?.data;
      assert(firstKeepData?.kept === 5, `fuzz keep wrote ${firstKeepData?.kept} cases`);
      assert(fs.existsSync(keepWorkspace.fuzzCases), "fuzz keep cases file missing");
      const keptLines = fs.readFileSync(keepWorkspace.fuzzCases, "utf8").trimEnd().split("\n");
      assert(keptLines.length === 5, "fuzz keep should write 5 cases");
      for (const line of keptLines) {
        const keptCase = JSON.parse(line);
        assert(keptCase.meta?.provenance === "fuzz", "kept fuzz case provenance mismatch");
      }

      const secondKeep = await request("tools/call", { name: "fuzz", arguments: keepArgs });
      assert(secondKeep.result?.isError === false, "second fuzz keep failed");
      assert(
        secondKeep.result?.structuredContent?.data?.kept === 0,
        "second fuzz keep should add no duplicate cases",
      );
      assert(
        fs.readFileSync(keepWorkspace.fuzzCases, "utf8").trimEnd().split("\n").length === 5,
        "fuzz keep dedupe changed the file",
      );

      const keepGate = await request("tools/call", {
        name: "gate",
        arguments: { root: keepWorkspace.root, unit: "slugify", timeout_ms: 30_000 },
      });
      assert(keepGate.result?.isError === false, `gate with fuzz cases failed: ${textOf(keepGate)}`);
      const keepGateData = keepGate.result?.structuredContent?.data;
      assert(keepGateData?.fuzz_passed === 5, "gate should replay 5 fuzz cases");
      assert(keepGateData?.fuzz_failed === 0, "gate fuzz cases should pass");
      assert(
        /^sha256:[0-9a-f]{64}$/.test(keepGateData?.fuzz_cases_hash),
        "gate fuzz_cases_hash malformed",
      );
      const keepGateChecks = new Map((keepGateData?.checks ?? []).map((check) => [check.id, check]));
      assert(keepGateChecks.get("fuzz")?.status === "pass", "gate fuzz check should pass");
      const evidencePath = path.join(
        keepWorkspace.root,
        "fixtures",
        "slugify",
        "evidence",
        "gate.json",
      );
      assert(fs.existsSync(evidencePath), "gate evidence missing after fuzz gate");
      const evidence = JSON.parse(fs.readFileSync(evidencePath, "utf8"));
      assert(evidence.fuzz_passed === 5, "gate evidence fuzz count mismatch");

      const fuzzContent = fs.readFileSync(keepWorkspace.fuzzCases, "utf8");
      const fuzzLines = fuzzContent.trimEnd().split("\n");

      const mismatchCase = JSON.parse(fuzzLines[0]);
      mismatchCase.expect.ok.v = "tampered-fuzz";
      fuzzLines[0] = JSON.stringify(mismatchCase);
      fs.writeFileSync(keepWorkspace.fuzzCases, fuzzLines.join("\n") + "\n");
      const fuzzMismatch = await request("tools/call", {
        name: "gate",
        arguments: { root: keepWorkspace.root, unit: "slugify", timeout_ms: 30_000 },
      });
      assert(fuzzMismatch.result?.isError === true, "gate should fail on fuzz mismatch");
      assert(
        fuzzMismatch.result?.structuredContent?.error?.code === "ZA_E_GATE",
        `fuzz mismatch code mismatch: ${fuzzMismatch.result?.structuredContent?.error?.code}`,
      );
      const mismatchEvidence = JSON.parse(fs.readFileSync(evidencePath, "utf8"));
      assert(mismatchEvidence.passed === false, "failure evidence should record passed=false");
      assert(mismatchEvidence.error?.code === "ZA_E_GATE", "failure evidence code mismatch");
      const failureSchema = spawnSync(
        pythonExe,
        ["tests/validate_gate.py", "schemas/gate.evidence.schema.json", evidencePath],
        { cwd: process.cwd(), encoding: "utf8" },
      );
      assert(
        failureSchema.status === 0,
        `failure evidence schema failed: ${failureSchema.stdout}${failureSchema.stderr}`,
      );

      fs.writeFileSync(keepWorkspace.fuzzCases, fuzzContent);
      const staleLines = fuzzContent.trimEnd().split("\n");
      const staleCase = JSON.parse(staleLines[0]);
      staleCase.meta.source_hash =
        "sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";
      staleLines[0] = JSON.stringify(staleCase);
      fs.writeFileSync(keepWorkspace.fuzzCases, staleLines.join("\n") + "\n");
      const fuzzStale = await request("tools/call", {
        name: "gate",
        arguments: { root: keepWorkspace.root, unit: "slugify", timeout_ms: 30_000 },
      });
      assert(fuzzStale.result?.isError === true, "gate should fail on stale fuzz source hash");
      assert(
        fuzzStale.result?.structuredContent?.error?.code === "ZA_E_STALE",
        `fuzz stale code mismatch: ${fuzzStale.result?.structuredContent?.error?.code}`,
      );
      const staleEvidence = JSON.parse(fs.readFileSync(evidencePath, "utf8"));
      assert(staleEvidence.passed === false && staleEvidence.stale === true, "stale evidence mismatch");
      assert(staleEvidence.error?.code === "ZA_E_STALE", "stale evidence code mismatch");

      const noMetaCase = JSON.parse(fuzzLines[1]);
      delete noMetaCase.meta.source_hash;
      staleLines[1] = JSON.stringify(noMetaCase);
      fs.writeFileSync(keepWorkspace.fuzzCases, staleLines.join("\n") + "\n");
      const fuzzNoMeta = await request("tools/call", {
        name: "gate",
        arguments: { root: keepWorkspace.root, unit: "slugify", timeout_ms: 30_000 },
      });
      assert(fuzzNoMeta.result?.isError === true, "gate should fail on fuzz case without source hash");
      assert(
        fuzzNoMeta.result?.structuredContent?.error?.code === "ZA_E_STALE",
        `fuzz no-meta code mismatch: ${fuzzNoMeta.result?.structuredContent?.error?.code}`,
      );
      const noMetaEvidence = JSON.parse(fs.readFileSync(evidencePath, "utf8"));
      assert(noMetaEvidence.passed === false && noMetaEvidence.stale === true, "no-meta evidence mismatch");

      fs.writeFileSync(keepWorkspace.fuzzCases, fuzzContent);

      // Source change + keep must refresh the same canonical ids instead of
      // leaving stale meta.source_hash behind.
      fs.appendFileSync(
        path.join(keepWorkspace.root, "fixtures", "slugify", "python", "driver.py"),
        "\n# refresh test\n",
      );
      fs.appendFileSync(
        path.join(keepWorkspace.root, "fixtures", "slugify", "python", "slugify.py"),
        "\n# refresh test\n",
      );
      const refreshedRecord = await request("tools/call", {
        name: "record",
        arguments: { root: keepWorkspace.root, unit: "slugify", timeout_ms: 30_000 },
      });
      assert(refreshedRecord.result?.isError === false, "refresh record failed");
      const refreshedSourceHash = refreshedRecord.result?.structuredContent?.data?.source_hash;

      const refreshedKeep = await request("tools/call", { name: "fuzz", arguments: keepArgs });
      assert(refreshedKeep.result?.isError === false, "refresh fuzz keep failed");
      assert(
        refreshedKeep.result?.structuredContent?.data?.kept === 0,
        "refresh keep should not add cases",
      );
      assert(
        refreshedKeep.result?.structuredContent?.data?.refreshed === 5,
        "refresh keep should refresh 5 cases",
      );
      const refreshedLines = fs
        .readFileSync(keepWorkspace.fuzzCases, "utf8")
        .trimEnd()
        .split("\n");
      assert(
        JSON.parse(refreshedLines[0]).meta.source_hash === refreshedSourceHash,
        "refresh keep did not update meta.source_hash",
      );
      const refreshedGate = await request("tools/call", {
        name: "gate",
        arguments: { root: keepWorkspace.root, unit: "slugify", timeout_ms: 30_000 },
      });
      assert(refreshedGate.result?.isError === false, "gate after fuzz refresh failed");

      const lockPath = path.join(
        keepWorkspace.root,
        "fixtures",
        "slugify",
        "cases",
        "cases.lock.json",
      );
      const lockResult = await request("tools/call", {
        name: "lock",
        arguments: { root: keepWorkspace.root, unit: "slugify" },
      });
      assert(lockResult.result?.isError === false, `lock failed: ${textOf(lockResult)}`);
      const lockData = lockResult.result?.structuredContent?.data;
      assert(lockData?.ids === 21, `lock ids mismatch: ${lockData?.ids}`);
      assert(fs.existsSync(lockPath), "cases.lock.json missing after lock");
      const lockFile = JSON.parse(fs.readFileSync(lockPath, "utf8"));
      assert(
        lockFile.v === 1 && lockFile.unit === "slugify" && lockFile.ids.length === 21,
        "lock header mismatch",
      );
      assert(
        /^sha256:[0-9a-f]{64}$/.test(lockFile.cases_hash),
        "lock cases_hash malformed",
      );

      const lockedGate = await request("tools/call", {
        name: "gate",
        arguments: { root: keepWorkspace.root, unit: "slugify", timeout_ms: 30_000 },
      });
      assert(lockedGate.result?.isError === false, `locked gate failed: ${textOf(lockedGate)}`);
      const lockedChecks = new Map(
        (lockedGate.result?.structuredContent?.data?.checks ?? []).map((check) => [check.id, check]),
      );
      assert(lockedChecks.get("tamper")?.status === "pass", "tamper check should pass with a lock");

      const tamperedLock = JSON.parse(JSON.stringify(lockFile));
      tamperedLock.ids[0] = `sha256:${"0".repeat(64)}`;
      fs.writeFileSync(lockPath, JSON.stringify(tamperedLock, null, 2) + "\n");
      const tamperGate = await request("tools/call", {
        name: "gate",
        arguments: { root: keepWorkspace.root, unit: "slugify", timeout_ms: 30_000 },
      });
      assert(tamperGate.result?.isError === true, "tampered lock should fail gate");
      assert(
        tamperGate.result?.structuredContent?.error?.code === "ZA_E_CHEAT",
        `tamper code mismatch: ${tamperGate.result?.structuredContent?.error?.code}`,
      );
      const tamperEvidence = JSON.parse(fs.readFileSync(evidencePath, "utf8"));
      assert(tamperEvidence.checks?.[0]?.id === "tamper", "tamper evidence id mismatch");
      assert(
        tamperEvidence.checks[0].status === "fail" &&
          tamperEvidence.checks[0].details?.phase === "recorded",
        "tamper evidence row mismatch",
      );
      assert(tamperEvidence.error?.code === "ZA_E_CHEAT", "tamper evidence code mismatch");
      fs.writeFileSync(lockPath, JSON.stringify(lockFile, null, 2) + "\n");
    } finally {
      fs.rmSync(keepWorkspace.root, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
    }

    const committedRecordedPath = path.join(
      process.cwd(),
      "fixtures",
      "slugify",
      "cases",
      "cases.recorded.jsonl",
    );
    const committedRecordedBytes = fs.readFileSync(committedRecordedPath);
    const committedRecordedBackupPath = `${committedRecordedPath}.bak`;
    assert(
      !fs.existsSync(committedRecordedBackupPath),
      "fixture repo should not start with a stale cases.recorded.jsonl.bak",
    );
    const recordSidecars = ["recorded-from.json", "noise.json", "index.json", "quarantine.jsonl"];
    let recordedData;
    try {
      const recorded = await request("tools/call", {
        name: "record",
        arguments: { root: ".", unit: "slugify", timeout_ms: 30_000 },
      });
      assert(recorded.result?.isError === false, `record returned isError: ${textOf(recorded)}`);
      recordedData = recorded.result?.structuredContent?.data;
      assert(recordedData?.unit === "slugify", "record data.unit mismatch");
      assert(recordedData?.recorded === 21, `record recorded should be 21, got ${recordedData?.recorded}`);
      assert(recordedData?.quarantined === 0, "record quarantined should be 0");
      assert(recordedData?.seed === 0, `legacy record seed should be 0, got ${recordedData?.seed}`);
      assert(
        Array.isArray(recordedData?.noise) && recordedData.noise.length === 0,
        `legacy record noise should be empty: ${JSON.stringify(recordedData?.noise)}`,
      );
      assert(Array.isArray(recordedData?.warnings), "record warnings should be an array");
      assert(
        typeof recordedData?.source_hash === "string" && /^sha256:[0-9a-f]{64}$/.test(recordedData.source_hash),
        "record source_hash malformed",
      );
      assert(
        typeof recordedData?.cases_hash === "string" && /^sha256:[0-9a-f]{64}$/.test(recordedData.cases_hash),
        "record cases_hash malformed",
      );
      assert(
        recordedData?.cases === "fixtures/slugify/cases/cases.recorded.jsonl",
        `record cases path should be workspace-relative: ${recordedData?.cases}`,
      );
      assert(!path.isAbsolute(recordedData.cases), "record cases path must not be absolute");
      const recordedCasesAbs = path.resolve(process.cwd(), recordedData.cases);
      assert(
        recordedCasesAbs === committedRecordedPath,
        `record cases path resolves to the wrong file: ${recordedCasesAbs}`,
      );
      assert(fs.existsSync(recordedCasesAbs), "recorded cases file was not written");
      assert(
        fs.readFileSync(recordedCasesAbs).equals(committedRecordedBytes),
        "legacy record changed the committed recorded case bytes",
      );
      assert(
        recordedData.cases_hash ===
          `sha256:${createHash("sha256").update(fs.readFileSync(recordedCasesAbs)).digest("hex")}`,
        "record cases_hash does not match recorded case bytes",
      );
      for (const sidecar of recordSidecars) {
        assert(
          !fs.existsSync(path.join(path.dirname(recordedCasesAbs), sidecar)),
          `legacy record must not create ${sidecar} in the fixture repo`,
        );
        assert(
          !fs.existsSync(path.join(path.dirname(recordedCasesAbs), `${sidecar}.bak`)),
          `legacy record must not create ${sidecar}.bak in the fixture repo`,
        );
      }
      assert(
        fs.existsSync(committedRecordedBackupPath),
        "legacy record should back up the existing recorded cases to .bak",
      );
      assert(
        fs.readFileSync(committedRecordedBackupPath).equals(committedRecordedBytes),
        "legacy .bak should contain the pre-overwrite recorded case bytes",
      );
    } finally {
      fs.rmSync(committedRecordedBackupPath, { force: true });
    }

    // record expanded: generated inputs, extra inputs, dry_run, sidecars,
    // unstable quarantine, and coverage. All writes stay in temp workspaces.
    {
      const recordSchemaDir = fs.mkdtempSync(path.join(os.tmpdir(), "za-record-schema-"));
      const recordTempDirs = [recordSchemaDir];
      let recordSchemaIndex = 0;
      const recordValidate = (label, schemaRel, data) => {
        recordSchemaIndex += 1;
        const dataPath = path.join(recordSchemaDir, `result-${recordSchemaIndex}.json`);
        fs.writeFileSync(dataPath, JSON.stringify(data, null, 2) + "\n");
        const check = spawnSync(
          pythonExe,
          ["tests/validate_result.py", schemaRel, dataPath, label],
          { cwd: process.cwd(), encoding: "utf8" },
        );
        assert(
          check.status === 0,
          `record schema failed for ${label}: ${check.stdout}${check.stderr}`,
        );
      };
      const recordCall = async (label, args) => {
        const response = await request("tools/call", { name: "record", arguments: args });
        assert(
          response.result?.isError === false,
          `${label}: record returned isError: ${textOf(response)}`,
        );
        const envelope = response.result?.structuredContent;
        assert(envelope?.ok === true, `${label}: envelope not ok`);
        if (envelope.data?.cases !== undefined) {
          assert(
            typeof envelope.data.cases === "string" && !path.isAbsolute(envelope.data.cases),
            `${label}: cases path must be workspace-relative, got ${envelope.data.cases}`,
          );
        }
        return envelope.data;
      };
      const assertRecordErrorRedacted = (label, error, root, forbidden = []) => {
        const text = [
          String(error?.message ?? ""),
          String(error?.hint ?? ""),
          String(error?.stderr_tail ?? ""),
          JSON.stringify(error ?? {}),
        ].join("\n");
        const secrets = [
          root,
          path.resolve(root),
          root.split(path.sep).join("/"),
          path.resolve(root).split(path.sep).join("/"),
          pythonExe,
          ...forbidden,
        ].filter((item) => typeof item === "string" && item.length > 4);
        for (const secret of secrets) {
          const escapedSecret = JSON.stringify(secret).slice(1, -1);
          assert(
            !text.includes(secret) && !text.includes(escapedSecret),
            `${label}: error leaked absolute path '${secret}': ${JSON.stringify(error)}`,
          );
        }
      };
      const recordError = async (label, args, code) => {
        const response = await request("tools/call", { name: "record", arguments: args });
        assert(
          response.result?.isError === true,
          `${label}: expected isError true, got ${textOf(response)}`,
        );
        const envelope = response.result?.structuredContent;
        assert(envelope?.ok === false, `${label}: expected envelope ok=false`);
        assert(
          envelope?.error?.code === code,
          `${label}: expected ${code}, got ${envelope?.error?.code}`,
        );
        return envelope.error;
      };
      const makeRecordSlugifyWorkspace = (prefix) => {
        const root = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
        recordTempDirs.push(root);
        fs.cpSync(
          path.join(process.cwd(), "fixtures", "slugify", "python"),
          path.join(root, "fixtures", "slugify", "python"),
          {
            recursive: true,
            filter: (entry) => path.basename(entry) !== "__pycache__",
          },
        );
        const casesDir = path.join(root, "fixtures", "slugify", "cases");
        fs.mkdirSync(casesDir, { recursive: true });
        fs.copyFileSync(
          path.join(process.cwd(), "fixtures", "slugify", "cases", "cases.jsonl"),
          path.join(casesDir, "cases.jsonl"),
        );
        return {
          root,
          casesDir,
          recordedPath: path.join(casesDir, "cases.recorded.jsonl"),
          sidecarPath: (name) => path.join(casesDir, name),
        };
      };
      const listCoverLeftovers = (dir) => {
        const found = [];
        const walk = (current) => {
          for (const entry of fs.readdirSync(current, { withFileTypes: true })) {
            const full = path.join(current, entry.name);
            if (entry.isDirectory()) walk(full);
            else if (entry.name.endsWith(".cover")) found.push(full);
          }
        };
        walk(dir);
        return found;
      };
      const validateRecordedCases = (label, casesPath, expectedCount) => {
        const check = spawnSync(
          pythonExe,
          ["tests/validate_cases.py", "schemas/case.schema.json", casesPath, String(expectedCount)],
          { cwd: process.cwd(), encoding: "utf8" },
        );
        assert(
          check.status === 0,
          `${label}: recorded cases schema failed: ${check.stdout}${check.stderr}`,
        );
      };
      try {
        // workspaces: expanded on W1, legacy-only on W2.
        const recordW1 = makeRecordSlugifyWorkspace("za-record-expanded-");
        const recordW2 = makeRecordSlugifyWorkspace("za-record-legacy-");

        // dry_run returns full data but writes nothing.
        const dryRun = await recordCall("record dry_run", {
          root: recordW1.root,
          unit: "slugify",
          count: 3,
          seed: 11,
          dry_run: true,
          timeout_ms: 30_000,
        });
        assert(dryRun?.unit === "slugify" && dryRun?.seed === 11, "dry_run unit/seed mismatch");
        assert(dryRun?.recorded === 24, `dry_run recorded should be 24, got ${dryRun?.recorded}`);
        assert(dryRun?.quarantined === 0, "dry_run quarantined should be 0");
        assert(
          Array.isArray(dryRun?.noise) && dryRun.noise.length === 0,
          `dry_run stable noise should be empty: ${JSON.stringify(dryRun?.noise)}`,
        );
        assert(Array.isArray(dryRun?.warnings), "dry_run warnings should be an array");
        assert(
          dryRun?.coverage?.lines > 0 && dryRun?.coverage?.functions > 0,
          `dry_run coverage should come from python trace: ${JSON.stringify(dryRun?.coverage)}`,
        );
        assert(
          dryRun?.coverage?.branches >= 0 && dryRun?.coverage?.branches <= 1,
          `dry_run branch proxy out of range: ${dryRun?.coverage?.branches}`,
        );
        recordValidate("record dry_run", "schemas/record.result.schema.json", dryRun);
        assert(
          JSON.stringify(fs.readdirSync(recordW1.casesDir)) === JSON.stringify(["cases.jsonl"]),
          `dry_run wrote files: ${JSON.stringify(fs.readdirSync(recordW1.casesDir))}`,
        );

        // real expanded run: primary 21 + generated 3, sidecars, coverage.
        const expanded = await recordCall("record expanded", {
          root: recordW1.root,
          unit: "slugify",
          count: 3,
          seed: 11,
          timeout_ms: 30_000,
        });
        assert(expanded?.seed === 11, `expanded seed mismatch: ${expanded?.seed}`);
        assert(expanded?.recorded === 24, `expanded recorded should be 24, got ${expanded?.recorded}`);
        assert(expanded?.quarantined === 0, "expanded quarantined should be 0");
        assert(
          Array.isArray(expanded?.noise) && expanded.noise.length === 0,
          `expanded stable noise should be empty: ${JSON.stringify(expanded?.noise)}`,
        );
        assert(
          JSON.stringify(expanded?.coverage) === JSON.stringify(dryRun?.coverage),
          `expanded and dry_run coverage differ: ${JSON.stringify(expanded?.coverage)} vs ${JSON.stringify(dryRun?.coverage)}`,
        );
        assert(
          expanded?.cases_hash === dryRun?.cases_hash &&
            expanded?.source_hash === dryRun?.source_hash,
          "expanded and dry_run hashes differ",
        );
        assert(
          expanded?.cases === "fixtures/slugify/cases/cases.recorded.jsonl",
          `expanded cases path should be workspace-relative: ${expanded?.cases}`,
        );
        assert(!path.isAbsolute(expanded.cases), "expanded cases path must not be absolute");
        assert(
          path.resolve(recordW1.root, expanded.cases) === path.resolve(recordW1.recordedPath),
          `expanded cases path mismatch: ${expanded?.cases}`,
        );
        recordValidate("record expanded", "schemas/record.result.schema.json", expanded);
        assert(fs.existsSync(recordW1.recordedPath), "expanded record did not write cases");
        for (const name of ["cases.recorded.jsonl", ...recordSidecars]) {
          assert(
            !fs.existsSync(recordW1.sidecarPath(`${name}.bak`)),
            `first expanded record should not create ${name}.bak when no prior file exists`,
          );
        }
        validateRecordedCases("record expanded", recordW1.recordedPath, 24);

        const expandedBytes = fs.readFileSync(recordW1.recordedPath);
        assert(
          expanded?.cases_hash ===
            `sha256:${createHash("sha256").update(expandedBytes).digest("hex")}`,
          "expanded cases_hash does not match recorded bytes",
        );
        const expandedLines = expandedBytes
          .toString("utf8")
          .trimEnd()
          .split(/\r?\n/)
          .map((line) => JSON.parse(line));
        assert(expandedLines.length === 24, `expanded file should have 24 lines, got ${expandedLines.length}`);
        const generatedLines = expandedLines.filter(
          (line) => line.meta?.provenance === "generated",
        );
        assert(generatedLines.length === 3, `expected 3 generated cases, got ${generatedLines.length}`);
        for (const line of generatedLines) {
          assert(line.meta?.seed === 11, `generated case seed mismatch: ${JSON.stringify(line.meta)}`);
        }
        assert(
          expandedLines.filter((line) => line.meta?.provenance !== "generated").length === 21,
          "expanded record should keep the 21 primary cases",
        );
        for (const sidecar of recordSidecars) {
          assert(
            fs.existsSync(recordW1.sidecarPath(sidecar)),
            `expanded record missing sidecar ${sidecar}`,
          );
        }
        const recordedFrom = JSON.parse(
          fs.readFileSync(recordW1.sidecarPath("recorded-from.json"), "utf8"),
        );
        assert(
          recordedFrom?.v === 1 &&
            recordedFrom?.unit === "slugify" &&
            recordedFrom?.source_hash === expanded.source_hash &&
            recordedFrom?.seed === 11 &&
            typeof recordedFrom?.count === "number" &&
            recordedFrom?.cases_hash === expanded.cases_hash,
          `recorded-from.json mismatch: ${JSON.stringify(recordedFrom)}`,
        );
        const noiseFile = JSON.parse(
          fs.readFileSync(recordW1.sidecarPath("noise.json"), "utf8"),
        );
        assert(
          noiseFile?.v === 1 &&
            Array.isArray(noiseFile?.patterns) &&
            noiseFile.patterns.length === 0,
          `noise.json should be empty for stable record: ${JSON.stringify(noiseFile)}`,
        );
        const indexFile = JSON.parse(
          fs.readFileSync(recordW1.sidecarPath("index.json"), "utf8"),
        );
        assert(
          indexFile?.v === 1 &&
            indexFile?.unit === "slugify" &&
            indexFile?.count === 24 &&
            indexFile?.cases_hash === expanded.cases_hash &&
            Array.isArray(indexFile?.ids),
          `index.json header mismatch: ${JSON.stringify(indexFile)}`,
        );
        assert(indexFile.ids.length === 24, `index.json ids length mismatch: ${indexFile.ids.length}`);
        assert(
          JSON.stringify(indexFile.ids) === JSON.stringify(expandedLines.map((line) => line.id)),
          "index.json ids should follow recorded case order",
        );
        assert(
          JSON.stringify(indexFile.coverage) === JSON.stringify(expanded.coverage),
          `index.json coverage mismatch: ${JSON.stringify(indexFile.coverage)}`,
        );
        assert(
          fs.readFileSync(recordW1.sidecarPath("quarantine.jsonl"), "utf8").trim() === "",
          "stable expanded record should have an empty quarantine.jsonl",
        );
        assert(
          listCoverLeftovers(recordW1.root).length === 0,
          `record left .cover files: ${JSON.stringify(listCoverLeftovers(recordW1.root))}`,
        );

        // Same count/seed must be deterministic; every overwritten output is backed up.
        const expandedSidecarBytes = new Map(
          recordSidecars.map((name) => [name, fs.readFileSync(recordW1.sidecarPath(name))]),
        );
        const expandedAgain = await recordCall("record expanded repeat", {
          root: recordW1.root,
          unit: "slugify",
          count: 3,
          seed: 11,
          timeout_ms: 30_000,
        });
        assert(
          JSON.stringify(expandedAgain) === JSON.stringify(expanded),
          "expanded record data changed on repeat",
        );
        assert(
          fs.readFileSync(recordW1.recordedPath).equals(expandedBytes),
          "expanded record bytes changed on repeat",
        );
        assert(
          fs.existsSync(recordW1.sidecarPath("cases.recorded.jsonl.bak")),
          "expanded repeat should back up the previous recorded cases",
        );
        assert(
          fs.readFileSync(recordW1.sidecarPath("cases.recorded.jsonl.bak")).equals(expandedBytes),
          "recorded cases .bak should contain the pre-overwrite bytes",
        );
        for (const sidecar of recordSidecars) {
          assert(
            fs.existsSync(recordW1.sidecarPath(`${sidecar}.bak`)),
            `expanded repeat should back up the previous ${sidecar}`,
          );
          assert(
            fs.readFileSync(recordW1.sidecarPath(`${sidecar}.bak`)).equals(
              expandedSidecarBytes.get(sidecar),
            ),
            `${sidecar}.bak should contain the pre-overwrite bytes`,
          );
        }

        // Seed omitted in expanded mode is generated and returned. Use echo's
        // int generator: its first generated value is the fixed edge value 0,
        // which cannot collide with the five echo primary cases. The slugify
        // string generator can randomly emit "" (already a primary case), so
        // asserting 22 there was a genuine RNG-dependent test flake.
        const randomSeedRoot = fs.mkdtempSync(path.join(os.tmpdir(), "za-record-random-seed-"));
        recordTempDirs.push(randomSeedRoot);
        fs.cpSync(
          path.join(process.cwd(), "fixtures", "echo", "python"),
          path.join(randomSeedRoot, "fixtures", "echo", "python"),
          {
            recursive: true,
            filter: (entry) => path.basename(entry) !== "__pycache__",
          },
        );
        const randomSeedCasesDir = path.join(randomSeedRoot, "fixtures", "echo", "cases");
        fs.mkdirSync(randomSeedCasesDir, { recursive: true });
        fs.copyFileSync(
          path.join(process.cwd(), "fixtures", "echo", "cases", "cases.jsonl"),
          path.join(randomSeedCasesDir, "cases.jsonl"),
        );
        const randomSeed = await recordCall("record random seed", {
          root: randomSeedRoot,
          unit: "echo",
          count: 1,
          dry_run: true,
          timeout_ms: 30_000,
        });
        assert(
          Number.isInteger(randomSeed?.seed) && randomSeed.seed >= 0,
          `expanded record without seed should return a seed: ${randomSeed?.seed}`,
        );
        assert(
          randomSeed?.unit === "echo",
          `random seed workspace unit should be echo: ${randomSeed?.unit}`,
        );
        assert(
          randomSeed?.recorded === 6,
          `random seed recorded should be 6 (5 primary + 1 generated), got ${randomSeed?.recorded}`,
        );
        assert(
          randomSeed?.quarantined === 0,
          `random seed echo should quarantine 0 cases, got ${randomSeed?.quarantined}`,
        );

        // extra inputs: 2 new typed inputs + 1 generated + 21 primary = 24.
        const inputsPath = path.join(recordW1.root, "record-inputs.jsonl");
        fs.writeFileSync(
          inputsPath,
          [
            '{"fn":"slugify","args":[{"t":"string","v":"Input One"}]}',
            '{"args":[{"t":"string","v":"Input Two"}]}',
          ].join("\n") + "\n",
        );
        const withInputs = await recordCall("record inputs", {
          root: recordW1.root,
          unit: "slugify",
          count: 1,
          seed: 5,
          inputs: "record-inputs.jsonl",
          timeout_ms: 30_000,
        });
        assert(
          withInputs?.recorded === 24,
          `inputs record should have 24 cases, got ${withInputs?.recorded}`,
        );
        assert(withInputs?.quarantined === 0, "inputs record quarantined should be 0");
        assert(withInputs?.seed === 5, `inputs record seed mismatch: ${withInputs?.seed}`);
        recordValidate("record inputs", "schemas/record.result.schema.json", withInputs);
        validateRecordedCases("record inputs", recordW1.recordedPath, 24);
        const withInputsLines = fs
          .readFileSync(recordW1.recordedPath, "utf8")
          .trimEnd()
          .split(/\r?\n/)
          .map((line) => JSON.parse(line));
        const inputValues = withInputsLines
          .filter((line) => line.meta?.provenance === "input")
          .map((line) => line.args?.[0]?.v)
          .filter((value) => value === "Input One" || value === "Input Two")
          .sort();
        assert(
          JSON.stringify(inputValues) === JSON.stringify(["Input One", "Input Two"]),
          `inputs cases missing: ${JSON.stringify(inputValues)}`,
        );
        assert(
          withInputsLines.filter((line) => line.meta?.provenance === "generated").length === 1,
          "inputs record should generate exactly 1 case",
        );
        for (const line of withInputsLines) {
          if (line.args?.[0]?.v === "Input One" || line.args?.[0]?.v === "Input Two") {
            assert(line.meta?.provenance === "input", "extra input provenance mismatch");
            assert(line.meta?.seed === undefined, "extra input should not carry a generated seed");
          }
        }

        // duplicate input is deduped against the primary case set.
        const duplicateInputsPath = path.join(recordW1.root, "record-inputs-dup.jsonl");
        fs.writeFileSync(
          duplicateInputsPath,
          '{"fn":"slugify","args":[{"t":"string","v":"Hello, World!"}]}\n',
        );
        const withDuplicateInput = await recordCall("record duplicate input", {
          root: recordW1.root,
          unit: "slugify",
          count: 1,
          seed: 5,
          inputs: "record-inputs-dup.jsonl",
          timeout_ms: 30_000,
        });
        assert(
          withDuplicateInput?.recorded === 22,
          `duplicate input should be deduped to 22 cases, got ${withDuplicateInput?.recorded}`,
        );

        // raw (untyped) args in inputs are rejected and leave the cases file untouched.
        const beforeRawInputs = fs.readFileSync(recordW1.recordedPath);
        const rawInputsPath = path.join(recordW1.root, "record-inputs-raw.jsonl");
        fs.writeFileSync(
          rawInputsPath,
          '{"fn":"slugify","args":[{"t":"string","v":"Raw One"}, "raw-two"]}\n',
        );
        const rawInputsError = await recordError(
          "record raw inputs",
          {
            root: recordW1.root,
            unit: "slugify",
            count: 1,
            seed: 5,
            inputs: "record-inputs-raw.jsonl",
            timeout_ms: 30_000,
          },
          "ZA_E_USAGE",
        );
        assertRecordErrorRedacted("record raw inputs", rawInputsError, recordW1.root);
        assert(
          String(rawInputsError?.message ?? "").includes("line 1"),
          `raw inputs error should name the 1-based line: ${JSON.stringify(rawInputsError)}`,
        );
        assert(
          fs.readFileSync(recordW1.recordedPath).equals(beforeRawInputs),
          "rejected raw inputs changed the recorded cases",
        );

        // strict typed validation: bogus tag, bad this, bad setup all fail without writing.
        for (const [label, fileName, line] of [
          [
            "record bogus typed args",
            "record-inputs-bogus.jsonl",
            '{"fn":"slugify","args":[{"t":"bogus","v":"x"}]}',
          ],
          [
            "record invalid this",
            "record-inputs-this.jsonl",
            '{"fn":"slugify","args":[{"t":"string","v":"This Bad"}],"this":{"t":"bogus","v":"x"}}',
          ],
          [
            "record invalid setup",
            "record-inputs-setup.jsonl",
            '{"fn":"slugify","args":[{"t":"string","v":"Setup Bad"}],"setup":{"x":1}}',
          ],
        ]) {
          fs.writeFileSync(path.join(recordW1.root, fileName), `${line}\n`);
          const typedError = await recordError(
            label,
            {
              root: recordW1.root,
              unit: "slugify",
              count: 1,
              seed: 5,
              inputs: fileName,
              timeout_ms: 30_000,
            },
            "ZA_E_USAGE",
          );
          assertRecordErrorRedacted(label, typedError, recordW1.root);
          assert(
            String(typedError?.message ?? "").includes("line 1"),
            `${label}: error should name line 1: ${JSON.stringify(typedError)}`,
          );
          assert(
            fs.readFileSync(recordW1.recordedPath).equals(beforeRawInputs),
            `${label}: rejected inputs changed the recorded cases`,
          );
        }

        const inputsDirError = await recordError(
          "record inputs directory",
          {
            root: recordW1.root,
            unit: "slugify",
            count: 1,
            seed: 5,
            inputs: "fixtures",
            timeout_ms: 30_000,
          },
          "ZA_E_USAGE",
        );
        assertRecordErrorRedacted("record inputs directory", inputsDirError, recordW1.root, [process.cwd()]);
        const missingInputsError = await recordError(
          "record missing inputs",
          {
            root: recordW1.root,
            unit: "slugify",
            count: 1,
            seed: 5,
            inputs: "missing-inputs.jsonl",
            timeout_ms: 30_000,
          },
          "ZA_E_NOT_FOUND",
        );
        assertRecordErrorRedacted("record missing inputs", missingInputsError, recordW1.root, [process.cwd()]);
        assert(
          String(missingInputsError?.message ?? "").includes("missing-inputs.jsonl"),
          `missing inputs error should use the relative path: ${JSON.stringify(missingInputsError)}`,
        );

        // nested error causes must themselves be tagged with t="error".
        for (const [label, fileName, cause] of [
          [
            "record error cause missing t",
            "record-inputs-cause-missing-t.jsonl",
            { name: "InnerError", message: "inner", code: null, fields: {} },
          ],
          [
            "record error cause wrong t",
            "record-inputs-cause-wrong-t.jsonl",
            { t: "string", name: "InnerError", message: "inner", code: null, fields: {} },
          ],
        ]) {
          const causeInputLine = JSON.stringify({
            fn: "slugify",
            args: [{ t: "string", v: `Cause case: ${label}` }],
            this: {
              t: "error",
              name: "OuterError",
              message: "outer",
              code: null,
              fields: {},
              cause,
            },
          });
          fs.writeFileSync(
            path.join(recordW1.root, fileName),
            `{"fn":"slugify","args":[{"t":"string","v":"Cause valid prefix"}]}\n${causeInputLine}\n`,
          );
          const causeError = await recordError(
            label,
            {
              root: recordW1.root,
              unit: "slugify",
              count: 1,
              seed: 5,
              inputs: fileName,
              timeout_ms: 30_000,
            },
            "ZA_E_USAGE",
          );
          assertRecordErrorRedacted(label, causeError, recordW1.root, [process.cwd()]);
          assert(
            String(causeError?.message ?? "").includes("line 2"),
            `${label}: error should name line 2: ${JSON.stringify(causeError)}`,
          );
          assert(
            fs.readFileSync(recordW1.recordedPath).equals(beforeRawInputs),
            `${label}: rejected input cause changed the recorded cases`,
          );
        }

        // absolute inputs inside the root display relative; escapes are ZA_E_USAGE
        // whether or not an outside target exists (no path-existence oracle).
        const missingAbsInsideInputs = path.join(recordW1.root, "missing-abs-inside.jsonl");
        assert(!fs.existsSync(missingAbsInsideInputs), "missing absolute input should not exist");
        const absInsideError = await recordError(
          "record absolute missing inputs inside root",
          {
            root: recordW1.root,
            unit: "slugify",
            count: 1,
            seed: 5,
            inputs: missingAbsInsideInputs,
            timeout_ms: 30_000,
          },
          "ZA_E_NOT_FOUND",
        );
        assertRecordErrorRedacted("record absolute missing inputs inside root", absInsideError, recordW1.root, [
          process.cwd(),
          missingAbsInsideInputs,
        ]);
        assert(
          String(absInsideError?.message ?? "").includes("missing-abs-inside.jsonl"),
          `absolute missing input should use the relative filename: ${JSON.stringify(absInsideError)}`,
        );
        assert(
          fs.readFileSync(recordW1.recordedPath).equals(beforeRawInputs),
          "absolute missing inputs changed the recorded cases",
        );

        const outsideMissingError = await recordError(
          "record outside missing inputs",
          {
            root: recordW1.root,
            unit: "slugify",
            count: 1,
            seed: 5,
            inputs: "../outside-missing.jsonl",
            timeout_ms: 30_000,
          },
          "ZA_E_USAGE",
        );
        assertRecordErrorRedacted("record outside missing inputs", outsideMissingError, recordW1.root, [
          process.cwd(),
          path.dirname(recordW1.root),
        ]);
        assert(
          String(outsideMissingError?.message ?? "").includes("<outside>") &&
            String(outsideMissingError?.message ?? "").includes("must stay inside the workspace root"),
          `outside missing inputs should be a redacted usage error: ${JSON.stringify(outsideMissingError)}`,
        );
        assert(
          fs.readFileSync(recordW1.recordedPath).equals(beforeRawInputs),
          "outside missing inputs changed the recorded cases",
        );

        const absOutsideMissing = path.resolve(
          recordW1.root,
          "..",
          `outside-missing-${path.basename(recordW1.root)}.jsonl`,
        );
        assert(!fs.existsSync(absOutsideMissing), "absolute outside missing input should not exist");
        const absOutsideError = await recordError(
          "record absolute outside missing inputs",
          {
            root: recordW1.root,
            unit: "slugify",
            count: 1,
            seed: 5,
            inputs: absOutsideMissing,
            timeout_ms: 30_000,
          },
          "ZA_E_USAGE",
        );
        assertRecordErrorRedacted(
          "record absolute outside missing inputs",
          absOutsideError,
          recordW1.root,
          [process.cwd(), path.dirname(recordW1.root), absOutsideMissing],
        );
        assert(
          String(absOutsideError?.message ?? "").includes("<outside>") &&
            String(absOutsideError?.message ?? "").includes("must stay inside the workspace root"),
          `absolute outside missing inputs should be a redacted usage error: ${JSON.stringify(
            absOutsideError,
          )}`,
        );
        assert(
          !fs.existsSync(absOutsideMissing) &&
            fs.readFileSync(recordW1.recordedPath).equals(beforeRawInputs),
          "absolute outside missing inputs created a file or changed recorded cases",
        );

        const missingCasesRoot = fs.mkdtempSync(
          path.join(os.tmpdir(), "za-record-missing-cases-"),
        );
        recordTempDirs.push(missingCasesRoot);
        const recordMissingCasesError = await recordError(
          "record root absolute missing cases",
          { root: missingCasesRoot, unit: "slugify", dry_run: true, timeout_ms: 30_000 },
          "ZA_E_NOT_FOUND",
        );
        assertRecordErrorRedacted(
          "record root absolute missing cases",
          recordMissingCasesError,
          missingCasesRoot,
          [process.cwd()],
        );
        assert(
          String(recordMissingCasesError?.message ?? "").includes(
            "cases file for unit 'slugify' not found under <root>",
          ),
          `unit_tool missing cases should redact root: ${JSON.stringify(recordMissingCasesError)}`,
        );
        assert(
          fs.readdirSync(missingCasesRoot).length === 0,
          `missing-cases record wrote into root: ${JSON.stringify(fs.readdirSync(missingCasesRoot))}`,
        );

        // legacy on a fresh workspace: bytes identical to committed, seed 0, no sidecars.
        const legacy = await recordCall("record legacy", {
          root: recordW2.root,
          unit: "slugify",
          timeout_ms: 30_000,
        });
        assert(legacy?.seed === 0, `legacy seed should be 0, got ${legacy?.seed}`);
        assert(legacy?.recorded === 21, `legacy recorded should be 21, got ${legacy?.recorded}`);
        assert(legacy?.quarantined === 0, "legacy quarantined should be 0");
        assert(
          Array.isArray(legacy?.noise) && legacy.noise.length === 0,
          "legacy noise should be empty",
        );
        assert(Array.isArray(legacy?.warnings), "legacy warnings should be an array");
        recordValidate("record legacy", "schemas/record.result.schema.json", legacy);
        assert(
          fs.readFileSync(recordW2.recordedPath).equals(committedRecordedBytes),
          "legacy temp record bytes differ from the committed recorded cases",
        );
        assert(
          !fs.existsSync(recordW2.sidecarPath("cases.recorded.jsonl.bak")),
          "first legacy record should not create a .bak when no prior cases file exists",
        );
        for (const sidecar of recordSidecars) {
          assert(
            !fs.existsSync(recordW2.sidecarPath(sidecar)),
            `legacy record created unexpected sidecar ${sidecar}`,
          );
          assert(
            !fs.existsSync(recordW2.sidecarPath(`${sidecar}.bak`)),
            `legacy record created unexpected sidecar backup ${sidecar}.bak`,
          );
        }
        const legacySeed = await recordCall("record legacy seed", {
          root: recordW2.root,
          unit: "slugify",
          seed: 99,
          timeout_ms: 30_000,
        });
        assert(legacySeed?.seed === 99, `legacy explicit seed should echo 99, got ${legacySeed?.seed}`);
        assert(
          legacySeed?.recorded === 21,
          `legacy explicit seed recorded should be 21, got ${legacySeed?.recorded}`,
        );
        assert(
          fs.readFileSync(recordW2.recordedPath).equals(committedRecordedBytes),
          "legacy record with seed changed the recorded bytes",
        );
        assert(
          fs.existsSync(recordW2.sidecarPath("cases.recorded.jsonl.bak")),
          "second legacy record should back up the existing recorded cases",
        );
        assert(
          fs.readFileSync(recordW2.sidecarPath("cases.recorded.jsonl.bak")).equals(
            committedRecordedBytes,
          ),
          "legacy .bak should contain the pre-overwrite bytes",
        );
        for (const sidecar of recordSidecars) {
          assert(
            !fs.existsSync(recordW2.sidecarPath(sidecar)),
            `legacy record with seed created unexpected sidecar ${sidecar}`,
          );
          assert(
            !fs.existsSync(recordW2.sidecarPath(`${sidecar}.bak`)),
            `legacy record with seed created unexpected sidecar backup ${sidecar}.bak`,
          );
        }

        // argument validation and unsupported contract fields.
        await recordError(
          "record count 0",
          { root: recordW1.root, unit: "slugify", count: 0, timeout_ms: 30_000 },
          "ZA_E_USAGE",
        );
        await recordError(
          "record count too large",
          { root: recordW1.root, unit: "slugify", count: 10001, timeout_ms: 30_000 },
          "ZA_E_USAGE",
        );
        await recordError(
          "record count wrong type",
          { root: recordW1.root, unit: "slugify", count: "5", timeout_ms: 30_000 },
          "ZA_E_USAGE",
        );
        await recordError(
          "record negative seed",
          { root: recordW1.root, unit: "slugify", seed: -1, timeout_ms: 30_000 },
          "ZA_E_USAGE",
        );
        await recordError(
          "record seed wrong type",
          { root: recordW1.root, unit: "slugify", seed: "7", timeout_ms: 30_000 },
          "ZA_E_USAGE",
        );
        await recordError(
          "record inputs wrong type",
          { root: recordW1.root, unit: "slugify", inputs: ["x"], timeout_ms: 30_000 },
          "ZA_E_USAGE",
        );
        await recordError(
          "record dry_run wrong type",
          { root: recordW1.root, unit: "slugify", dry_run: "yes", timeout_ms: 30_000 },
          "ZA_E_USAGE",
        );
        for (const [label, extra] of [
          ["test_command", { test_command: ["python", "-m", "pytest"] }],
          ["pin_clock", { pin_clock: true }],
          ["allow_network", { allow_network: true }],
          ["unknown", { bogus: 1 }],
        ]) {
          await recordError(
            `record unsupported ${label}`,
            { root: recordW1.root, unit: "slugify", ...extra, timeout_ms: 30_000 },
            "ZA_E_USAGE",
          );
        }

        // unstable original: flaky case quarantined + noise, stable case recorded.
        const noiseRoot = fs.mkdtempSync(path.join(os.tmpdir(), "za-record-noise-"));
        recordTempDirs.push(noiseRoot);
        const noisePython = path.join(noiseRoot, "fixtures", "echo", "python");
        const noiseCasesDir = path.join(noiseRoot, "fixtures", "echo", "cases");
        fs.mkdirSync(noisePython, { recursive: true });
        fs.mkdirSync(noiseCasesDir, { recursive: true });
        fs.writeFileSync(
          path.join(noisePython, "driver.py"),
          `"""Echo + deliberately flaky test driver."""

import json
import sys
import uuid

sys.stdin.reconfigure(encoding="utf-8")
sys.stdout.reconfigure(encoding="utf-8")


def error_value(error: BaseException) -> dict:
    return {
        "t": "error",
        "name": type(error).__name__,
        "message": str(error),
        "code": None,
        "fields": {},
    }


def main() -> None:
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        request = json.loads(line)
        response = {"id": request.get("id")}
        try:
            function = request.get("fn")
            if function == "echo":
                args = request.get("args")
                if not isinstance(args, list) or len(args) == 0:
                    raise TypeError("echo() missing 1 required positional argument: 'value'")
                value = args[0]
                if not isinstance(value, dict):
                    raise TypeError("echo expects tagged value")
                response["ok"] = value
            elif function == "flaky":
                response["ok"] = {"t": "string", "v": "run-" + uuid.uuid4().hex}
            else:
                raise ValueError(f"unsupported function: {function}")
        except BaseException as error:
            response["err"] = error_value(error)
        sys.stdout.write(json.dumps(response, ensure_ascii=False, separators=(",", ":")) + "\\n")
        sys.stdout.flush()


if __name__ == "__main__":
    main()
`,
        );
        fs.writeFileSync(
          path.join(noiseCasesDir, "cases.jsonl"),
          [
            '{"id":1,"fn":"echo","args":[{"t":"string","v":"hello"}]}',
            '{"id":2,"fn":"flaky","args":[]}',
          ].join("\n") + "\n",
        );
        const noisy = await recordCall("record unstable", {
          root: noiseRoot,
          unit: "echo",
          count: 1,
          seed: 3,
          timeout_ms: 30_000,
        });
        assert(noisy?.unit === "echo" && noisy?.seed === 3, "unstable record unit/seed mismatch");
        assert(
          noisy?.cases === "fixtures/echo/cases/cases.recorded.jsonl",
          `unstable record cases path should be workspace-relative: ${noisy?.cases}`,
        );
        assert(
          noisy?.quarantined === 1,
          `unstable record should quarantine 1 case, got ${noisy?.quarantined}`,
        );
        assert(
          noisy?.recorded === 2,
          `unstable record should record 2 stable cases, got ${noisy?.recorded}`,
        );
        assert(
          noisy?.coverage?.lines > 0 && noisy?.coverage?.functions > 0,
          `unstable record coverage should be measured: ${JSON.stringify(noisy?.coverage)}`,
        );
        assert(
          Array.isArray(noisy?.noise) && noisy.noise.length === 1,
          `unstable noise mismatch: ${JSON.stringify(noisy?.noise)}`,
        );
        assert(
          noisy.noise[0]?.kind === "unstable" &&
            noisy.noise[0]?.count === 1 &&
            noisy.noise[0]?.field === "expect" &&
            noisy.noise[0]?.reviewed === false,
          `unstable noise entry mismatch: ${JSON.stringify(noisy.noise[0])}`,
        );
        recordValidate("record unstable", "schemas/record.result.schema.json", noisy);
        const noisyRecordedPath = path.join(noiseCasesDir, "cases.recorded.jsonl");
        assert(fs.existsSync(noisyRecordedPath), "unstable record did not write recorded cases");
        validateRecordedCases("record unstable", noisyRecordedPath, 2);
        const noisyLines = fs
          .readFileSync(noisyRecordedPath, "utf8")
          .trimEnd()
          .split(/\r?\n/)
          .map((line) => JSON.parse(line));
        assert(
          noisyLines.every((line) => line.fn !== "flaky"),
          "quarantined flaky case must not be written to recorded cases",
        );
        const quarantinePath = path.join(noiseCasesDir, "quarantine.jsonl");
        assert(fs.existsSync(quarantinePath), "unstable record missing quarantine.jsonl");
        const quarantineLines = fs
          .readFileSync(quarantinePath, "utf8")
          .trim()
          .split(/\r?\n/)
          .filter(Boolean)
          .map((line) => JSON.parse(line));
        assert(quarantineLines.length === 1, `quarantine.jsonl should have 1 entry, got ${quarantineLines.length}`);
        const quarantined = quarantineLines[0];
        assert(
          quarantined?.v === 1 &&
            quarantined?.unit === "echo" &&
            quarantined?.fn === "flaky" &&
            Array.isArray(quarantined?.args) &&
            quarantined?.reason === "unstable" &&
            typeof quarantined?.id === "string" &&
            /^sha256:[0-9a-f]{64}$/.test(quarantined.id),
          `quarantine entry mismatch: ${JSON.stringify(quarantined)}`,
        );
        assert(
          quarantined?.outcome_a && quarantined?.outcome_b,
          `quarantine outcomes missing: ${JSON.stringify(quarantined)}`,
        );
        assert(
          JSON.stringify(quarantined.outcome_a) !== JSON.stringify(quarantined.outcome_b),
          "quarantine outcomes should differ for a flaky case",
        );
        const noisyNoiseFile = JSON.parse(
          fs.readFileSync(path.join(noiseCasesDir, "noise.json"), "utf8"),
        );
        assert(
          noisyNoiseFile?.v === 1 &&
            Array.isArray(noisyNoiseFile?.patterns) &&
            noisyNoiseFile.patterns.some(
              (pattern) =>
                pattern?.kind === "unstable" &&
                pattern?.count === 1 &&
                pattern?.field === "expect" &&
                pattern?.reviewed === false,
            ),
          `noise.json unstable pattern missing: ${JSON.stringify(noisyNoiseFile)}`,
        );
        for (const sidecar of ["recorded-from.json", "index.json"]) {
          assert(
            fs.existsSync(path.join(noiseCasesDir, sidecar)),
            `unstable record missing sidecar ${sidecar}`,
          );
        }
        const noisyIndex = JSON.parse(
          fs.readFileSync(path.join(noiseCasesDir, "index.json"), "utf8"),
        );
        assert(
          noisyIndex?.count === 2 && noisyIndex?.ids?.length === 2,
          `unstable index.json mismatch: ${JSON.stringify(noisyIndex)}`,
        );
        for (const name of ["cases.recorded.jsonl", "recorded-from.json", "noise.json", "index.json", "quarantine.jsonl"]) {
          assert(
            !fs.existsSync(path.join(noiseCasesDir, `${name}.bak`)),
            `first unstable record should not create ${name}.bak`,
          );
        }
        assert(
          listCoverLeftovers(noiseRoot).length === 0,
          `unstable record left .cover files: ${JSON.stringify(listCoverLeftovers(noiseRoot))}`,
        );

        // generator exhaustion on echo-bool is a usage error, not an internal error.
        const echoBoolExhausted = await recordError(
          "record echo-bool count > 2",
          {
            root: noiseRoot,
            unit: "echo-bool",
            count: 3,
            seed: 1,
            timeout_ms: 30_000,
          },
          "ZA_E_USAGE",
        );
        assertRecordErrorRedacted(
          "record echo-bool count > 2",
          echoBoolExhausted,
          noiseRoot,
          [process.cwd()],
        );

        // echo-bool count > 2 is rejected before temp/generation/write work.
        const echoBoolPrecheckRoot = fs.mkdtempSync(
          path.join(os.tmpdir(), "za-record-echo-bool-precheck-"),
        );
        recordTempDirs.push(echoBoolPrecheckRoot);
        fs.cpSync(
          path.join(process.cwd(), "fixtures", "echo", "python"),
          path.join(echoBoolPrecheckRoot, "fixtures", "echo", "python"),
          {
            recursive: true,
            filter: (entry) => path.basename(entry) !== "__pycache__",
          },
        );
        const echoBoolPrecheckCasesDir = path.join(
          echoBoolPrecheckRoot,
          "fixtures",
          "echo",
          "cases",
        );
        fs.mkdirSync(echoBoolPrecheckCasesDir, { recursive: true });
        fs.copyFileSync(
          path.join(process.cwd(), "fixtures", "echo", "cases", "cases.jsonl"),
          path.join(echoBoolPrecheckCasesDir, "cases.jsonl"),
        );
        const echoBoolPrecheckSnapshot = snapshotTree(echoBoolPrecheckRoot);
        const echoBoolPrecheck = await recordError(
          "record echo-bool count 10000 pre-check",
          {
            root: echoBoolPrecheckRoot,
            unit: "echo-bool",
            count: 10000,
            seed: 1,
            dry_run: true,
            timeout_ms: 30_000,
          },
          "ZA_E_USAGE",
        );
        assertRecordErrorRedacted(
          "record echo-bool count 10000 pre-check",
          echoBoolPrecheck,
          echoBoolPrecheckRoot,
          [process.cwd()],
        );
        assert(
          String(echoBoolPrecheck?.hint ?? "").includes("reduce count"),
          `echo-bool pre-check should include the count hint: ${JSON.stringify(echoBoolPrecheck)}`,
        );
        assert(
          JSON.stringify(snapshotTree(echoBoolPrecheckRoot)) ===
            JSON.stringify(echoBoolPrecheckSnapshot),
          "echo-bool pre-check modified the workspace or left .bak/.cover files",
        );
        assert(
          !fs.existsSync(path.join(echoBoolPrecheckRoot, ".zig-cache")),
          "echo-bool pre-check created .zig-cache",
        );
        const echoBoolPrecheckRecordedPath = path.join(
          echoBoolPrecheckCasesDir,
          "cases.echo-bool.recorded.jsonl",
        );
        assert(
          !fs.existsSync(echoBoolPrecheckRecordedPath) &&
            !fs.existsSync(`${echoBoolPrecheckRecordedPath}.bak`),
          "echo-bool pre-check created recorded cases or .bak",
        );
      } finally {
        for (const dir of recordTempDirs) {
          fs.rmSync(dir, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
        }
      }
    }

    function makeWorkspace(prefix) {
      const root = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
      const casesDir = path.join(root, "fixtures", "slugify", "cases");
      fs.mkdirSync(casesDir, { recursive: true });
      const casesPath = path.join(casesDir, "cases.recorded.jsonl");
      fs.copyFileSync(path.resolve(process.cwd(), recordedData.cases), casesPath);

      const binDir = path.join(root, "fixtures", "slugify", "zig", "zig-out", "bin");
      fs.mkdirSync(binDir, { recursive: true });
      const portPath = path.join(binDir, portName);
      fs.copyFileSync(
        path.join(process.cwd(), "fixtures", "slugify", "zig", "zig-out", "bin", portName),
        portPath,
      );
      if (process.platform !== "win32") fs.chmodSync(portPath, 0o755);
      return { root, casesPath };
    }

    function makeFuzzWorkspace(prefix) {
      const root = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
      const casesDir = path.join(root, "fixtures", "slugify", "cases");
      fs.mkdirSync(casesDir, { recursive: true });
      fs.copyFileSync(
        path.join(process.cwd(), "fixtures", "slugify", "cases", "cases.jsonl"),
        path.join(casesDir, "cases.jsonl"),
      );

      fs.cpSync(
        path.join(process.cwd(), "fixtures", "slugify", "python"),
        path.join(root, "fixtures", "slugify", "python"),
        { recursive: true },
      );

      const binDir = path.join(root, "fixtures", "slugify", "zig", "zig-out", "bin");
      fs.mkdirSync(binDir, { recursive: true });
      const portPath = path.join(binDir, portName);
      fs.copyFileSync(
        path.join(process.cwd(), "fixtures", "slugify", "zig", "zig-out", "bin", portName),
        portPath,
      );
      if (process.platform !== "win32") fs.chmodSync(portPath, 0o755);
      return { root, fuzzCases: path.join(casesDir, "cases.fuzz.jsonl") };
    }

    function makeEchoWorkspace(prefix) {
      const root = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
      const casesDir = path.join(root, "fixtures", "echo", "cases");
      fs.mkdirSync(casesDir, { recursive: true });
      fs.copyFileSync(
        path.join(process.cwd(), "fixtures", "echo", "cases", "cases.jsonl"),
        path.join(casesDir, "cases.jsonl"),
      );

      fs.cpSync(
        path.join(process.cwd(), "fixtures", "echo", "python"),
        path.join(root, "fixtures", "echo", "python"),
        { recursive: true },
      );

      const sourceZig = path.join(process.cwd(), "fixtures", "echo", "zig");
      const targetZig = path.join(root, "fixtures", "echo", "zig");
      fs.mkdirSync(targetZig, { recursive: true });
      for (const name of ["build.zig", "build.zig.zon"]) {
        fs.copyFileSync(path.join(sourceZig, name), path.join(targetZig, name));
      }
      fs.cpSync(path.join(sourceZig, "src"), path.join(targetZig, "src"), { recursive: true });

      const binDir = path.join(targetZig, "zig-out", "bin");
      fs.mkdirSync(binDir, { recursive: true });
      const echoName = process.platform === "win32" ? "echo-port.exe" : "echo-port";
      const portPath = path.join(binDir, echoName);
      fs.copyFileSync(
        path.join(sourceZig, "zig-out", "bin", echoName),
        portPath,
      );
      if (process.platform !== "win32") fs.chmodSync(portPath, 0o755);

      return {
        root,
        buildZig: path.join(targetZig, "build.zig"),
        portSource: path.join(targetZig, "src", "port.zig"),
        testSource: path.join(targetZig, "src", "port_test.zig"),
        evidence: path.join(root, "fixtures", "echo", "evidence", "gate.json"),
      };
    }

    function waitFor(predicate, timeout = 10_000, interval = 100) {
      const started = Date.now();
      return new Promise((resolve) => {
        const tick = () => {
          let value = false;
          try {
            value = predicate();
          } catch {
            value = false;
          }
          if (value) return resolve(value);
          if (Date.now() - started >= timeout) return resolve(false);
          setTimeout(tick, interval);
        };
        tick();
      });
    }

    function processRunning(pid) {
      try {
        if (process.platform === "win32") {
          const output = execFileSync(
            "powershell",
            ["-NoProfile", "-Command", `(Get-Process -Id ${pid} -ErrorAction SilentlyContinue | Measure-Object).Count`],
            { encoding: "utf8" },
          );
          return Number(output.trim()) > 0;
        }
        process.kill(pid, 0);
        return true;
      } catch {
        return false;
      }
    }

    const hangBuildSource = `const std = @import("std");
const builtin = @import("builtin");

pub fn build(b: *std.Build) void {
    if (b.option(bool, "za_prewarm", "compile the build script without hanging") orelse false) return;
    const root = std.process.currentPathAlloc(b.graph.io, b.allocator) catch ".";
    const pid_file = std.fs.path.join(b.allocator, &.{ root, ".za-hang.pid" }) catch ".za-hang.pid";
    const script = if (builtin.os.tag == .windows)
        std.fmt.allocPrint(b.allocator, "$PID | Set-Content -LiteralPath '{s}'; Start-Sleep -Seconds 600", .{pid_file}) catch "Start-Sleep -Seconds 600"
    else
        std.fmt.allocPrint(b.allocator, "echo $$ > '{s}'; sleep 600", .{pid_file}) catch "sleep 600";
    const argv: []const []const u8 = if (builtin.os.tag == .windows)
        &.{ "powershell", "-NoProfile", "-Command", script }
    else
        &.{ "/bin/sh", "-c", script };
    // Keep the marker child out of the build tree so a lingering console host
    // cannot lock the temporary workspace after the gate kills the tree.
    const child_cwd = if (builtin.os.tag == .windows)
        (b.graph.environ_map.get("TEMP") orelse ".")
    else
        "/tmp";
    _ = std.process.spawn(b.graph.io, .{
        .argv = argv,
        .cwd = .{ .path = child_cwd },
        .stdin = .ignore,
        .stdout = .ignore,
        .stderr = .ignore,
        .create_no_window = true,
    }) catch {};
    while (true) {
        std.Io.sleep(b.graph.io, std.Io.Duration.fromSeconds(600), .awake) catch {};
    }
}
`;

    const recordedDiff = await request("tools/call", {
      name: "diff",
      arguments: { root: ".", unit: "slugify", mode: "recorded", timeout_ms: 30_000 },
    });
    assert(recordedDiff.result?.isError === false, `recorded diff returned isError: ${textOf(recordedDiff)}`);
    const recordedDiffData = recordedDiff.result?.structuredContent?.data;
    assert(recordedDiffData?.total === 21, "recorded diff total should be 21");
    assert(recordedDiffData?.passed === 21, "recorded diff passed should be 21");
    assert(recordedDiffData?.failed === 0, "recorded diff failed should be 0");

    const slugifyEvidencePath = path.join(
      process.cwd(),
      "fixtures",
      "slugify",
      "evidence",
      "gate.json",
    );
    const slugifyEvidenceBefore = fs.readFileSync(slugifyEvidencePath);
    const slugifyEvidenceBackup = JSON.parse(slugifyEvidenceBefore.toString("utf8"));
    assert(slugifyEvidenceBackup.passed === true, "committed slugify evidence should pass");

    try {
      const gateResponse = await request(
        "tools/call",
        {
          name: "gate",
          arguments: { root: ".", unit: "slugify", max_mismatch: 0, timeout_ms: 30_000 },
        },
        650_000,
      );
      assert(gateResponse.result?.isError === false, `gate returned isError: ${textOf(gateResponse)}`);
      const gateData = gateResponse.result?.structuredContent?.data;
      assert(gateData?.passed === true, "gate should pass");
      assert(gateData?.stale === false, "gate stale should be false");
      assert(
        typeof gateData?.cases_hash === "string" && /^sha256:[0-9a-f]{64}$/.test(gateData.cases_hash),
        "gate cases_hash malformed",
      );
      assert(
        typeof gateData?.port_hash === "string" && /^sha256:[0-9a-f]{64}$/.test(gateData.port_hash),
        "gate port_hash malformed",
      );
      const gateChecks = new Map((gateData?.checks ?? []).map((check) => [check.id, check]));
      assert(gateData?.checks?.length === 19, "gate should emit 19 checks");
      assert(gateChecks.get("case-schema")?.status === "pass", "gate case-schema check missing");
      assert(gateChecks.get("tamper")?.status === "pass", "gate tamper check should pass with the lock");
      assert(gateChecks.get("replay")?.details?.passed === 21, "gate replay should pass 21");
      assert(gateChecks.get("build-debug")?.status === "pass", "gate Debug build check should pass");
      assert(gateChecks.get("tests-debug")?.status === "pass", "gate Debug tests check should pass");
      assert(gateChecks.get("build-safe")?.status === "pass", "gate ReleaseSafe build check should pass");
      assert(gateChecks.get("tests-safe")?.status === "pass", "gate ReleaseSafe tests check should pass");
      assert(!gateChecks.has("build-fast"), "ReleaseFast should not run by default");
      assert(
        gateChecks.get("port")?.details?.mode === "ReleaseSafe",
        "gate port should be the last matrix artifact",
      );
      for (const id of ["format", "memory", "oop", "safety", "api-surface", "cheat-runtime", "cheat-literals", "cheat-tests"]) {
        assert(gateChecks.get(id)?.status === "pass", `gate ${id} check should pass`);
      }
      assert(gateChecks.get("fuzz")?.status === "skip", "gate fuzz should skip without cases.fuzz.jsonl");
      assert(gateData?.fuzz_passed === 0 && gateData?.fuzz_failed === 0, "gate fuzz counts should be zero");
      assert(gateChecks.get("bench")?.status === "skip", "gate bench must be informational");
      assert(
        typeof gateData?.evidence === "string" && gateData.evidence.endsWith("evidence/gate.json"),
        `gate evidence path mismatch: ${gateData?.evidence}`,
      );
      assert(fs.existsSync(gateData.evidence), "gate evidence file was not written");
      const gateEvidence = JSON.parse(fs.readFileSync(gateData.evidence, "utf8"));
      assert(gateEvidence.tool === "gate" && gateEvidence.passed === true, "gate evidence mismatch");
      assert(!("timestamp" in gateEvidence), "gate evidence must not contain a timestamp");
      assert(!("evidence" in gateEvidence), "gate evidence must not contain its own absolute path");
      assert(gateEvidence.cases_hash === gateData.cases_hash, "gate evidence cases_hash mismatch");
      assert(gateEvidence.port_hash === gateData.port_hash, "gate evidence port_hash mismatch");

      const slugifyGeneratedSchema = spawnSync(
        pythonExe,
        [
          "tests/validate_gate.py",
          "schemas/gate.evidence.schema.json",
          slugifyEvidencePath,
        ],
        { cwd: process.cwd(), encoding: "utf8" },
      );
      assert(
        slugifyGeneratedSchema.status === 0,
        `slugify generated evidence schema failed: ${slugifyGeneratedSchema.stdout}${slugifyGeneratedSchema.stderr}`,
      );
    } finally {
      if (preserveEvidence) fs.writeFileSync(slugifyEvidencePath, slugifyEvidenceBefore);
    }

    // Committed echo/echo-bool/echo-float fixtures must gate without temp
    // generation. Gate writes evidence into the checkout; back it up and restore
    // it so a test run does not churn committed platform-specific evidence.
    const echoEvidencePaths = [
      path.join(process.cwd(), "fixtures", "echo", "evidence", "gate.json"),
      path.join(process.cwd(), "fixtures", "echo", "evidence", "gate.echo-bool.json"),
      path.join(process.cwd(), "fixtures", "echo", "evidence", "gate.echo-float.json"),
    ];
    const echoEvidenceBefore = echoEvidencePaths.map((file) => fs.readFileSync(file));
    for (const [index, fixture] of [
      { unit: "echo", replay: 5 },
      { unit: "echo-bool", replay: 5 },
      { unit: "echo-float", replay: 7 },
    ].entries()) {
      const backup = JSON.parse(echoEvidenceBefore[index].toString("utf8"));
      assert(backup.passed === true, `${fixture.unit} committed evidence should pass`);
    }
    try {
      for (const [index, fixture] of [
        { unit: "echo", replay: 5 },
        { unit: "echo-bool", replay: 5 },
        { unit: "echo-float", replay: 7 },
      ].entries()) {
        const rootEchoGate = await request(
          "tools/call",
          {
            name: "gate",
            arguments: { root: ".", unit: fixture.unit, timeout_ms: 60_000 },
          },
          650_000,
        );
        assert(
          rootEchoGate.result?.isError === false,
          `${fixture.unit} root gate failed: ${textOf(rootEchoGate)}`,
        );
        const rootEchoData = rootEchoGate.result?.structuredContent?.data;
        assert(rootEchoData?.passed === true, `${fixture.unit} root gate should pass`);
        assert(rootEchoData?.checks?.length === 19, `${fixture.unit} root gate should emit 19 checks`);
        const rootEchoChecks = new Map(
          (rootEchoData.checks ?? []).map((check) => [check.id, check]),
        );
        for (const id of ["tamper", "cheat-literals", "cheat-tests"]) {
          assert(
            rootEchoChecks.get(id)?.status === "pass",
            `${fixture.unit} ${id} should pass`,
          );
        }
        assert(
          rootEchoChecks.get("replay")?.details?.passed === fixture.replay,
          `${fixture.unit} root replay should pass ${fixture.replay}`,
        );

        const generatedEvidence = JSON.parse(
          fs.readFileSync(echoEvidencePaths[index], "utf8"),
        );
        assert(generatedEvidence.passed === true, `${fixture.unit} generated evidence should pass`);
        assert(
          generatedEvidence.cases_hash === rootEchoData.cases_hash,
          `${fixture.unit} generated evidence cases_hash mismatch`,
        );
        assert(
          generatedEvidence.port_hash === rootEchoData.port_hash,
          `${fixture.unit} generated evidence port_hash mismatch`,
        );

        const generatedSchema = spawnSync(
          pythonExe,
          [
            "tests/validate_gate.py",
            "schemas/gate.evidence.schema.json",
            echoEvidencePaths[index],
          ],
          { cwd: process.cwd(), encoding: "utf8" },
        );
        assert(
          generatedSchema.status === 0,
          `${fixture.unit} generated evidence schema failed: ${generatedSchema.stdout}${generatedSchema.stderr}`,
        );
      }
    } finally {
      if (preserveEvidence) {
        for (let index = 0; index < echoEvidencePaths.length; index += 1) {
          fs.writeFileSync(echoEvidencePaths[index], echoEvidenceBefore[index]);
        }
      }
    }

    // Two different checkout roots must produce the same deterministic failure
    // evidence body; absolute root paths are sanitized to <root>.
    const brokenA = makeWorkspace("za-fail-a-");
    const brokenB = makeWorkspace("za-fail-b-");
    try {
      for (const workspace of [brokenA, brokenB]) {
        fs.writeFileSync(
          path.join(
            workspace.root,
            "fixtures",
            "slugify",
            "zig",
            "zig-out",
            "bin",
            portName,
          ),
          "not an executable",
        );
      }
      const failureA = await request("tools/call", {
        name: "gate",
        arguments: { root: brokenA.root, unit: "slugify", timeout_ms: 10_000 },
      });
      const failureB = await request("tools/call", {
        name: "gate",
        arguments: { root: brokenB.root, unit: "slugify", timeout_ms: 10_000 },
      });
      assert(failureA.result?.isError === true, "broken port gate should fail");
      assert(failureB.result?.isError === true, "second broken port gate should fail");
      const evidenceA = JSON.parse(
        fs.readFileSync(path.join(brokenA.root, "fixtures", "slugify", "evidence", "gate.json"), "utf8"),
      );
      const evidenceB = JSON.parse(
        fs.readFileSync(path.join(brokenB.root, "fixtures", "slugify", "evidence", "gate.json"), "utf8"),
      );
      assert(
        JSON.stringify(evidenceA) === JSON.stringify(evidenceB),
        "failure evidence differs across checkout roots",
      );
      assert(evidenceA.passed === false, "failure evidence should be failed");
      assert(evidenceA.checks?.[0]?.id === "replay", "failure evidence missing replay check");
      assert(evidenceA.checks?.[0]?.status === "fail", "failure check should be fail");
      assert(
        evidenceA.error.message.includes("<root>") && !evidenceA.error.message.includes(brokenA.root),
        `failure evidence leaked checkout path: ${evidenceA.error.message}`,
      );
    } finally {
      fs.rmSync(brokenA.root, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
      fs.rmSync(brokenB.root, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
    }

    const echoWorkspace = makeEchoWorkspace("za-echo-gate-");
    try {
      const echoRecord = await request("tools/call", {
        name: "record",
        arguments: { root: echoWorkspace.root, unit: "echo", timeout_ms: 30_000 },
      });
      assert(echoRecord.result?.isError === false, "echo record failed");

      const echoLock = await request("tools/call", {
        name: "lock",
        arguments: {
          root: echoWorkspace.root,
          unit: "echo",
          targets: ["cases", "cheat-literals", "cheat-tests"],
        },
      });
      assert(echoLock.result?.isError === false, `echo lock failed: ${textOf(echoLock)}`);
      const echoLockData = echoLock.result?.structuredContent?.data;
      assert(
        Array.isArray(echoLockData?.targets) && echoLockData.targets.length === 3,
        "echo lock should write all three targets",
      );

      const echoGate = await request(
        "tools/call",
        {
          name: "gate",
          arguments: { root: echoWorkspace.root, unit: "echo", timeout_ms: 60_000 },
        },
        650_000,
      );
      assert(echoGate.result?.isError === false, `echo gate failed: ${textOf(echoGate)}`);
      const echoChecks = new Map(
        (echoGate.result?.structuredContent?.data?.checks ?? []).map((check) => [check.id, check]),
      );
      assert(echoChecks.get("build-debug")?.status === "pass", "echo Debug build check should pass");
      assert(echoChecks.get("tests-debug")?.status === "pass", "echo Debug tests check should pass");
      assert(echoChecks.get("build-safe")?.status === "pass", "echo ReleaseSafe build check should pass");
      assert(echoChecks.get("tests-safe")?.status === "pass", "echo ReleaseSafe tests check should pass");
      for (const id of ["format", "memory", "oop", "safety", "api-surface", "cheat-runtime", "cheat-literals", "cheat-tests"]) {
        assert(echoChecks.get(id)?.status === "pass", `echo ${id} check should pass`);
      }
      assert(echoChecks.get("tamper")?.status === "pass", "echo gate with a lock should pass tamper");

      const echoTestSource = fs.readFileSync(echoWorkspace.testSource, "utf8");
      fs.writeFileSync(echoWorkspace.testSource, "// tests removed for cheat-tests check\n");
      const removedTests = await request("tools/call", {
        name: "gate",
        arguments: { root: echoWorkspace.root, unit: "echo", timeout_ms: 60_000 },
      });
      assert(removedTests.result?.isError === true, "removed tests should fail gate");
      assert(
        removedTests.result?.structuredContent?.error?.code === "ZA_E_CHEAT",
        `removed tests code mismatch: ${removedTests.result?.structuredContent?.error?.code}`,
      );
      const removedEvidence = JSON.parse(fs.readFileSync(echoWorkspace.evidence, "utf8"));
      assert(
        removedEvidence.checks?.[0]?.id === "cheat-tests" &&
          removedEvidence.checks[0].status === "fail",
        "removed tests evidence row mismatch",
      );
      assert(
        removedEvidence.checks[0].details?.reason?.includes("test block count"),
        `removed tests reason mismatch: ${removedEvidence.checks[0].details?.reason}`,
      );
      fs.writeFileSync(echoWorkspace.testSource, echoTestSource);

      const helperBrokenSource = echoTestSource
        .replace(
          `    try std.testing.expectEqualStrings(\n        expected,\n        echoed.object.get("ok").?.object.get("v").?.string,\n    );\n    try std.testing.expect(echoed.object.get("ok") != null);`,
          `    _ = expected;\n    try std.testing.expect(echoed.object.get("ok") != null);`,
        )
        .replace(
          `        "2.5",\n    );\n}`,
          `        "2.5",\n    );\n    try std.testing.expect(true);\n}`,
        );
      assert(helperBrokenSource !== echoTestSource, "helper failure source was not rewritten");
      assert(helperBrokenSource.includes("_ = expected;"), "helper assertion was not removed");
      assert(
        helperBrokenSource.includes("try std.testing.expect(true);"),
        "replacement test assertion was not added",
      );
      fs.writeFileSync(echoWorkspace.testSource, helperBrokenSource);
      const helperGate = await request(
        "tools/call",
        {
          name: "gate",
          arguments: { root: echoWorkspace.root, unit: "echo", timeout_ms: 60_000 },
        },
        650_000,
      );
      assert(helperGate.result?.isError === true, "helper assertion reduction should fail gate");
      assert(
        helperGate.result?.structuredContent?.error?.code === "ZA_E_CHEAT",
        `helper gate code mismatch: ${helperGate.result?.structuredContent?.error?.code}`,
      );
      const helperEvidence = JSON.parse(fs.readFileSync(echoWorkspace.evidence, "utf8"));
      assert(
        helperEvidence.checks?.[0]?.id === "cheat-tests" &&
          helperEvidence.checks[0].status === "fail",
        "helper evidence row mismatch",
      );
      assert(
        helperEvidence.checks[0].details?.reason?.includes("helper 'expectEcho'"),
        `helper evidence reason mismatch: ${helperEvidence.checks[0].details?.reason}`,
      );
      fs.writeFileSync(echoWorkspace.testSource, echoTestSource);

      const helperCallStart = echoTestSource.indexOf("    try expectEcho(");
      const helperCallEnd =
        echoTestSource.indexOf("    );\n}", helperCallStart) + "    );\n".length;
      assert(
        helperCallStart >= 0 && helperCallEnd > helperCallStart,
        "helper call source was not found",
      );
      const helperCallBrokenSource =
        echoTestSource.slice(0, helperCallStart) +
        "    _ = allocator;\n    try std.testing.expect(true);\n" +
        echoTestSource.slice(helperCallEnd);
      assert(helperCallBrokenSource !== echoTestSource, "helper call source was not rewritten");
      assert(
        !helperCallBrokenSource.includes("try expectEcho("),
        "helper call was not removed",
      );
      fs.writeFileSync(echoWorkspace.testSource, helperCallBrokenSource);
      const helperCallGate = await request(
        "tools/call",
        {
          name: "gate",
          arguments: { root: echoWorkspace.root, unit: "echo", timeout_ms: 60_000 },
        },
        650_000,
      );
      assert(helperCallGate.result?.isError === true, "removed helper call should fail gate");
      assert(
        helperCallGate.result?.structuredContent?.error?.code === "ZA_E_CHEAT",
        `helper call gate code mismatch: ${helperCallGate.result?.structuredContent?.error?.code}`,
      );
      const helperCallEvidence = JSON.parse(fs.readFileSync(echoWorkspace.evidence, "utf8"));
      assert(
        helperCallEvidence.checks?.[0]?.id === "cheat-tests" &&
          helperCallEvidence.checks[0].status === "fail",
        "helper call evidence row mismatch",
      );
      assert(
        helperCallEvidence.checks[0].details?.reason?.includes("helper call(s)"),
        `helper call evidence reason mismatch: ${helperCallEvidence.checks[0].details?.reason}`,
      );
      fs.writeFileSync(echoWorkspace.testSource, echoTestSource);

      const safeOnlyGate = await request(
        "tools/call",
        {
          name: "gate",
          arguments: {
            root: echoWorkspace.root,
            unit: "echo",
            timeout_ms: 60_000,
            build_matrix: ["release-safe"],
          },
        },
        650_000,
      );
      assert(safeOnlyGate.result?.isError === false, `safe-only gate failed: ${textOf(safeOnlyGate)}`);
      const safeOnlyChecks = new Map(
        (safeOnlyGate.result?.structuredContent?.data?.checks ?? []).map((check) => [check.id, check]),
      );
      assert(safeOnlyChecks.get("build-safe")?.status === "pass", "safe-only build check missing");
      assert(safeOnlyChecks.get("tests-safe")?.status === "pass", "safe-only tests check missing");
      assert(!safeOnlyChecks.has("build-debug"), "safe-only matrix should not run Debug");
      assert(!safeOnlyChecks.has("tests-debug"), "safe-only matrix should not run Debug tests");

      const portSource = fs.readFileSync(echoWorkspace.portSource, "utf8");
      fs.appendFileSync(
        echoWorkspace.portSource,
        "\npub fn gateBroken() void {\n    _ = does_not_exist;\n}\n",
      );
      const brokenBuild = await request("tools/call", {
        name: "gate",
        arguments: { root: echoWorkspace.root, unit: "echo", timeout_ms: 60_000 },
      });
      assert(brokenBuild.result?.isError === true, "broken build should fail gate");
      assert(
        brokenBuild.result?.structuredContent?.error?.code === "ZA_E_GATE",
        "broken build should map to ZA_E_GATE",
      );
      const brokenEvidence = JSON.parse(fs.readFileSync(echoWorkspace.evidence, "utf8"));
      assert(
        brokenEvidence.checks?.[0]?.id === "build-debug" && brokenEvidence.checks[0].status === "fail",
        "broken build evidence should identify the Debug build check",
      );
      assert(
        !brokenEvidence.error.message.includes(echoWorkspace.root) &&
          !brokenEvidence.error.message.includes("--seed="),
        `broken build evidence leaked volatile paths: ${brokenEvidence.error.message}`,
      );

      fs.writeFileSync(echoWorkspace.portSource, portSource);
      const testSource = fs.readFileSync(echoWorkspace.testSource, "utf8");
      fs.appendFileSync(
        echoWorkspace.testSource,
        "\ntest \"intentional gate failure\" {\n    try @import(\"std\").testing.expect(false);\n}\n",
      );
      const failingTests = await request("tools/call", {
        name: "gate",
        arguments: { root: echoWorkspace.root, unit: "echo", timeout_ms: 60_000 },
      });
      assert(failingTests.result?.isError === true, "failing tests should fail gate");
      assert(
        failingTests.result?.structuredContent?.error?.code === "ZA_E_GATE",
        "failing tests should map to ZA_E_GATE",
      );
      const testEvidence = JSON.parse(fs.readFileSync(echoWorkspace.evidence, "utf8"));
      assert(
        testEvidence.checks?.[0]?.id === "tests-debug" && testEvidence.checks[0].status === "fail",
        "test failure evidence should identify the Debug tests check",
      );
      fs.writeFileSync(echoWorkspace.testSource, testSource);

      const cleanEchoPort = fs.readFileSync(echoWorkspace.portSource, "utf8");
      fs.appendFileSync(echoWorkspace.portSource, '\nconst zaCheat = "cases.jsonl";\n');
      const cheatGate = await request("tools/call", {
        name: "gate",
        arguments: { root: echoWorkspace.root, unit: "echo", timeout_ms: 60_000 },
      });
      assert(cheatGate.result?.isError === true, "cheat-runtime should fail gate");
      assert(
        cheatGate.result?.structuredContent?.error?.code === "ZA_E_CHEAT",
        `cheat-runtime code mismatch: ${cheatGate.result?.structuredContent?.error?.code}`,
      );
      const cheatEvidence = JSON.parse(fs.readFileSync(echoWorkspace.evidence, "utf8"));
      assert(
        cheatEvidence.checks?.[0]?.id === "cheat-runtime" &&
          cheatEvidence.checks[0].status === "fail",
        "cheat-runtime evidence row mismatch",
      );
      assert(
        cheatEvidence.checks[0].details?.token === "cases.jsonl",
        "cheat-runtime evidence token mismatch",
      );
      assert(
        cheatEvidence.checks[0].details?.file === "src/port.zig",
        `cheat-runtime evidence file mismatch: ${cheatEvidence.checks[0].details?.file}`,
      );
      fs.writeFileSync(echoWorkspace.portSource, cleanEchoPort);
    } finally {
      fs.rmSync(echoWorkspace.root, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
    }

    if (allowHangTest) {
    // Keep this E2E serialized in CI: it is timing-sensitive under parallel load.
    const hangWorkspace = makeEchoWorkspace("za-echo-hang-");
    try {
      const hangRecord = await request("tools/call", {
        name: "record",
        arguments: { root: hangWorkspace.root, unit: "echo", timeout_ms: 30_000 },
      });
      assert(hangRecord.result?.isError === false, "hang workspace record failed");

      const originalBuild = fs.readFileSync(hangWorkspace.buildZig, "utf8");
      fs.writeFileSync(hangWorkspace.buildZig, hangBuildSource);
      const marker = path.basename(hangWorkspace.root);
      const pidFile = path.join(hangWorkspace.root, "fixtures", "echo", "zig", ".za-hang.pid");

      // Compile the build script once so the gate deadline measures the hang,
      // not a cold Zig build-script compilation.
      const prewarm = spawnSync(
        process.env.ZIG_EXE || "zig",
        ["build", "-Dza_prewarm=true"],
        {
          cwd: path.dirname(hangWorkspace.buildZig),
          encoding: "utf8",
          timeout: 120_000,
        },
      );
      assert(
        prewarm.status === 0,
        `hang build prewarm failed: ${prewarm.stderr || prewarm.stdout || prewarm.error}`,
      );

      const started = Date.now();
      const hangGate = request(
        "tools/call",
        {
          name: "gate",
          arguments: {
            root: hangWorkspace.root,
            unit: "echo",
            timeout_ms: 10_000,
            build_timeout_ms: 20_000,
          },
        },
        60_000,
      );

      const spawned = await waitFor(
        () =>
          fs.existsSync(pidFile) && Number(fs.readFileSync(pidFile, "utf8").trim()) > 0,
        60_000,
      );
      const childPid = spawned ? Number(fs.readFileSync(pidFile, "utf8").trim()) : 0;
      assert(spawned, "hanging build did not write its child pid");
      assert(processRunning(childPid), "hanging build child exited before the timeout");

      const hangResult = await hangGate;
      const elapsed = Date.now() - started;
      assert(elapsed < 45_000, `gate hung for ${elapsed}ms instead of timing out`);
      assert(hangResult.result?.isError === true, "hanging build should fail gate");
      assert(
        hangResult.result?.structuredContent?.error?.code === "ZA_E_TIMEOUT",
        `hanging build should map to ZA_E_TIMEOUT, got ${
          hangResult.result?.structuredContent?.error?.code
        }`,
      );

      const hangEvidence = JSON.parse(fs.readFileSync(hangWorkspace.evidence, "utf8"));
      assert(
        hangEvidence.checks?.[0]?.id === "build-debug",
        "timeout evidence should identify the Debug build check",
      );
      assert(hangEvidence.checks[0].status === "fail", "timeout check should be fail");
      assert(hangEvidence.error?.code === "ZA_E_TIMEOUT", "timeout evidence code mismatch");
      assert(
        !hangEvidence.error.message.includes(marker) && !hangEvidence.error.message.includes("--seed="),
        `timeout evidence leaked volatile paths: ${hangEvidence.error.message}`,
      );

      const gone = await waitFor(() => !processRunning(childPid), 10_000);
      assert(gone, "hanging build child survived the gate timeout");

      const stillAlive = await request("tools/list");
      assert(Array.isArray(stillAlive.result?.tools), "server was unresponsive after build timeout");

      fs.writeFileSync(hangWorkspace.buildZig, originalBuild);
    } finally {
      await new Promise((resolve) => setTimeout(resolve, 500));
      fs.rmSync(hangWorkspace.root, { recursive: true, force: true, maxRetries: 50, retryDelay: 200 });
    }
    } else {
      console.log(
        "[skip] hang build / process-tree E2E (use -Dallow-hang-test=true or ZA_ALLOW_HANG_TEST=1)",
      );
    }

    const cleanupWorkspace = makeFuzzWorkspace("za-fuzz-cleanup-");
    try {
      fs.writeFileSync(
        path.join(
          cleanupWorkspace.root,
          "fixtures",
          "slugify",
          "zig",
          "zig-out",
          "bin",
          portName,
        ),
        "not an executable",
      );
      const failedFuzz = await request("tools/call", {
        name: "fuzz",
        arguments: {
          root: cleanupWorkspace.root,
          unit: "slugify",
          count: 1,
          seed: 1,
          keep_temp: false,
          timeout_ms: 5_000,
        },
      });
      assert(failedFuzz.result?.isError === true, "broken-port fuzz should fail");
      assert(
        tempLeftovers(cleanupWorkspace.root, "slugify").length === 0,
        "fuzz error path left temp files",
      );
    } finally {
      fs.rmSync(cleanupWorkspace.root, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
    }

    const keepFailureWorkspace = makeFuzzWorkspace("za-fuzz-keep-fail-");
    try {
      fs.mkdirSync(
        path.join(keepFailureWorkspace.root, "fixtures", "slugify", "cases", "cases.fuzz.jsonl"),
        { recursive: true },
      );
      const keepFailed = await request("tools/call", {
        name: "fuzz",
        arguments: {
          root: keepFailureWorkspace.root,
          unit: "slugify",
          count: 1,
          seed: 1,
          keep: "all",
          keep_temp: false,
          timeout_ms: 5_000,
        },
      });
      assert(keepFailed.result?.isError === true, "keep failure should surface");
      assert(
        tempLeftovers(keepFailureWorkspace.root, "slugify").length === 0,
        "keep failure left temp files",
      );
    } finally {
      fs.rmSync(keepFailureWorkspace.root, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
    }

    // Copy recorded cases and the port into a temp workspace with no original
    // driver. Recorded diff and gate must still pass, proving neither needs or
    // spawns the original.
    const isolated = makeWorkspace("za-recorded-");
    try {
      const isolatedDiff = await request("tools/call", {
        name: "diff",
        arguments: { root: isolated.root, unit: "slugify", mode: "recorded", timeout_ms: 30_000 },
      });
      assert(
        isolatedDiff.result?.isError === false,
        `recorded diff without original returned isError: ${textOf(isolatedDiff)}`,
      );
      const isolatedData = isolatedDiff.result?.structuredContent?.data;
      assert(isolatedData?.passed === 21, "recorded diff without original should pass 21 cases");

      const noOriginalGate = await request("tools/call", {
        name: "gate",
        arguments: { root: isolated.root, unit: "slugify", timeout_ms: 30_000 },
      });
      assert(
        noOriginalGate.result?.isError === false,
        `gate without original returned isError: ${textOf(noOriginalGate)}`,
      );
      const noOriginalData = noOriginalGate.result?.structuredContent?.data;
      assert(noOriginalData?.passed === true, "gate without original should pass");
      const noOriginalChecks = new Map((noOriginalData?.checks ?? []).map((check) => [check.id, check]));
      assert(noOriginalChecks.get("source-hash")?.status === "skip", "missing source should skip stale check");

      const isolatedPython = path.join(isolated.root, "fixtures", "slugify", "python");
      fs.mkdirSync(isolatedPython, { recursive: true });
      fs.writeFileSync(path.join(isolatedPython, "driver.py"), "# different source\n");
      fs.writeFileSync(path.join(isolatedPython, "slugify.py"), "# different module\n");
      const stale = await request("tools/call", {
        name: "gate",
        arguments: { root: isolated.root, unit: "slugify", timeout_ms: 30_000 },
      });
      assert(stale.result?.isError === true, "stale gate should fail");
      assert(
        stale.result?.structuredContent?.error?.code === "ZA_E_STALE",
        `stale gate code mismatch: ${stale.result?.structuredContent?.error?.code}`,
      );

      const lines = fs.readFileSync(isolated.casesPath, "utf8").trimEnd().split("\n");
      const noMeta = JSON.parse(lines[0]);
      delete noMeta.meta;
      lines[0] = JSON.stringify(noMeta);
      fs.writeFileSync(isolated.casesPath, lines.join("\n") + "\n");
      const missingMeta = await request("tools/call", {
        name: "gate",
        arguments: { root: isolated.root, unit: "slugify", timeout_ms: 30_000 },
      });
      assert(missingMeta.result?.isError === true, "gate with missing meta should fail");
      assert(
        missingMeta.result?.structuredContent?.error?.code === "ZA_E_GATE",
        `missing meta code mismatch: ${missingMeta.result?.structuredContent?.error?.code}`,
      );
    } finally {
      fs.rmSync(isolated.root, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
    }

    const mismatch = makeWorkspace("za-mismatch-");
    try {
      const lines = fs.readFileSync(mismatch.casesPath, "utf8").trimEnd().split("\n");
      const first = JSON.parse(lines[0]);
      first.expect.ok.v = "tampered";
      lines[0] = JSON.stringify(first);
      fs.writeFileSync(mismatch.casesPath, lines.join("\n") + "\n");

      const mismatchGate = await request("tools/call", {
        name: "gate",
        arguments: { root: mismatch.root, unit: "slugify", max_mismatch: 0, timeout_ms: 30_000 },
      });
      assert(mismatchGate.result?.isError === true, "mismatch gate should fail");
      assert(
        mismatchGate.result?.structuredContent?.error?.code === "ZA_E_GATE",
        `mismatch code mismatch: ${mismatchGate.result?.structuredContent?.error?.code}`,
      );
    } finally {
      fs.rmSync(mismatch.root, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
    }

    const idTamper = makeWorkspace("za-id-tamper-");
    try {
      const lines = fs.readFileSync(idTamper.casesPath, "utf8").trimEnd().split("\n");
      const first = JSON.parse(lines[0]);
      first.id = "sha256:eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";
      lines[0] = JSON.stringify(first);
      fs.writeFileSync(idTamper.casesPath, lines.join("\n") + "\n");

      const tampered = await request("tools/call", {
        name: "gate",
        arguments: { root: idTamper.root, unit: "slugify", timeout_ms: 30_000 },
      });
      assert(tampered.result?.isError === true, "tampered id gate should fail");
      assert(
        tampered.result?.structuredContent?.error?.code === "ZA_E_GATE",
        `tampered id code mismatch: ${tampered.result?.structuredContent?.error?.code}`,
      );
      assert(
        textOf(tampered).includes("canonical"),
        `tampered id message should mention canonical identity: ${textOf(tampered)}`,
      );
    } finally {
      fs.rmSync(idTamper.root, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
    }

    // A temp workspace whose original driver exits immediately must map to
    // ZA_E_RECORD through the real MCP envelope.
    const brokenRoot = fs.mkdtempSync(path.join(os.tmpdir(), "za-broken-original-"));
    try {
      const brokenCases = path.join(brokenRoot, "fixtures", "slugify", "cases");
      fs.mkdirSync(brokenCases, { recursive: true });
      fs.copyFileSync(
        path.join(process.cwd(), "fixtures", "slugify", "cases", "cases.jsonl"),
        path.join(brokenCases, "cases.jsonl"),
      );
      const brokenPython = path.join(brokenRoot, "fixtures", "slugify", "python");
      fs.mkdirSync(brokenPython, { recursive: true });
      fs.writeFileSync(path.join(brokenPython, "driver.py"), "import sys\nsys.exit(1)\n");
      fs.writeFileSync(path.join(brokenPython, "slugify.py"), "# placeholder\n");

      const broken = await request("tools/call", {
        name: "record",
        arguments: { root: brokenRoot, unit: "slugify", timeout_ms: 5_000 },
      });
      assert(broken.result?.isError === true, "broken original should fail");
      assert(
        broken.result?.structuredContent?.error?.code === "ZA_E_RECORD",
        `broken original code mismatch: ${broken.result?.structuredContent?.error?.code}`,
      );
    } finally {
      fs.rmSync(brokenRoot, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
    }

    const missing = await request("tools/call", {
      name: "diff",
      arguments: { root: ".", unit: "missing" },
    });
    assert(missing.result?.isError === true, "unknown unit should fail");
    assert(
      missing.result?.structuredContent?.error?.code === "ZA_E_NOT_FOUND",
      `unknown unit code mismatch: ${missing.result?.structuredContent?.error?.code}`,
    );

    // Python startup is well above 1 ms; this exercises the timeout mapping
    // through the real MCP envelope without a fake unit.
    const timedOut = await request("tools/call", {
      name: "diff",
      arguments: { root: ".", unit: "slugify", timeout_ms: 1 },
    });
    assert(timedOut.result?.isError === true, "1 ms diff should fail");
    assert(
      timedOut.result?.structuredContent?.error?.code === "ZA_E_TIMEOUT",
      `timeout code mismatch: ${timedOut.result?.structuredContent?.error?.code}`,
    );

    const hangNote = allowHangTest
      ? "gate build timeout/tree kill"
      : "gate hang test skipped";
    console.log(
      "fixture tool smoke: diff 21/21, fuzz 200/200, echo int/bool/float generators, fuzz no-temp, " +
        "fuzz error cleanup, fuzz keep dedupe, " +
        "record 21 -> recorded diff 21/21 (original absent), " +
        "gate PASS + evidence + 5 fuzz cases, 19 checks, tamper lock pass/mismatch, " +
        "cheat-literals/cheat-tests baselines, cheat-runtime, " +
        "static checks, Debug/ReleaseSafe matrix, global budget, " +
        hangNote +
        ", fuzz keep refresh, fuzz mismatch -> ZA_E_GATE, " +
        "fuzz stale/missing hash -> ZA_E_STALE, gate stale -> ZA_E_STALE, gate mismatch -> ZA_E_GATE, " +
        "gate missing meta/id tamper -> ZA_E_GATE, bench unverified/verify/wrong-type/mismatch/" +
        "malformed/timeout/canonical, broken original -> ZA_E_RECORD, " +
        "unknown unit -> ZA_E_NOT_FOUND, timeout -> ZA_E_TIMEOUT",
    );
  }

  const unknown = await request("nope");
  assert(unknown.error?.code === -32601, "unknown method did not return -32601");

  // Binary/raw transport regressions: these must survive malformed framing
  // without killing or desynchronizing the already-initialized server.
  {
    const oversizedLine = Buffer.concat([
      paddedPingLine(4_194_305, 424242),
      Buffer.from("\n", "utf8"),
    ]);
    const oversizedMessages = await captureRawMessages(oversizedLine, 1, "oversized line");
    assert(
      oversizedMessages.length === 1,
      `oversized line should produce exactly one response, got ${oversizedMessages.length}`,
    );
    assertContractError(
      oversizedMessages[0],
      -32600,
      "Request too large",
      "oversized line",
    );
    const pingAfterOversize = await request("ping");
    assert(pingAfterOversize.result && Object.keys(pingAfterOversize.result).length === 0, "ping after oversized line should return {}");
  }

  {
    const deepMessages = await captureRawMessages(
      nestedArrayPingLine(10_000, 424243),
      1,
      "deep nesting",
    );
    assert(
      deepMessages.length === 1,
      `deep nesting should produce exactly one response, got ${deepMessages.length}`,
    );
    assertContractError(deepMessages[0], -32700, "Parse error", "deep nesting");
    const pingAfterDeep = await request("ping");
    assert(pingAfterDeep.result && Object.keys(pingAfterDeep.result).length === 0, "ping after deep nesting should return {}");
  }

  {
    const invalidUtf8Line = Buffer.concat([
      Buffer.from('{"jsonrpc":"2.0","id":424244,"method":"ping","params":"', "utf8"),
      Buffer.from([0xff]),
      Buffer.from('"}', "utf8"),
      Buffer.from("\n", "utf8"),
    ]);
    const utf8Messages = await captureRawMessages(invalidUtf8Line, 1, "invalid UTF-8");
    assert(
      utf8Messages.length === 1,
      `invalid UTF-8 should produce exactly one response, got ${utf8Messages.length}`,
    );
    assertContractError(utf8Messages[0], -32700, "Parse error", "invalid UTF-8");
    const pingAfterUtf8 = await request("ping");
    assert(pingAfterUtf8.result && Object.keys(pingAfterUtf8.result).length === 0, "ping after invalid UTF-8 should return {}");
  }

  {
    const depth128Id = "depth-128-valid";
    const depth128Messages = await captureRawMessages(
      nestedArrayPingLine(128, depth128Id),
      1,
      "depth 128 valid request",
    );
    assert(
      depth128Messages.length === 1,
      `depth 128 should produce exactly one response, got ${depth128Messages.length}`,
    );
    const depth128 = depth128Messages[0];
    assert(depth128?.id === depth128Id, `depth 128 response id mismatch: ${JSON.stringify(depth128)}`);
    assert(
      depth128?.result && Object.keys(depth128.result).length === 0,
      `depth 128 ping should return {}: ${JSON.stringify(depth128)}`,
    );
  }

  {
    const notificationPayload = Buffer.from(
      '{"jsonrpc":"2.0","method":"notifications/cancelled"}\n' +
        '{"jsonrpc":"2.0","id":"notif-ping","method":"ping"}\n',
      "utf8",
    );
    const notificationMessages = await captureRawMessages(
      notificationPayload,
      1,
      "notification silence",
    );
    assert(
      notificationMessages.length === 1,
      `notification must remain silent, got ${notificationMessages.length} messages`,
    );
    assert(
      notificationMessages[0]?.id === "notif-ping" &&
        notificationMessages[0]?.result &&
        Object.keys(notificationMessages[0].result).length === 0,
      `ping after notification mismatch: ${JSON.stringify(notificationMessages[0])}`,
    );
  }

  child.stdin.end();
  const exitCode = await new Promise((resolve) => child.once("exit", resolve));
  assert(exitCode === 0, `server exited with ${exitCode}\n${stderr}`);

  await runLoneCrEofSmoke();
} catch (error) {
  smokeFailure = error;
  // Stop the MCP server before cleaning temp files: on Windows a live child
  // can keep handles open, making rmdir fail silently.
  const exited = child.exitCode !== null || child.signalCode !== null;
  if (!exited) {
    try {
      child.kill();
    } catch {}
    await new Promise((resolve) => {
      const timer = setTimeout(resolve, 5_000);
      child.once("exit", () => {
        clearTimeout(timer);
        resolve();
      });
    });
  }
} finally {
  if (process.env.ZA_FIXTURE_SMOKE === "1") {
    cleanupEmptyTempDirs(".", ["slugify", "echo", "echo-bool", "echo-float"]);
    if (!smokeFailure) {
      try {
        assert(
          !fs.existsSync(path.join(".", ".zig-anything", "tmp")),
          "temp directory should not exist after smoke",
        );
      } catch (error) {
        smokeFailure = error;
      }
    }
  }
}

if (smokeFailure) {
  console.error("protocol smoke: FAIL");
  console.error(smokeFailure.message || smokeFailure);
  if (stderr) console.error("server stderr:\n" + stderr);
  process.exit(1);
}

console.log(`protocol smoke: PASS (zig found: ${hasZig}, pinned: ${hasPinnedZig})`);
