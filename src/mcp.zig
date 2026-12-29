const std = @import("std");
const tool = @import("tool.zig");
const tools = @import("tools.zig");
const zig_api = @import("zig_api.zig");
const version = @import("version.zig");
const secret_redact = @import("secret_redact.zig");

/// MCP stdio transport limits. Oversized lines are discarded through the
/// newline and receive one JSON-RPC error; deeper JSON is rejected before
/// value parsing.
pub const max_input_line_bytes: usize = 4 * 1024 * 1024;
pub const max_json_depth: usize = 128;
/// One spare byte for `\n`, plus one for the optional `\r` in CRLF, so a line
/// of exactly `max_input_line_bytes` bytes is accepted with either terminator.
pub const stdin_buffer_bytes: usize = max_input_line_bytes + 2;

pub const InputLine = union(enum) {
    line: []const u8,
    too_large,
    eof,
};

pub fn readInputLine(reader: *std.Io.Reader) error{ReadFailed}!InputLine {
    return readInputLineWithLimit(reader, max_input_line_bytes);
}

/// Reads one NDJSON line without allocating a line buffer. Only a real
/// newline terminator (LF or CRLF) strips one trailing `\r`; a lone `\r` at
/// EOF is content and counts toward the line length. A line longer than
/// `max_bytes` is reported as `.too_large` after its remainder (including the
/// newline, if present) is consumed so the next read starts exactly at the
/// next line.
pub fn readInputLineWithLimit(
    reader: *std.Io.Reader,
    max_bytes: usize,
) error{ReadFailed}!InputLine {
    const inclusive = reader.takeDelimiterInclusive('\n') catch |err| switch (err) {
        error.ReadFailed => return error.ReadFailed,
        error.StreamTooLong => {
            try discardThroughNewline(reader);
            return .too_large;
        },
        error.EndOfStream => {
            // No LF before EOF: consume and return the remaining bytes without
            // stripping anything. A trailing lone CR here is content.
            const eof_line = reader.takeDelimiter('\n') catch |eof_err| switch (eof_err) {
                error.ReadFailed => return error.ReadFailed,
                error.StreamTooLong => return .too_large,
            } orelse return .eof;
            if (eof_line.len > max_bytes) return .too_large;
            return .{ .line = eof_line };
        },
    };
    const raw_line = inclusive[0 .. inclusive.len - 1];
    const line = if (raw_line.len > 0 and raw_line[raw_line.len - 1] == '\r')
        raw_line[0 .. raw_line.len - 1]
    else
        raw_line;
    if (line.len > max_bytes) return .too_large;
    return .{ .line = line };
}

fn discardThroughNewline(reader: *std.Io.Reader) error{ReadFailed}!void {
    const discarded = reader.discardDelimiterInclusive('\n') catch |err| switch (err) {
        error.ReadFailed => return error.ReadFailed,
        error.EndOfStream => 0,
    };
    _ = discarded;
}

const instructions =
    \\zig-anything proves rewrites by recorded behavior. Work in this order:
    \\analyze -> bridge -> record -> lock -> write port.zig -> diff -> fuzz
    \\-> bench -> gate -> enable -> report. Never edit cases.jsonl,
    \\cases.lock.json, or weaken gate checks. Gate never updates the lock.
    \\Exec tools run repository code: use a trusted workspace and a sandbox.
    \\
    \\SCAFFOLD: doctor, zig_api, analyze, record, lock, diff, bench, fuzz,
    \\gate, report, map, and rules are callable in this build. analyze is a
    \\read-only static Python scanner (no ctypes bridge yet; unit bridge is
    \\jsonl-subprocess). bridge is not implemented yet. Bench is unverified
    \\unless verify:true runs a separate live output comparison; run diff for
    \\mismatch details. Fuzz is minimal: seeded
    \\generation/replay, no shrinking. Gate is recorded-only and fails on stale
    \\evidence. report reads existing evidence only; map is read-only unless
    \\write:true; rules reads/appends zig/RULES.md. Existing outputs are backed
    \\up to <file>.bak before overwrite.
    \\
    \\TARGET: Zig 0.17.1. Use zig_api for exact std/build signatures. Do not use APIs
    \\from memory. Compile with the pinned toolchain.
    \\
    \\MEMORY: scratch uses an arena; returned memory uses the caller's allocator and
    \\is copied out before the arena dies. defer/errdefer every resource. No page or
    \\global allocator in library code. No catch unreachable for OOM.
    \\
    \\OOP/ERRORS: classes become structs with init/deinit; inheritance becomes
    \\composition, a tagged union, or a vtable; exceptions become error unions or a
    \\result union with ErrorInfo. No @panic for user errors. Keep reflection,
    \\finalizers, and dynamic dispatch in the host.
;

pub const Server = struct {
    gpa: std.mem.Allocator,
    io: std.Io,
    environ_map: *std.process.Environ.Map,
    initialized: bool = false,
    protocol_version: []const u8 = version.protocol_version,
    api_cache: ?zig_api.Cache = null,

    pub fn deinit(self: *Server) void {
        if (self.api_cache) |*cache| cache.deinit(self.gpa);
        self.api_cache = null;
    }

    pub fn sendRequestTooLarge(self: *Server, writer: *std.Io.Writer) !void {
        var arena_state = std.heap.ArenaAllocator.init(self.gpa);
        defer arena_state.deinit();
        try self.sendError(
            writer,
            arena_state.allocator(),
            .null,
            -32600,
            "Request too large",
            null,
        );
    }

    pub fn handleLine(self: *Server, line: []const u8, writer: *std.Io.Writer) !void {
        if (line.len > max_input_line_bytes) {
            try self.sendRequestTooLarge(writer);
            return;
        }

        var arena_state = std.heap.ArenaAllocator.init(self.gpa);
        defer arena_state.deinit();
        const arena = arena_state.allocator();

        if (!try validateJsonDepth(arena, line, max_json_depth)) {
            try self.sendError(writer, arena, .null, -32700, "Parse error", null);
            return;
        }

        const parsed = std.json.parseFromSliceLeaky(
            std.json.Value,
            arena,
            line,
            .{ .allocate = .alloc_always },
        ) catch {
            try self.sendError(writer, arena, .null, -32700, "Parse error", null);
            return;
        };

        try self.handleValue(arena, parsed, writer);
    }

    fn handleValue(
        self: *Server,
        arena: std.mem.Allocator,
        root: std.json.Value,
        writer: *std.Io.Writer,
    ) !void {
        if (root != .object) {
            try self.sendError(writer, arena, .null, -32600, "Invalid Request", null);
            return;
        }

        const jsonrpc = tool.getString(root, "jsonrpc");
        if (jsonrpc == null or !std.mem.eql(u8, jsonrpc.?, "2.0")) {
            try self.sendError(writer, arena, .null, -32600, "Invalid Request: jsonrpc must be \"2.0\"", null);
            return;
        }

        const method = tool.getString(root, "method") orelse {
            try self.sendError(writer, arena, .null, -32600, "Invalid Request: missing method", null);
            return;
        };

        const id_value: ?std.json.Value = if (root.object.get("id")) |value| value else null;
        const params: std.json.Value = if (root.object.get("params")) |value| value else .null;

        if (std.mem.eql(u8, method, "initialize")) {
            if (id_value == null) return;
            try self.initialize(arena, id_value.?, params, writer);
            return;
        }

        if (std.mem.eql(u8, method, "notifications/initialized")) {
            // A notification is silent and never unlocks a session by itself;
            // only a successful `initialize` request sets `initialized`.
            return;
        }

        if (std.mem.eql(u8, method, "notifications/cancelled")) {
            // No cancellation is implemented in the scaffold; there are no jobs yet.
            return;
        }

        if (id_value == null) {
            // Unknown notifications are allowed to be ignored by JSON-RPC.
            return;
        }

        if (!self.initialized and !std.mem.eql(u8, method, "ping")) {
            try self.sendError(writer, arena, id_value.?, -32002, "Server not initialized", null);
            return;
        }

        if (std.mem.eql(u8, method, "ping")) {
            try self.sendResult(writer, arena, id_value.?, tool.object());
            return;
        }

        if (std.mem.eql(u8, method, "tools/list")) {
            const result = try self.toolsList(arena);
            try self.sendResult(writer, arena, id_value.?, result);
            return;
        }

        if (std.mem.eql(u8, method, "tools/call")) {
            try self.toolsCall(arena, id_value.?, params, writer);
            return;
        }

        if (std.mem.eql(u8, method, "resources/list")) {
            var result = tool.object();
            try tool.put(&result, arena, "resources", tool.array(arena));
            try self.sendResult(writer, arena, id_value.?, result);
            return;
        }

        if (std.mem.eql(u8, method, "resources/templates/list")) {
            var result = tool.object();
            try tool.put(&result, arena, "resourceTemplates", tool.array(arena));
            try self.sendResult(writer, arena, id_value.?, result);
            return;
        }

        if (std.mem.eql(u8, method, "prompts/list")) {
            var result = tool.object();
            try tool.put(&result, arena, "prompts", tool.array(arena));
            try self.sendResult(writer, arena, id_value.?, result);
            return;
        }

        if (std.mem.eql(u8, method, "logging/setLevel")) {
            try self.sendResult(writer, arena, id_value.?, tool.object());
            return;
        }

        try self.sendError(writer, arena, id_value.?, -32601, "Method not found", null);
    }

    fn initialize(
        self: *Server,
        arena: std.mem.Allocator,
        id_value: std.json.Value,
        params: std.json.Value,
        writer: *std.Io.Writer,
    ) !void {
        if (params != .object) {
            try self.sendError(writer, arena, id_value, -32602, "Invalid params: initialize requires an object", null);
            return;
        }

        if (tool.getString(params, "protocolVersion")) |requested| {
            self.protocol_version = if (isSupportedProtocol(requested)) requested else version.protocol_version;
        }
        self.initialized = true;

        var capabilities = tool.object();

        var tools_cap = tool.object();
        try tool.putBool(&tools_cap, arena, "listChanged", false);
        try tool.put(&capabilities, arena, "tools", tools_cap);

        var resources_cap = tool.object();
        try tool.putBool(&resources_cap, arena, "subscribe", false);
        try tool.putBool(&resources_cap, arena, "listChanged", false);
        try tool.put(&capabilities, arena, "resources", resources_cap);

        var prompts_cap = tool.object();
        try tool.putBool(&prompts_cap, arena, "listChanged", false);
        try tool.put(&capabilities, arena, "prompts", prompts_cap);

        try tool.put(&capabilities, arena, "logging", tool.object());

        var server_info = tool.object();
        try tool.putString(&server_info, arena, "name", version.server_name);
        try tool.putString(&server_info, arena, "version", version.version);

        var result = tool.object();
        try tool.putString(&result, arena, "protocolVersion", self.protocol_version);
        try tool.put(&result, arena, "capabilities", capabilities);
        try tool.put(&result, arena, "serverInfo", server_info);
        try tool.putString(&result, arena, "instructions", instructions);

        try self.sendResult(writer, arena, id_value, result);
    }

    fn toolsList(self: *Server, arena: std.mem.Allocator) !std.json.Value {
        _ = self;
        var list = tool.array(arena);

        for (tools.all) |definition| {
            var item = tool.object();
            try tool.putString(&item, arena, "name", definition.name);
            try tool.putString(&item, arena, "title", definition.title);
            try tool.putString(&item, arena, "description", definition.description);

            const schema = std.json.parseFromSliceLeaky(
                std.json.Value,
                arena,
                definition.input_schema,
                .{ .allocate = .alloc_always },
            ) catch {
                return error.InvalidToolSchema;
            };
            try tool.put(&item, arena, "inputSchema", schema);

            var annotations = tool.object();
            try tool.putBool(&annotations, arena, "readOnlyHint", definition.read_only);
            try tool.putBool(&annotations, arena, "destructiveHint", definition.destructive);
            try tool.putBool(&annotations, arena, "idempotentHint", definition.idempotent);
            try tool.putBool(&annotations, arena, "openWorldHint", definition.open_world);
            try tool.put(&item, arena, "annotations", annotations);

            try tool.append(&list, item);
        }

        var result = tool.object();
        try tool.put(&result, arena, "tools", list);
        return result;
    }

    fn toolsCall(
        self: *Server,
        arena: std.mem.Allocator,
        id_value: std.json.Value,
        params: std.json.Value,
        writer: *std.Io.Writer,
    ) !void {
        if (params != .object) {
            try self.sendError(writer, arena, id_value, -32602, "Invalid params: tools/call requires an object", null);
            return;
        }

        const name = tool.getString(params, "name") orelse {
            try self.sendError(writer, arena, id_value, -32602, "Invalid params: missing tool name", null);
            return;
        };

        const arguments = tool.get(params, "arguments") orelse tool.object();
        if (arguments != .object and arguments != .null) {
            try self.sendError(writer, arena, id_value, -32602, "Invalid params: arguments must be an object", null);
            return;
        }

        const definition = tools.find(name) orelse {
            try self.sendError(writer, arena, id_value, -32602, "Unknown tool", null);
            return;
        };

        var context = tool.Context{
            .arena = arena,
            .gpa = self.gpa,
            .io = self.io,
            .environ_map = self.environ_map,
            .tool_count = tools.all.len,
        };

        const result = if (std.mem.eql(u8, name, "zig_api"))
            zig_api.runWithCache(&context, arguments, &self.api_cache)
        else
            definition.run(&context, arguments);

        const outcome = result catch |err| {
            try self.sendToolFailure(writer, arena, id_value, .{
                .code = "ZA_E_INTERNAL",
                .message = "tool failed unexpectedly",
                .hint = @errorName(err),
                .retryable = false,
            });
            return;
        };

        switch (outcome) {
            .ok => |success| {
                try self.sendToolSuccess(writer, arena, id_value, success);
            },
            .fail => |failure| {
                try self.sendToolFailure(writer, arena, id_value, failure);
            },
        }
    }

    fn sendToolSuccess(
        self: *Server,
        writer: *std.Io.Writer,
        arena: std.mem.Allocator,
        id_value: std.json.Value,
        success: tool.Success,
    ) !void {
        var envelope = tool.object();
        try tool.putInt(&envelope, arena, "schema_version", 1);
        try tool.putBool(&envelope, arena, "ok", true);
        try tool.put(&envelope, arena, "data", success.data);
        try tool.put(&envelope, arena, "warnings", tool.array(arena));
        try tool.put(&envelope, arena, "next", tool.array(arena));
        try tool.put(&envelope, arena, "artifacts", tool.array(arena));

        var content = tool.array(arena);
        var text = tool.object();
        try tool.putString(&text, arena, "type", "text");
        try tool.putString(&text, arena, "text", success.summary);
        try tool.append(&content, text);

        var result = tool.object();
        try tool.put(&result, arena, "content", content);
        try tool.put(&result, arena, "structuredContent", envelope);
        try tool.putBool(&result, arena, "isError", false);

        try self.sendResult(writer, arena, id_value, result);
    }

    fn sendToolFailure(
        self: *Server,
        writer: *std.Io.Writer,
        arena: std.mem.Allocator,
        id_value: std.json.Value,
        failure: tool.Failure,
    ) !void {
        // Defense in depth: redact the error surfaces again right before they
        // are serialized. Tool success data is never rewritten here.
        const message = try secret_redact.redact(arena, failure.message);
        const hint: ?[]const u8 = if (failure.hint) |raw_hint|
            try secret_redact.redact(arena, raw_hint)
        else
            null;

        var error_obj = tool.object();
        try tool.putString(&error_obj, arena, "code", failure.code);
        try tool.putString(&error_obj, arena, "message", message);
        if (hint) |value| try tool.putString(&error_obj, arena, "hint", value);
        try tool.putBool(&error_obj, arena, "retryable", failure.retryable);
        try tool.put(&error_obj, arena, "details", tool.object());

        var envelope = tool.object();
        try tool.putInt(&envelope, arena, "schema_version", 1);
        try tool.putBool(&envelope, arena, "ok", false);
        try tool.put(&envelope, arena, "error", error_obj);
        try tool.put(&envelope, arena, "warnings", tool.array(arena));
        try tool.put(&envelope, arena, "next", tool.array(arena));
        try tool.put(&envelope, arena, "artifacts", tool.array(arena));

        const content_text = try std.fmt.allocPrint(arena, "error: {s}: {s}", .{ failure.code, message });

        var content = tool.array(arena);
        var text = tool.object();
        try tool.putString(&text, arena, "type", "text");
        try tool.putString(&text, arena, "text", content_text);
        try tool.append(&content, text);

        var result = tool.object();
        try tool.put(&result, arena, "content", content);
        try tool.put(&result, arena, "structuredContent", envelope);
        try tool.putBool(&result, arena, "isError", true);

        try self.sendResult(writer, arena, id_value, result);
    }

    fn sendResult(
        self: *Server,
        writer: *std.Io.Writer,
        arena: std.mem.Allocator,
        id_value: std.json.Value,
        result: std.json.Value,
    ) !void {
        _ = self;
        var response = tool.object();
        try tool.putString(&response, arena, "jsonrpc", "2.0");
        try tool.put(&response, arena, "id", id_value);
        try tool.put(&response, arena, "result", result);
        try writeJson(writer, response);
    }

    fn sendError(
        self: *Server,
        writer: *std.Io.Writer,
        arena: std.mem.Allocator,
        id_value: std.json.Value,
        code: i64,
        message: []const u8,
        data: ?[]const u8,
    ) !void {
        _ = self;
        var error_obj = tool.object();
        try tool.putInt(&error_obj, arena, "code", code);
        try tool.putString(&error_obj, arena, "message", message);
        if (data) |value| try tool.putString(&error_obj, arena, "data", value);

        var response = tool.object();
        try tool.putString(&response, arena, "jsonrpc", "2.0");
        try tool.put(&response, arena, "id", id_value);
        try tool.put(&response, arena, "error", error_obj);
        try writeJson(writer, response);
    }
};

fn writeJson(writer: *std.Io.Writer, value: std.json.Value) !void {
    try std.json.Stringify.value(value, .{}, writer);
    try writer.writeByte('\n');
}

/// Validates JSON syntax (including UTF-8, NUL, and trailing-garbage rejection)
/// and container nesting depth before any full value parse. The scanner is
/// iterative; it uses a heap BitStack and never recurses on the input.
fn validateJsonDepth(
    allocator: std.mem.Allocator,
    line: []const u8,
    max_depth: usize,
) !bool {
    var scanner = std.json.Scanner.initCompleteInput(allocator, line);
    defer scanner.deinit();

    while (true) {
        const token = scanner.next() catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return false,
        };
        switch (token) {
            .object_begin, .array_begin => {
                if (scanner.stackHeight() > max_depth) return false;
            },
            .end_of_document => return true,
            else => {},
        }
    }
}

fn isSupportedProtocol(candidate: []const u8) bool {
    for (version.supported_protocol_versions) |supported| {
        if (std.mem.eql(u8, candidate, supported)) return true;
    }
    return false;
}

const TestHarness = struct {
    server: Server,
    threaded: std.Io.Threaded,
    environ_map: std.process.Environ.Map,

    /// Initialize in place so `server.io` and `server.environ_map` point at
    /// stable fields of this harness, not at a temporary that gets copied.
    fn init(self: *TestHarness) !void {
        self.threaded = .init(std.testing.allocator, .{});
        errdefer self.threaded.deinit();

        self.environ_map = std.process.Environ.Map.init(std.testing.allocator);
        errdefer self.environ_map.deinit();

        self.server = .{
            .gpa = std.testing.allocator,
            .io = self.threaded.io(),
            .environ_map = &self.environ_map,
        };
    }

    fn deinit(self: *TestHarness) void {
        self.server.deinit();
        self.threaded.deinit();
        self.environ_map.deinit();
    }
};

fn exchange(harness: *TestHarness, input: []const u8) ![]u8 {
    var out: std.Io.Writer.Allocating = .init(std.testing.allocator);
    errdefer out.deinit();
    try harness.server.handleLine(input, &out.writer);
    return out.toOwnedSlice();
}

fn initializeServer(harness: *TestHarness) !void {
    const request =
        \\{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"test","version":"0"}}}
    ;
    const response = try exchange(harness, request);
    defer std.testing.allocator.free(response);
    try std.testing.expect(std.mem.indexOf(u8, response, "\"protocolVersion\":\"2025-06-18\"") != null);
    harness.server.initialized = true;
}

test "initialize and tools/list" {
    var harness: TestHarness = undefined;
    try harness.init();
    defer harness.deinit();

    const init_response = try exchange(
        &harness,
        "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2025-06-18\"}}",
    );
    defer std.testing.allocator.free(init_response);
    try std.testing.expect(std.mem.indexOf(u8, init_response, "\"serverInfo\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, init_response, "\"instructions\"") != null);

    harness.server.initialized = true;

    const list_response = try exchange(&harness, "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\"}");
    defer std.testing.allocator.free(list_response);
    try std.testing.expect(std.mem.indexOf(u8, list_response, "\"doctor\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, list_response, "\"zig_api\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, list_response, "\"analyze\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, list_response, "\"record\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, list_response, "\"report\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, list_response, "\"map\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, list_response, "\"rules\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, list_response, "\"lock\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, list_response, "\"diff\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, list_response, "\"bench\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, list_response, "\"fuzz\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, list_response, "\"gate\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, list_response, "\"inputSchema\"") != null);
}

test "diff and bench reject unknown units without spawning" {
    var harness: TestHarness = undefined;
    try harness.init();
    defer harness.deinit();
    try initializeServer(&harness);

    const diff_response = try exchange(
        &harness,
        "{\"jsonrpc\":\"2.0\",\"id\":6,\"method\":\"tools/call\",\"params\":{\"name\":\"diff\",\"arguments\":{\"unit\":\"missing\"}}}",
    );
    defer std.testing.allocator.free(diff_response);
    try std.testing.expect(std.mem.indexOf(u8, diff_response, "\"isError\":true") != null);
    try std.testing.expect(std.mem.indexOf(u8, diff_response, "ZA_E_NOT_FOUND") != null);

    const bench_response = try exchange(
        &harness,
        "{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"tools/call\",\"params\":{\"name\":\"bench\",\"arguments\":{\"unit\":\"missing\"}}}",
    );
    defer std.testing.allocator.free(bench_response);
    try std.testing.expect(std.mem.indexOf(u8, bench_response, "\"isError\":true") != null);
    try std.testing.expect(std.mem.indexOf(u8, bench_response, "ZA_E_NOT_FOUND") != null);

    const record_response = try exchange(
        &harness,
        "{\"jsonrpc\":\"2.0\",\"id\":9,\"method\":\"tools/call\",\"params\":{\"name\":\"record\",\"arguments\":{\"unit\":\"missing\"}}}",
    );
    defer std.testing.allocator.free(record_response);
    try std.testing.expect(std.mem.indexOf(u8, record_response, "\"isError\":true") != null);
    try std.testing.expect(std.mem.indexOf(u8, record_response, "ZA_E_NOT_FOUND") != null);
}

test "diff timeout argument is validated before resolution" {
    var harness: TestHarness = undefined;
    try harness.init();
    defer harness.deinit();
    try initializeServer(&harness);

    const response = try exchange(
        &harness,
        "{\"jsonrpc\":\"2.0\",\"id\":8,\"method\":\"tools/call\",\"params\":{\"name\":\"diff\",\"arguments\":{\"timeout_ms\":0}}}",
    );
    defer std.testing.allocator.free(response);
    try std.testing.expect(std.mem.indexOf(u8, response, "\"isError\":true") != null);
    try std.testing.expect(std.mem.indexOf(u8, response, "ZA_E_USAGE") != null);
}

test "requests before initialize are rejected" {
    var harness: TestHarness = undefined;
    try harness.init();
    defer harness.deinit();

    const response = try exchange(&harness, "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\"}");
    defer std.testing.allocator.free(response);
    try std.testing.expect(std.mem.indexOf(u8, response, "-32002") != null);
}

test "parse error and unknown method" {
    var harness: TestHarness = undefined;
    try harness.init();
    defer harness.deinit();

    const parse_response = try exchange(&harness, "{\"jsonrpc\":\"2.0\",");
    defer std.testing.allocator.free(parse_response);
    try std.testing.expect(std.mem.indexOf(u8, parse_response, "-32700") != null);

    try initializeServer(&harness);

    const unknown_response = try exchange(&harness, "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"nope\"}");
    defer std.testing.allocator.free(unknown_response);
    try std.testing.expect(std.mem.indexOf(u8, unknown_response, "-32601") != null);
}

test "doctor tool returns a structured envelope" {
    var harness: TestHarness = undefined;
    try harness.init();
    defer harness.deinit();
    try initializeServer(&harness);

    const response = try exchange(
        &harness,
        "{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"tools/call\",\"params\":{\"name\":\"doctor\",\"arguments\":{\"root\":\".\"}}}",
    );
    defer std.testing.allocator.free(response);
    try std.testing.expect(std.mem.indexOf(u8, response, "\"structuredContent\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, response, "\"isError\":false") != null);
    try std.testing.expect(std.mem.indexOf(u8, response, "\"schema_version\":1") != null);
    try std.testing.expect(std.mem.indexOf(u8, response, "\"sandbox\"") != null);
}

test "analyze tool is callable through MCP and returns structured data" {
    var harness: TestHarness = undefined;
    try harness.init();
    defer harness.deinit();
    try initializeServer(&harness);

    const response = try exchange(
        &harness,
        "{\"jsonrpc\":\"2.0\",\"id\":10,\"method\":\"tools/call\",\"params\":{\"name\":\"analyze\",\"arguments\":{\"root\":\"fixtures/slugify/python\"}}}",
    );
    defer std.testing.allocator.free(response);
    try std.testing.expect(std.mem.indexOf(u8, response, "\"isError\":false") != null);
    try std.testing.expect(std.mem.indexOf(u8, response, "\"structuredContent\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, response, "\"start_here\":[\"slugify\"]") != null);
    try std.testing.expect(std.mem.indexOf(u8, response, "\"jsonl-subprocess\"") != null);
}

test "analyze rejects missing root through MCP as a usage error" {
    var harness: TestHarness = undefined;
    try harness.init();
    defer harness.deinit();
    try initializeServer(&harness);

    const response = try exchange(
        &harness,
        "{\"jsonrpc\":\"2.0\",\"id\":11,\"method\":\"tools/call\",\"params\":{\"name\":\"analyze\",\"arguments\":{}}}",
    );
    defer std.testing.allocator.free(response);
    try std.testing.expect(std.mem.indexOf(u8, response, "\"isError\":true") != null);
    try std.testing.expect(std.mem.indexOf(u8, response, "ZA_E_USAGE") != null);
}

test "unknown tool is an invalid params error" {
    var harness: TestHarness = undefined;
    try harness.init();
    defer harness.deinit();
    try initializeServer(&harness);

    const response = try exchange(
        &harness,
        "{\"jsonrpc\":\"2.0\",\"id\":5,\"method\":\"tools/call\",\"params\":{\"name\":\"missing\",\"arguments\":{}}}",
    );
    defer std.testing.allocator.free(response);
    try std.testing.expect(std.mem.indexOf(u8, response, "-32602") != null);
}

test "notifications do not get responses" {
    var harness: TestHarness = undefined;
    try harness.init();
    defer harness.deinit();
    try initializeServer(&harness);

    const response = try exchange(&harness, "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}");
    defer std.testing.allocator.free(response);
    try std.testing.expectEqual(@as(usize, 0), response.len);
}

test "bounded line reader accepts limit, discards oversized, and preserves next line" {
    const max_bytes: usize = 8;
    var buffer: [max_bytes + 2]u8 = undefined;
    const calls = [_]std.testing.Reader.Call{
        .{ .buffer = "abcdefgh\n" },
        .{ .buffer = "ijklmnop\r\n" },
        .{ .buffer = "abcdefghi\n" },
        .{ .buffer = "0123456789ABCDEFGHIJ\n" },
        .{ .buffer = "ok\n" },
        .{ .buffer = "123456789" },
    };
    var test_reader = std.testing.Reader.init(&buffer, &calls);
    const reader = &test_reader.interface;

    const at_limit = try readInputLineWithLimit(reader, max_bytes);
    switch (at_limit) {
        .line => |line| try std.testing.expectEqualStrings("abcdefgh", line),
        else => return error.TestUnexpectedResult,
    }

    const at_limit_crlf = try readInputLineWithLimit(reader, max_bytes);
    switch (at_limit_crlf) {
        .line => |line| try std.testing.expectEqualStrings("ijklmnop", line),
        else => return error.TestUnexpectedResult,
    }

    const over_by_one = try readInputLineWithLimit(reader, max_bytes);
    try std.testing.expect(over_by_one == .too_large);

    const over_by_many = try readInputLineWithLimit(reader, max_bytes);
    try std.testing.expect(over_by_many == .too_large);

    const after_discard = try readInputLineWithLimit(reader, max_bytes);
    switch (after_discard) {
        .line => |line| try std.testing.expectEqualStrings("ok", line),
        else => return error.TestUnexpectedResult,
    }

    const over_at_eof = try readInputLineWithLimit(reader, max_bytes);
    try std.testing.expect(over_at_eof == .too_large);

    const at_eof = try readInputLineWithLimit(reader, max_bytes);
    try std.testing.expect(at_eof == .eof);
}

test "request too large response has exact contract shape" {
    var harness: TestHarness = undefined;
    try harness.init();
    defer harness.deinit();

    var out: std.Io.Writer.Allocating = .init(std.testing.allocator);
    errdefer out.deinit();
    try harness.server.sendRequestTooLarge(&out.writer);
    const response = try out.toOwnedSlice();
    defer std.testing.allocator.free(response);
    try std.testing.expectEqualStrings(
        "{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32600,\"message\":\"Request too large\"}}\n",
        response,
    );
}

fn buildNestedPing(allocator: std.mem.Allocator, array_depth: usize) ![]u8 {
    var out = std.array_list.Managed(u8).init(allocator);
    errdefer out.deinit();
    try out.appendSlice("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\",\"params\":{\"x\":");
    for (0..array_depth) |_| try out.append('[');
    try out.append('0');
    for (0..array_depth) |_| try out.append(']');
    try out.appendSlice("}}");
    return out.toOwnedSlice();
}

fn expectPingWorks(harness: *TestHarness, id: i64) !void {
    var buf: [128]u8 = undefined;
    const line = try std.fmt.bufPrint(
        &buf,
        "{{\"jsonrpc\":\"2.0\",\"id\":{d},\"method\":\"ping\"}}",
        .{id},
    );
    const response = try exchange(harness, line);
    defer std.testing.allocator.free(response);
    try std.testing.expect(std.mem.indexOf(u8, response, "\"result\":{}") != null);
    var id_buf: [32]u8 = undefined;
    const id_text = try std.fmt.bufPrint(&id_buf, "\"id\":{d}", .{id});
    try std.testing.expect(std.mem.indexOf(u8, response, id_text) != null);
    try std.testing.expect(std.mem.indexOf(u8, response, "-32700") == null);
}

test "json depth limit accepts 128 and rejects deeper without crashing" {
    var harness: TestHarness = undefined;
    try harness.init();
    defer harness.deinit();
    try initializeServer(&harness);
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    // Root object + params object + 126 arrays = 128 container levels.
    const line_128 = try buildNestedPing(arena, 126);
    const response_128 = try exchange(&harness, line_128);
    defer std.testing.allocator.free(response_128);
    try std.testing.expect(std.mem.indexOf(u8, response_128, "\"result\":{}") != null);
    try std.testing.expect(std.mem.indexOf(u8, response_128, "\"id\":1") != null);

    // One more array crosses the 128-level limit.
    const line_129 = try buildNestedPing(arena, 127);
    const response_129 = try exchange(&harness, line_129);
    defer std.testing.allocator.free(response_129);
    try std.testing.expect(std.mem.indexOf(u8, response_129, "\"id\":null") != null);
    try std.testing.expect(std.mem.indexOf(u8, response_129, "-32700") != null);
    try std.testing.expect(std.mem.indexOf(u8, response_129, "\"Parse error\"") != null);

    const deep_depths = [_]usize{ 10000, 100000 };
    for (deep_depths) |total_depth| {
        const deep_line = try buildNestedPing(arena, total_depth - 2);
        const deep_response = try exchange(&harness, deep_line);
        defer std.testing.allocator.free(deep_response);
        try std.testing.expect(std.mem.indexOf(u8, deep_response, "\"id\":null") != null);
        try std.testing.expect(std.mem.indexOf(u8, deep_response, "-32700") != null);
        try std.testing.expect(std.mem.indexOf(u8, deep_response, "\"Parse error\"") != null);
    }

    try expectPingWorks(&harness, 9);
}

test "malformed input returns parse error and server continues" {
    var harness: TestHarness = undefined;
    try harness.init();
    defer harness.deinit();
    try initializeServer(&harness);
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var lines = std.array_list.Managed([]const u8).init(arena);
    try lines.append("{\"jsonrpc\":\"2.0\",");
    try lines.append("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"} trailing");
    try lines.append("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}{}");

    var invalid_utf8 = std.array_list.Managed(u8).init(arena);
    try invalid_utf8.appendSlice("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\",\"params\":\"");
    try invalid_utf8.append(0xff);
    try invalid_utf8.appendSlice("\"}");
    try lines.append(invalid_utf8.items);

    var nul_line = std.array_list.Managed(u8).init(arena);
    try nul_line.appendSlice("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}");
    try nul_line.append(0);
    try lines.append(nul_line.items);

    for (lines.items, 0..) |bad_line, index| {
        const response = try exchange(&harness, bad_line);
        defer std.testing.allocator.free(response);
        try std.testing.expect(std.mem.indexOf(u8, response, "\"jsonrpc\":\"2.0\"") != null);
        try std.testing.expect(std.mem.indexOf(u8, response, "\"id\":null") != null);
        try std.testing.expect(std.mem.indexOf(u8, response, "\"code\":-32700") != null);
        try std.testing.expect(std.mem.indexOf(u8, response, "\"message\":\"Parse error\"") != null);
        try std.testing.expect(std.mem.indexOf(u8, response, "\"data\"") == null);
        try expectPingWorks(&harness, 100 + @as(i64, @intCast(index)));
    }
}

test "wrong top-level or missing method is invalid request and server continues" {
    var harness: TestHarness = undefined;
    try harness.init();
    defer harness.deinit();
    try initializeServer(&harness);

    const invalid_requests = [_][]const u8{
        "[]",
        "\"hi\"",
        "42",
        "true",
        "null",
        "{\"jsonrpc\":\"1.0\",\"id\":1,\"method\":\"ping\"}",
        "{\"jsonrpc\":\"2.0\",\"id\":1}",
        "{\"id\":1,\"method\":\"ping\"}",
    };
    for (invalid_requests) |line| {
        const response = try exchange(&harness, line);
        defer std.testing.allocator.free(response);
        try std.testing.expect(std.mem.indexOf(u8, response, "\"id\":null") != null);
        try std.testing.expect(std.mem.indexOf(u8, response, "\"code\":-32600") != null);
        try std.testing.expect(std.mem.indexOf(u8, response, "\"Invalid Request") != null);
    }

    try expectPingWorks(&harness, 55);
}

test "unknown notifications stay silent and unknown request reports method not found" {
    var harness: TestHarness = undefined;
    try harness.init();
    defer harness.deinit();
    try initializeServer(&harness);

    const notification = try exchange(&harness, "{\"jsonrpc\":\"2.0\",\"method\":\"unknown/notify\"}");
    defer std.testing.allocator.free(notification);
    try std.testing.expectEqual(@as(usize, 0), notification.len);

    const request = try exchange(&harness, "{\"jsonrpc\":\"2.0\",\"id\":77,\"method\":\"unknown/request\"}");
    defer std.testing.allocator.free(request);
    try std.testing.expect(std.mem.indexOf(u8, request, "\"id\":77") != null);
    try std.testing.expect(std.mem.indexOf(u8, request, "\"code\":-32601") != null);
    try std.testing.expect(std.mem.indexOf(u8, request, "\"message\":\"Method not found\"") != null);
}

test "notifications initialized does not unlock pre-initialize requests" {
    var harness: TestHarness = undefined;
    try harness.init();
    defer harness.deinit();

    const notification = try exchange(&harness, "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}");
    defer std.testing.allocator.free(notification);
    try std.testing.expectEqual(@as(usize, 0), notification.len);
    try std.testing.expect(!harness.server.initialized);

    const blocked = try exchange(&harness, "{\"jsonrpc\":\"2.0\",\"id\":5,\"method\":\"tools/list\"}");
    defer std.testing.allocator.free(blocked);
    try std.testing.expect(std.mem.indexOf(u8, blocked, "\"id\":5") != null);
    try std.testing.expect(std.mem.indexOf(u8, blocked, "\"code\":-32002") != null);
    try std.testing.expect(std.mem.indexOf(u8, blocked, "\"message\":\"Server not initialized\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, blocked, "\"tools\"") == null);

    try expectPingWorks(&harness, 6);

    const init_response = try exchange(
        &harness,
        "{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2025-06-18\"}}",
    );
    defer std.testing.allocator.free(init_response);
    try std.testing.expect(std.mem.indexOf(u8, init_response, "\"id\":7") != null);
    try std.testing.expect(std.mem.indexOf(u8, init_response, "\"serverInfo\"") != null);
    try std.testing.expect(harness.server.initialized);

    const tools_response = try exchange(&harness, "{\"jsonrpc\":\"2.0\",\"id\":8,\"method\":\"tools/list\"}");
    defer std.testing.allocator.free(tools_response);
    try std.testing.expect(std.mem.indexOf(u8, tools_response, "\"id\":8") != null);
    try std.testing.expect(std.mem.indexOf(u8, tools_response, "\"tools\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, tools_response, "-32002") == null);
}

test "lone CR at EOF is content and counts toward the line limit" {
    const max_bytes: usize = 8;
    var buffer: [max_bytes + 2]u8 = undefined;
    const calls = [_]std.testing.Reader.Call{
        .{ .buffer = "abcdefgh\n" },
        .{ .buffer = "ijklmnop\r\n" },
        .{ .buffer = "abcdefgh\r" },
    };
    var test_reader = std.testing.Reader.init(&buffer, &calls);
    const reader = &test_reader.interface;

    const exact_lf = try readInputLineWithLimit(reader, max_bytes);
    switch (exact_lf) {
        .line => |line| try std.testing.expectEqualStrings("abcdefgh", line),
        else => return error.TestUnexpectedResult,
    }

    const exact_crlf = try readInputLineWithLimit(reader, max_bytes);
    switch (exact_crlf) {
        .line => |line| try std.testing.expectEqualStrings("ijklmnop", line),
        else => return error.TestUnexpectedResult,
    }

    // Nine content bytes (eight letters + lone CR) at EOF exceed max_bytes.
    const over_lone_cr = try readInputLineWithLimit(reader, max_bytes);
    try std.testing.expect(over_lone_cr == .too_large);
    const eof = try readInputLineWithLimit(reader, max_bytes);
    try std.testing.expect(eof == .eof);

    // Exactly max_bytes (seven letters + lone CR) at EOF is accepted as content.
    var buffer2: [max_bytes + 2]u8 = undefined;
    const calls2 = [_]std.testing.Reader.Call{
        .{ .buffer = "abcdefg\r" },
    };
    var test_reader2 = std.testing.Reader.init(&buffer2, &calls2);
    const reader2 = &test_reader2.interface;
    const at_limit_lone_cr = try readInputLineWithLimit(reader2, max_bytes);
    switch (at_limit_lone_cr) {
        .line => |line| try std.testing.expectEqualStrings("abcdefg\r", line),
        else => return error.TestUnexpectedResult,
    }
}

test "tool failure envelopes redact message, hint, and text content" {
    var harness: TestHarness = undefined;
    try harness.init();
    defer harness.deinit();

    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var out: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer out.deinit();

    try harness.server.sendToolFailure(
        &out.writer,
        arena,
        tool.integer(9),
        .{
            .code = "ZA_E_ABORT",
            .message = "driver failed: password=hunter2 token ghp_ABCDEFGHIJKLMNOPQRST",
            .hint = "case hdr Authorization: Bearer abcdefgh1234",
            .retryable = false,
        },
    );

    const response = out.written();
    try std.testing.expect(std.mem.indexOf(u8, response, "\"isError\":true") != null);
    try std.testing.expect(std.mem.indexOf(u8, response, "\"code\":\"ZA_E_ABORT\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, response, "hunter2") == null);
    try std.testing.expect(std.mem.indexOf(u8, response, "ghp_ABCDEFGHIJKLMNOPQRST") == null);
    try std.testing.expect(std.mem.indexOf(u8, response, "abcdefgh1234") == null);
    try std.testing.expect(std.mem.indexOf(u8, response, "password=[REDACTED:credential]") != null);
    try std.testing.expect(std.mem.indexOf(u8, response, "[REDACTED:github_token]") != null);
    try std.testing.expect(std.mem.indexOf(u8, response, "Bearer [REDACTED:bearer_token]") != null);
    try std.testing.expect(std.mem.indexOf(
        u8,
        response,
        "\"text\":\"error: ZA_E_ABORT: driver failed: password=[REDACTED:credential]",
    ) != null);
    try std.testing.expect(std.mem.indexOf(
        u8,
        response,
        "\"hint\":\"case hdr Authorization: Bearer [REDACTED:bearer_token]\"",
    ) != null);
}

test "tool success envelopes leave structured data and summary untouched" {
    var harness: TestHarness = undefined;
    try harness.init();
    defer harness.deinit();

    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var out: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer out.deinit();

    var data = tool.object();
    try tool.putString(
        &data,
        arena,
        "sample",
        "password=hunter2 token ghp_ABCDEFGHIJKLMNOPQRST",
    );
    try harness.server.sendToolSuccess(
        &out.writer,
        arena,
        tool.integer(10),
        .{
            .summary = "ok Bearer abcdefgh1234",
            .data = data,
        },
    );

    const response = out.written();
    try std.testing.expect(std.mem.indexOf(u8, response, "\"ok\":true") != null);
    try std.testing.expect(std.mem.indexOf(u8, response, "password=hunter2") != null);
    try std.testing.expect(std.mem.indexOf(u8, response, "ghp_ABCDEFGHIJKLMNOPQRST") != null);
    try std.testing.expect(std.mem.indexOf(u8, response, "Bearer abcdefgh1234") != null);
    try std.testing.expect(std.mem.indexOf(u8, response, "[REDACTED:") == null);
}
