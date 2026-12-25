const std = @import("std");
const tool = @import("tool.zig");
const tools = @import("tools.zig");
const zig_api = @import("zig_api.zig");
const version = @import("version.zig");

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

    pub fn handleLine(self: *Server, line: []const u8, writer: *std.Io.Writer) !void {
        var arena_state = std.heap.ArenaAllocator.init(self.gpa);
        defer arena_state.deinit();
        const arena = arena_state.allocator();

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
            self.initialized = true;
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
        var error_obj = tool.object();
        try tool.putString(&error_obj, arena, "code", failure.code);
        try tool.putString(&error_obj, arena, "message", failure.message);
        if (failure.hint) |hint| try tool.putString(&error_obj, arena, "hint", hint);
        try tool.putBool(&error_obj, arena, "retryable", failure.retryable);
        try tool.put(&error_obj, arena, "details", tool.object());

        var envelope = tool.object();
        try tool.putInt(&envelope, arena, "schema_version", 1);
        try tool.putBool(&envelope, arena, "ok", false);
        try tool.put(&envelope, arena, "error", error_obj);
        try tool.put(&envelope, arena, "warnings", tool.array(arena));
        try tool.put(&envelope, arena, "next", tool.array(arena));
        try tool.put(&envelope, arena, "artifacts", tool.array(arena));

        const content_text = try std.fmt.allocPrint(arena, "error: {s}: {s}", .{ failure.code, failure.message });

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
