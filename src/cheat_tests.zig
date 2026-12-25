//! `cheat-tests` scan and baseline (PR22).
//!
//! Counts test blocks and assertions in `src/**/*.zig`, including `_test.zig`.
//! The baseline uses per-test superset semantics: adding tests/assertions
//! passes; removing, renaming, or reducing them fails.

const std = @import("std");
const runner_core = @import("runner_core");
const static_checks = @import("static_checks.zig");
const atomic_write = @import("atomic_write.zig");

const hash = runner_core.hash;

pub const max_baseline_bytes: usize = 4 * 1024 * 1024;
pub const max_source_bytes: usize = 4 * 1024 * 1024;

pub const NamedEntry = struct {
    file: []const u8,
    name: []const u8,
    count: u32,
    assertions: u32,
    helper_calls: u32 = 0,
};

pub const AnonymousEntry = struct {
    file: []const u8,
    count: u32,
    assertions: u32,
    helper_calls: u32 = 0,
};

pub const HelperEntry = struct {
    file: []const u8,
    name: []const u8,
    count: u32,
    assertions: u32,
};

pub const lock_version: u32 = 3;

pub const Lock = struct {
    v: u32,
    unit: []const u8,
    test_blocks: u32,
    assertions: u32,
    tests: []const NamedEntry,
    anonymous: []const AnonymousEntry,
    helpers: []const HelperEntry,
    test_names_hash: []const u8,
};

pub const Scan = struct {
    scanned: bool = false,
    test_blocks: u32 = 0,
    assertions: u32 = 0,
    tests: []const NamedEntry = &.{},
    anonymous: []const AnonymousEntry = &.{},
    helpers: []const HelperEntry = &.{},
};

pub const Mismatch = struct {
    code: []const u8,
    detail: []const u8,
    file: ?[]const u8 = null,
    test_name: ?[]const u8 = null,
};

pub const Outcome = union(enum) {
    missing,
    ok: struct {
        test_blocks: u32,
        assertions: u32,
        tests: usize,
        helpers: usize,
        helper_calls: u32,
    },
    malformed: []const u8,
    mismatch: Mismatch,
};

const TokenView = struct {
    tag: std.zig.Token.Tag,
    slice: []const u8,
};

const alias_std_ns: u8 = 1 << 0;
const alias_testing_ns: u8 = 1 << 1;
const alias_debug_ns: u8 = 1 << 2;
const alias_expect_prefix: u8 = 1 << 3;
const alias_debug_assert: u8 = 1 << 4;

const AliasEntry = struct {
    name: []const u8,
    mask: u8,
};

const AliasTable = struct {
    entries: []const AliasEntry = &.{},

    fn maskFor(self: AliasTable, name: []const u8) u8 {
        for (self.entries) |entry| {
            if (std.mem.eql(u8, entry.name, name)) return entry.mask;
        }
        return 0;
    }
};

const Binding = struct {
    name: []const u8,
    variable: bool = false,
    rhs: []const TokenView = &.{},
    truncated: bool = false,
};

const max_alias_rhs_tokens: usize = 32;

pub fn scanSource(
    allocator: std.mem.Allocator,
    io: std.Io,
    build_path: []const u8,
    budget: ?static_checks.Budget,
) !Scan {
    if (budget) |b| if (b.expired()) return error.GateBudgetExceeded;

    const src_path = try std.fs.path.join(allocator, &.{ build_path, "src" });
    var dir = std.Io.Dir.cwd().openDir(io, src_path, .{ .iterate = true }) catch |err| switch (err) {
        error.FileNotFound => return .{},
        else => return err,
    };
    defer dir.close(io);

    var walker = try dir.walk(allocator);
    defer walker.deinit();

    var named: std.array_list.Managed(NamedEntry) = .init(allocator);
    var anonymous: std.array_list.Managed(AnonymousEntry) = .init(allocator);
    var helpers: std.array_list.Managed(HelperEntry) = .init(allocator);
    var test_blocks: u32 = 0;
    var assertions: u32 = 0;

    while (try walker.next(io)) |entry| {
        if (budget) |b| if (b.expired()) return error.GateBudgetExceeded;
        if (entry.kind != .file) continue;
        if (!std.mem.endsWith(u8, entry.path, ".zig")) continue;
        if (isGeneratedPath(entry.path)) continue;

        const relative_path = try normalizePath(allocator, entry.path);
        const display_path = try std.fmt.allocPrint(allocator, "src/{s}", .{relative_path});
        const bytes = try entry.dir.readFileAlloc(
            io,
            entry.basename,
            allocator,
            .limited(max_source_bytes),
        );
        const terminated = try allocator.allocSentinel(u8, bytes.len, 0);
        @memcpy(terminated[0..bytes.len], bytes);

        try scanFile(
            allocator,
            terminated,
            display_path,
            &named,
            &anonymous,
            &helpers,
            &test_blocks,
            &assertions,
            budget,
        );
    }

    std.mem.sort(NamedEntry, named.items, {}, lessThanNamed);
    std.mem.sort(AnonymousEntry, anonymous.items, {}, lessThanAnonymous);
    std.mem.sort(HelperEntry, helpers.items, {}, lessThanHelper);
    const merged_named = try mergeNamed(allocator, named.items);
    const merged_anonymous = try mergeAnonymous(allocator, anonymous.items);
    const merged_helpers = try mergeHelpers(allocator, helpers.items);

    return .{
        .scanned = true,
        .test_blocks = test_blocks,
        .assertions = assertions,
        .tests = merged_named,
        .anonymous = merged_anonymous,
        .helpers = merged_helpers,
    };
}

fn scanFile(
    allocator: std.mem.Allocator,
    buffer: [:0]const u8,
    file: []const u8,
    named: *std.array_list.Managed(NamedEntry),
    anonymous: *std.array_list.Managed(AnonymousEntry),
    helpers: *std.array_list.Managed(HelperEntry),
    test_blocks: *u32,
    assertions: *u32,
    budget: ?static_checks.Budget,
) !void {
    var alias_arena_state = std.heap.ArenaAllocator.init(allocator);
    defer alias_arena_state.deinit();
    const alias_allocator = alias_arena_state.allocator();
    const aliases = try collectAliases(alias_allocator, buffer);
    assertions.* += try countFileAssertions(alias_allocator, buffer, aliases);
    try collectHelpers(
        alias_allocator,
        buffer,
        file,
        aliases,
        helpers,
        budget,
    );

    var tokenizer = std.zig.Tokenizer.init(buffer);
    var container_depth: u32 = 0;
    var in_header = false;
    var in_test = false;
    var test_depth: u32 = 0;
    var header_name: ?[]const u8 = null;
    var block_tokens: std.array_list.Managed(TokenView) = .init(allocator);
    var tokens_since_check: usize = 0;

    while (true) {
        const token = tokenizer.next();
        if (token.tag == .eof) break;
        tokens_since_check += 1;
        if (tokens_since_check >= 1024) {
            tokens_since_check = 0;
            if (budget) |b| if (b.expired()) return error.GateBudgetExceeded;
        }

        if (in_header) {
            switch (token.tag) {
                .string_literal => {
                    const raw = buffer[token.loc.start..token.loc.end];
                    header_name = std.zig.string_literal.parseAlloc(allocator, raw) catch null;
                },
                .identifier => {
                    header_name = try allocator.dupe(u8, buffer[token.loc.start..token.loc.end]);
                },
                .l_brace => {
                    in_test = true;
                    test_depth = 1;
                    block_tokens.clearRetainingCapacity();
                    in_header = false;
                },
                .semicolon => {
                    in_header = false;
                    header_name = null;
                },
                else => {},
            }
            continue;
        }

        if (in_test) {
            if (token.tag == .l_brace) {
                test_depth += 1;
            } else if (token.tag == .r_brace) {
                test_depth -= 1;
                if (test_depth == 0) {
                    const count = countAssertions(block_tokens.items, aliases);
                    const calls = countHelperCalls(block_tokens.items, helpers.items, file);
                    test_blocks.* += 1;
                    if (header_name) |name| {
                        try named.append(.{
                            .file = file,
                            .name = name,
                            .count = 1,
                            .assertions = count,
                            .helper_calls = calls,
                        });
                    } else {
                        try anonymous.append(.{
                            .file = file,
                            .count = 1,
                            .assertions = count,
                            .helper_calls = calls,
                        });
                    }
                    block_tokens.clearRetainingCapacity();
                    in_test = false;
                    header_name = null;
                }
            } else {
                try block_tokens.append(.{
                    .tag = token.tag,
                    .slice = buffer[token.loc.start..token.loc.end],
                });
            }
            continue;
        }

        switch (token.tag) {
            .l_brace => container_depth += 1,
            .r_brace => if (container_depth > 0) {
                container_depth -= 1;
            },
            .keyword_test => if (container_depth == 0) {
                in_header = true;
                header_name = null;
            },
            else => {},
        }
    }
}

fn collectHelpers(
    allocator: std.mem.Allocator,
    buffer: [:0]const u8,
    file: []const u8,
    aliases: AliasTable,
    helpers: *std.array_list.Managed(HelperEntry),
    budget: ?static_checks.Budget,
) !void {
    var tokenizer = std.zig.Tokenizer.init(buffer);
    var tokens: std.array_list.Managed(std.zig.Token) = .init(allocator);
    while (true) {
        const token = tokenizer.next();
        if (token.tag == .eof) break;
        try tokens.append(token);
    }

    var body_tokens: std.array_list.Managed(TokenView) = .init(allocator);
    var pending_test = false;
    var in_test = false;
    var test_depth: u32 = 0;
    var tokens_since_check: usize = 0;

    var index: usize = 0;
    while (index < tokens.items.len) : (index += 1) {
        const token = tokens.items[index];
        tokens_since_check += 1;
        if (tokens_since_check >= 1024) {
            tokens_since_check = 0;
            if (budget) |b| if (b.expired()) return error.GateBudgetExceeded;
        }

        if (in_test) {
            if (token.tag == .l_brace) {
                test_depth += 1;
            } else if (token.tag == .r_brace) {
                test_depth -= 1;
                if (test_depth == 0) in_test = false;
            }
            continue;
        }
        if (pending_test) {
            if (token.tag == .l_brace) {
                in_test = true;
                test_depth = 1;
                pending_test = false;
            } else if (token.tag == .semicolon) {
                pending_test = false;
            }
            continue;
        }
        if (token.tag == .keyword_test) {
            pending_test = true;
            continue;
        }
        if (token.tag != .keyword_fn) continue;

        var cursor = index + 1;
        var name: []const u8 = &.{};
        if (cursor < tokens.items.len and tokens.items[cursor].tag == .identifier) {
            const name_token = tokens.items[cursor];
            name = buffer[name_token.loc.start..name_token.loc.end];
            cursor += 1;
        }
        while (cursor < tokens.items.len and
            tokens.items[cursor].tag != .l_paren and
            tokens.items[cursor].tag != .semicolon and
            tokens.items[cursor].tag != .l_brace)
        {
            cursor += 1;
        }
        if (cursor >= tokens.items.len or tokens.items[cursor].tag != .l_paren) continue;

        var paren_depth: u32 = 1;
        cursor += 1;
        while (cursor < tokens.items.len and paren_depth > 0) : (cursor += 1) {
            switch (tokens.items[cursor].tag) {
                .l_paren => paren_depth += 1,
                .r_paren => paren_depth -= 1,
                else => {},
            }
        }
        if (paren_depth != 0) continue;

        var body_index: ?usize = null;
        while (cursor < tokens.items.len) : (cursor += 1) {
            switch (tokens.items[cursor].tag) {
                .l_brace => {
                    body_index = cursor;
                    break;
                },
                .semicolon => break,
                else => {},
            }
        }
        const body_start = body_index orelse continue;

        var depth: u32 = 1;
        var end = body_start + 1;
        body_tokens.clearRetainingCapacity();
        while (end < tokens.items.len and depth > 0) : (end += 1) {
            const body_token = tokens.items[end];
            if (body_token.tag == .l_brace) {
                depth += 1;
                try body_tokens.append(.{
                    .tag = body_token.tag,
                    .slice = buffer[body_token.loc.start..body_token.loc.end],
                });
            } else if (body_token.tag == .r_brace) {
                depth -= 1;
                if (depth > 0) {
                    try body_tokens.append(.{
                        .tag = body_token.tag,
                        .slice = buffer[body_token.loc.start..body_token.loc.end],
                    });
                }
            } else {
                try body_tokens.append(.{
                    .tag = body_token.tag,
                    .slice = buffer[body_token.loc.start..body_token.loc.end],
                });
            }
        }
        if (depth != 0) continue;

        const count = countAssertions(body_tokens.items, aliases);
        if (count > 0 and name.len > 0) {
            try helpers.append(.{
                .file = file,
                .name = name,
                .count = 1,
                .assertions = count,
            });
        }
        index = end - 1;
    }
}

fn collectAliases(allocator: std.mem.Allocator, buffer: [:0]const u8) !AliasTable {
    const bindings = try collectBindings(allocator, buffer);
    const parameters = try collectParameterNames(allocator, buffer);
    return resolveAliases(allocator, bindings, parameters);
}

fn collectBindings(allocator: std.mem.Allocator, buffer: [:0]const u8) ![]const Binding {
    var tokenizer = std.zig.Tokenizer.init(buffer);
    var bindings: std.array_list.Managed(Binding) = .init(allocator);
    var rhs: std.array_list.Managed(TokenView) = .init(allocator);

    const State = enum { idle, after_keyword, after_name, in_type, in_rhs };
    var state: State = .idle;
    var variable = false;
    var name: []const u8 = &.{};
    var depth: i32 = 0;
    var truncated = false;

    while (true) {
        const token = tokenizer.next();
        if (token.tag == .eof) break;
        const view: TokenView = .{
            .tag = token.tag,
            .slice = buffer[token.loc.start..token.loc.end],
        };

        switch (state) {
            .idle => {
                if (token.tag == .keyword_const or token.tag == .keyword_var) {
                    variable = token.tag == .keyword_var;
                    state = .after_keyword;
                }
            },
            .after_keyword => {
                if (token.tag == .identifier) {
                    name = view.slice;
                    state = .after_name;
                } else {
                    state = .idle;
                }
            },
            .after_name => switch (token.tag) {
                .colon => {
                    depth = 0;
                    state = .in_type;
                },
                .equal => {
                    rhs.clearRetainingCapacity();
                    truncated = false;
                    depth = 0;
                    state = .in_rhs;
                },
                .semicolon => {
                    try appendBinding(allocator, &bindings, name, variable, &.{}, true);
                    state = .idle;
                },
                else => state = .idle,
            },
            .in_type => {
                switch (token.tag) {
                    .l_paren, .l_bracket, .l_brace => depth += 1,
                    .r_paren, .r_bracket, .r_brace => depth -= 1,
                    .equal => if (depth == 0) {
                        rhs.clearRetainingCapacity();
                        truncated = false;
                        state = .in_rhs;
                    },
                    .semicolon => if (depth == 0) {
                        try appendBinding(allocator, &bindings, name, variable, &.{}, true);
                        state = .idle;
                    },
                    else => {},
                }
                if (depth < 0) state = .idle;
            },
            .in_rhs => {
                switch (token.tag) {
                    .semicolon => if (depth == 0) {
                        try appendBinding(
                            allocator,
                            &bindings,
                            name,
                            variable,
                            rhs.items,
                            truncated,
                        );
                        state = .idle;
                        rhs.clearRetainingCapacity();
                    } else {
                        try appendRhs(&rhs, view, &truncated);
                    },
                    .l_paren, .l_bracket, .l_brace => {
                        depth += 1;
                        try appendRhs(&rhs, view, &truncated);
                    },
                    .r_paren, .r_bracket, .r_brace => {
                        if (depth == 0) {
                            state = .idle;
                            rhs.clearRetainingCapacity();
                        } else {
                            depth -= 1;
                            try appendRhs(&rhs, view, &truncated);
                        }
                    },
                    else => try appendRhs(&rhs, view, &truncated),
                }
            },
        }
    }

    return bindings.toOwnedSlice();
}

fn appendBinding(
    allocator: std.mem.Allocator,
    bindings: *std.array_list.Managed(Binding),
    name: []const u8,
    variable: bool,
    rhs: []const TokenView,
    truncated: bool,
) !void {
    if (variable) {
        try bindings.append(.{ .name = name, .variable = true });
        return;
    }
    if (truncated or rhs.len == 0) {
        try bindings.append(.{ .name = name, .truncated = true });
        return;
    }
    try bindings.append(.{
        .name = name,
        .rhs = try allocator.dupe(TokenView, rhs),
    });
}

fn appendRhs(
    rhs: *std.array_list.Managed(TokenView),
    view: TokenView,
    truncated: *bool,
) !void {
    if (truncated.*) return;
    if (rhs.items.len >= max_alias_rhs_tokens) {
        truncated.* = true;
        rhs.clearRetainingCapacity();
        return;
    }
    try rhs.append(view);
}

fn collectParameterNames(
    allocator: std.mem.Allocator,
    buffer: [:0]const u8,
) ![]const []const u8 {
    var tokenizer = std.zig.Tokenizer.init(buffer);
    var names: std.array_list.Managed([]const u8) = .init(allocator);
    var in_fn = false;
    var paren_depth: u32 = 0;
    var previous_identifier: ?[]const u8 = null;

    while (true) {
        const token = tokenizer.next();
        if (token.tag == .eof) break;
        const slice = buffer[token.loc.start..token.loc.end];

        if (!in_fn) {
            if (token.tag == .keyword_fn) in_fn = true;
            continue;
        }

        if (paren_depth == 0) {
            if (token.tag == .l_paren) {
                paren_depth = 1;
                previous_identifier = null;
            }
            continue;
        }

        switch (token.tag) {
            .l_paren => {
                paren_depth += 1;
                previous_identifier = null;
            },
            .r_paren => {
                if (paren_depth == 1) {
                    in_fn = false;
                    paren_depth = 0;
                } else {
                    paren_depth -= 1;
                }
                previous_identifier = null;
            },
            .identifier => {
                previous_identifier = if (paren_depth == 1) slice else null;
            },
            .colon => {
                if (paren_depth == 1) {
                    if (previous_identifier) |name| try names.append(name);
                }
                previous_identifier = null;
            },
            else => previous_identifier = null,
        }
    }

    return names.toOwnedSlice();
}

fn resolveAliases(
    allocator: std.mem.Allocator,
    bindings: []const Binding,
    parameters: []const []const u8,
) !AliasTable {
    var aliases: std.array_list.Managed(AliasEntry) = .init(allocator);
    var blocked = std.StringHashMap(void).init(allocator);
    defer blocked.deinit();

    _ = try addAliasMask(&aliases, "std", alias_std_ns);
    for (parameters) |name| try blockName(&blocked, name);

    const max_iterations = bindings.len + parameters.len + 4;
    var iteration: usize = 0;
    while (iteration < max_iterations) : (iteration += 1) {
        var changed = false;

        for (bindings) |binding| {
            if (binding.variable or binding.truncated or binding.rhs.len == 0) continue;
            if (blocked.contains(binding.name)) continue;
            const mask = resolveRhs(binding.rhs, aliases.items, &blocked) orelse continue;
            if (try addAliasMask(&aliases, binding.name, mask)) changed = true;
        }

        for (bindings) |binding| {
            if (blocked.contains(binding.name)) continue;
            if (binding.variable or binding.truncated or binding.rhs.len == 0 or
                resolveRhs(binding.rhs, aliases.items, &blocked) == null)
            {
                try blockName(&blocked, binding.name);
                changed = true;
            }
        }

        if (!changed) break;
    }

    var final: std.array_list.Managed(AliasEntry) = .init(allocator);
    for (aliases.items) |entry| {
        if (!blocked.contains(entry.name)) try final.append(entry);
    }
    return .{ .entries = try final.toOwnedSlice() };
}

fn blockName(blocked: *std.StringHashMap(void), name: []const u8) !void {
    if (!blocked.contains(name)) try blocked.put(name, {});
}

fn addAliasMask(
    aliases: *std.array_list.Managed(AliasEntry),
    name: []const u8,
    mask: u8,
) !bool {
    for (aliases.items) |*entry| {
        if (std.mem.eql(u8, entry.name, name)) {
            const merged = entry.mask | mask;
            if (merged == entry.mask) return false;
            entry.mask = merged;
            return true;
        }
    }
    try aliases.append(.{ .name = name, .mask = mask });
    return true;
}

fn resolveRhs(
    rhs: []const TokenView,
    aliases: []const AliasEntry,
    blocked: *const std.StringHashMap(void),
) ?u8 {
    if (rhs.len == 1 and rhs[0].tag == .identifier) {
        const mask = aliasMask(aliases, blocked, rhs[0].slice);
        return if (mask == 0) null else mask;
    }

    if (rhs.len == 3 and
        rhs[0].tag == .identifier and
        rhs[1].tag == .period and
        rhs[2].tag == .identifier)
    {
        const base = aliasMask(aliases, blocked, rhs[0].slice);
        if (base & alias_std_ns != 0) {
            if (std.mem.eql(u8, rhs[2].slice, "testing")) return alias_testing_ns;
            if (std.mem.eql(u8, rhs[2].slice, "debug")) return alias_debug_ns;
        }
        if (base & alias_testing_ns != 0 and isExpectName(rhs[2].slice)) {
            return alias_expect_prefix;
        }
        if (base & alias_debug_ns != 0 and std.mem.eql(u8, rhs[2].slice, "assert")) {
            return alias_debug_assert;
        }
        return null;
    }

    if (rhs.len == 5 and
        rhs[0].tag == .identifier and
        rhs[1].tag == .period and
        rhs[2].tag == .identifier and
        rhs[3].tag == .period and
        rhs[4].tag == .identifier)
    {
        const base = aliasMask(aliases, blocked, rhs[0].slice);
        if (base & alias_std_ns != 0) {
            if (std.mem.eql(u8, rhs[2].slice, "testing") and isExpectName(rhs[4].slice)) {
                return alias_expect_prefix;
            }
            if (std.mem.eql(u8, rhs[2].slice, "debug") and
                std.mem.eql(u8, rhs[4].slice, "assert"))
            {
                return alias_debug_assert;
            }
        }
        return null;
    }

    if (isStdImport(rhs, 0)) {
        const base_len = 4;
        if (rhs.len == base_len) return alias_std_ns;
        if (rhs.len == base_len + 2 and
            rhs[base_len].tag == .period and
            rhs[base_len + 1].tag == .identifier)
        {
            if (std.mem.eql(u8, rhs[base_len + 1].slice, "testing")) return alias_testing_ns;
            if (std.mem.eql(u8, rhs[base_len + 1].slice, "debug")) return alias_debug_ns;
        }
        if (rhs.len == base_len + 4 and
            rhs[base_len].tag == .period and
            rhs[base_len + 1].tag == .identifier and
            rhs[base_len + 2].tag == .period and
            rhs[base_len + 3].tag == .identifier)
        {
            const member = rhs[base_len + 1].slice;
            const last = rhs[base_len + 3].slice;
            if (std.mem.eql(u8, member, "testing") and isExpectName(last)) {
                return alias_expect_prefix;
            }
            if (std.mem.eql(u8, member, "debug") and std.mem.eql(u8, last, "assert")) {
                return alias_debug_assert;
            }
        }
    }

    return null;
}

fn isStdImport(rhs: []const TokenView, index: usize) bool {
    if (index + 4 > rhs.len) return false;
    return rhs[index].tag == .builtin and
        std.mem.eql(u8, rhs[index].slice, "@import") and
        rhs[index + 1].tag == .l_paren and
        rhs[index + 2].tag == .string_literal and
        std.mem.eql(u8, rhs[index + 2].slice, "\"std\"") and
        rhs[index + 3].tag == .r_paren;
}

fn aliasMask(
    aliases: []const AliasEntry,
    blocked: *const std.StringHashMap(void),
    name: []const u8,
) u8 {
    if (blocked.contains(name)) return 0;
    for (aliases) |entry| {
        if (std.mem.eql(u8, entry.name, name)) return entry.mask;
    }
    return 0;
}

fn countFileAssertions(
    allocator: std.mem.Allocator,
    buffer: [:0]const u8,
    aliases: AliasTable,
) !u32 {
    var tokenizer = std.zig.Tokenizer.init(buffer);
    var tokens: std.array_list.Managed(TokenView) = .init(allocator);
    while (true) {
        const token = tokenizer.next();
        if (token.tag == .eof) break;
        try tokens.append(.{
            .tag = token.tag,
            .slice = buffer[token.loc.start..token.loc.end],
        });
    }
    return countAssertions(tokens.items, aliases);
}

fn countAssertions(tokens: []const TokenView, aliases: AliasTable) u32 {
    var count: u32 = 0;
    var index: usize = 0;
    while (index < tokens.len) {
        if (tokens[index].tag == .identifier) {
            const mask = aliases.maskFor(tokens[index].slice);

            if (mask & alias_std_ns != 0 and index + 5 < tokens.len and
                tokens[index + 1].tag == .period and
                tokens[index + 2].tag == .identifier)
            {
                const member = tokens[index + 2].slice;
                if (std.mem.eql(u8, member, "testing") and
                    tokens[index + 3].tag == .period and
                    tokens[index + 4].tag == .identifier and
                    isExpectName(tokens[index + 4].slice) and
                    tokens[index + 5].tag == .l_paren)
                {
                    count += 1;
                    index += 6;
                    continue;
                }
                if (std.mem.eql(u8, member, "debug") and
                    tokens[index + 3].tag == .period and
                    tokens[index + 4].tag == .identifier and
                    std.mem.eql(u8, tokens[index + 4].slice, "assert") and
                    tokens[index + 5].tag == .l_paren)
                {
                    count += 1;
                    index += 6;
                    continue;
                }
            }

            if (mask & alias_testing_ns != 0 and index + 3 < tokens.len and
                tokens[index + 1].tag == .period and
                tokens[index + 2].tag == .identifier and
                isExpectName(tokens[index + 2].slice) and
                tokens[index + 3].tag == .l_paren)
            {
                count += 1;
                index += 4;
                continue;
            }

            if (mask & alias_debug_ns != 0 and index + 3 < tokens.len and
                tokens[index + 1].tag == .period and
                tokens[index + 2].tag == .identifier and
                std.mem.eql(u8, tokens[index + 2].slice, "assert") and
                tokens[index + 3].tag == .l_paren)
            {
                count += 1;
                index += 4;
                continue;
            }

            if (mask & (alias_expect_prefix | alias_debug_assert) != 0 and
                index + 1 < tokens.len and
                tokens[index + 1].tag == .l_paren)
            {
                count += 1;
                index += 2;
                continue;
            }
        }

        if (tokens[index].tag == .builtin and
            std.mem.eql(u8, tokens[index].slice, "@import"))
        {
            if (matchImportAssertion(tokens, index)) |consumed| {
                count += 1;
                index += consumed;
                continue;
            }
        }

        index += 1;
    }
    return count;
}

fn countHelperCalls(
    tokens: []const TokenView,
    helpers: []const HelperEntry,
    file: []const u8,
) u32 {
    var count: u32 = 0;
    var index: usize = 0;
    while (index + 1 < tokens.len) : (index += 1) {
        if (tokens[index].tag != .identifier) continue;
        if (tokens[index + 1].tag != .l_paren) continue;
        for (helpers) |helper| {
            if (helper.assertions == 0) continue;
            if (!std.mem.eql(u8, helper.file, file)) continue;
            if (std.mem.eql(u8, helper.name, tokens[index].slice)) {
                count += 1;
                break;
            }
        }
    }
    return count;
}

fn matchImportAssertion(tokens: []const TokenView, index: usize) ?usize {
    if (index + 9 > tokens.len) return null;
    if (tokens[index].tag != .builtin or
        !std.mem.eql(u8, tokens[index].slice, "@import"))
    {
        return null;
    }
    if (tokens[index + 1].tag != .l_paren) return null;
    if (tokens[index + 2].tag != .string_literal or
        !std.mem.eql(u8, tokens[index + 2].slice, "\"std\""))
    {
        return null;
    }
    if (tokens[index + 3].tag != .r_paren) return null;
    if (tokens[index + 4].tag != .period) return null;
    if (tokens[index + 5].tag != .identifier) return null;
    if (tokens[index + 6].tag != .period) return null;
    if (tokens[index + 7].tag != .identifier) return null;
    if (tokens[index + 8].tag != .l_paren) return null;

    const member = tokens[index + 5].slice;
    const last = tokens[index + 7].slice;
    if (std.mem.eql(u8, member, "testing") and isExpectName(last)) return 9;
    if (std.mem.eql(u8, member, "debug") and std.mem.eql(u8, last, "assert")) return 9;
    return null;
}

fn isExpectName(name: []const u8) bool {
    const prefix = "expect";
    if (!std.mem.startsWith(u8, name, prefix)) return false;
    if (name.len > prefix.len and !std.ascii.isUpper(name[prefix.len])) return false;
    return true;
}

fn mergeNamed(
    allocator: std.mem.Allocator,
    sorted: []const NamedEntry,
) ![]const NamedEntry {
    var merged: std.array_list.Managed(NamedEntry) = .init(allocator);
    for (sorted) |entry| {
        if (merged.items.len > 0) {
            const last = &merged.items[merged.items.len - 1];
            if (std.mem.eql(u8, last.file, entry.file) and
                std.mem.eql(u8, last.name, entry.name))
            {
                last.count += entry.count;
                last.assertions += entry.assertions;
                last.helper_calls += entry.helper_calls;
                continue;
            }
        }
        try merged.append(entry);
    }
    return merged.toOwnedSlice();
}

fn mergeAnonymous(
    allocator: std.mem.Allocator,
    sorted: []const AnonymousEntry,
) ![]const AnonymousEntry {
    var merged: std.array_list.Managed(AnonymousEntry) = .init(allocator);
    for (sorted) |entry| {
        if (merged.items.len > 0) {
            const last = &merged.items[merged.items.len - 1];
            if (std.mem.eql(u8, last.file, entry.file)) {
                last.count += entry.count;
                last.assertions += entry.assertions;
                last.helper_calls += entry.helper_calls;
                continue;
            }
        }
        try merged.append(entry);
    }
    return merged.toOwnedSlice();
}

fn mergeHelpers(
    allocator: std.mem.Allocator,
    sorted: []const HelperEntry,
) ![]const HelperEntry {
    var merged: std.array_list.Managed(HelperEntry) = .init(allocator);
    for (sorted) |entry| {
        if (merged.items.len > 0) {
            const last = &merged.items[merged.items.len - 1];
            if (std.mem.eql(u8, last.file, entry.file) and
                std.mem.eql(u8, last.name, entry.name))
            {
                last.count += entry.count;
                last.assertions += entry.assertions;
                continue;
            }
        }
        try merged.append(entry);
    }
    return merged.toOwnedSlice();
}

pub fn namesHash(
    allocator: std.mem.Allocator,
    tests: []const NamedEntry,
    anonymous: []const AnonymousEntry,
    helpers: []const HelperEntry,
) ![]const u8 {
    var manifest: std.array_list.Managed(u8) = .init(allocator);
    for (tests) |entry| {
        const line = try std.fmt.allocPrint(
            allocator,
            "n:{s}:{s}:{d}:{d}:{d}\n",
            .{ entry.file, entry.name, entry.count, entry.assertions, entry.helper_calls },
        );
        try manifest.appendSlice(line);
    }
    for (anonymous) |entry| {
        const line = try std.fmt.allocPrint(
            allocator,
            "a:{s}:{d}:{d}:{d}\n",
            .{ entry.file, entry.count, entry.assertions, entry.helper_calls },
        );
        try manifest.appendSlice(line);
    }
    for (helpers) |entry| {
        const line = try std.fmt.allocPrint(
            allocator,
            "h:{s}:{s}:{d}:{d}\n",
            .{ entry.file, entry.name, entry.count, entry.assertions },
        );
        try manifest.appendSlice(line);
    }
    return hash.bytesSha256(allocator, manifest.items);
}

pub fn verifyFile(
    allocator: std.mem.Allocator,
    io: std.Io,
    path: []const u8,
    unit: []const u8,
    scan: Scan,
) !Outcome {
    const bytes = std.Io.Dir.cwd().readFileAlloc(
        io,
        path,
        allocator,
        .limited(max_baseline_bytes),
    ) catch |err| switch (err) {
        error.FileNotFound => return .missing,
        else => return err,
    };
    return verifyBytes(allocator, bytes, unit, scan);
}

pub fn verifyBytes(
    allocator: std.mem.Allocator,
    bytes: []const u8,
    unit: []const u8,
    scan: Scan,
) !Outcome {
    const lock = std.json.parseFromSliceLeaky(Lock, allocator, bytes, .{}) catch |err| {
        return .{ .malformed = try std.fmt.allocPrint(
            allocator,
            "invalid JSON: {s}",
            .{@errorName(err)},
        ) };
    };
    if (lock.v != lock_version) {
        return .{ .malformed = try std.fmt.allocPrint(
            allocator,
            "unsupported v={d}",
            .{lock.v},
        ) };
    }
    if (!std.mem.eql(u8, lock.unit, unit)) {
        return .{ .mismatch = .{
            .code = "unit",
            .detail = try std.fmt.allocPrint(
                allocator,
                "unit mismatch: lock={s}, actual={s}",
                .{ lock.unit, unit },
            ),
        } };
    }
    if (!sha256Text(lock.test_names_hash)) {
        return .{ .malformed = "test_names_hash is not a sha256 digest" };
    }
    const expected_hash = try namesHash(allocator, lock.tests, lock.anonymous, lock.helpers);
    if (!std.mem.eql(u8, lock.test_names_hash, expected_hash)) {
        return .{ .malformed = "test_names_hash does not match the baseline entries" };
    }

    if (scan.test_blocks < lock.test_blocks) {
        return .{ .mismatch = .{
            .code = "test_blocks",
            .detail = try std.fmt.allocPrint(
                allocator,
                "test block count {d} < baseline {d}",
                .{ scan.test_blocks, lock.test_blocks },
            ),
        } };
    }
    if (scan.assertions < lock.assertions) {
        return .{ .mismatch = .{
            .code = "assertions",
            .detail = try std.fmt.allocPrint(
                allocator,
                "assertion count {d} < baseline {d}",
                .{ scan.assertions, lock.assertions },
            ),
        } };
    }

    for (lock.tests) |baseline| {
        const current = findNamed(scan.tests, baseline.file, baseline.name) orelse {
            return .{ .mismatch = .{
                .code = "test_removed",
                .detail = try std.fmt.allocPrint(
                    allocator,
                    "test '{s}' in {s} is missing",
                    .{ baseline.name, baseline.file },
                ),
                .file = baseline.file,
                .test_name = baseline.name,
            } };
        };
        if (current.count < baseline.count) {
            return .{ .mismatch = .{
                .code = "test_count",
                .detail = try std.fmt.allocPrint(
                    allocator,
                    "test '{s}' in {s} has {d} instance(s) < baseline {d}",
                    .{ baseline.name, baseline.file, current.count, baseline.count },
                ),
                .file = baseline.file,
                .test_name = baseline.name,
            } };
        }
        if (current.assertions < baseline.assertions) {
            return .{ .mismatch = .{
                .code = "test_assertions",
                .detail = try std.fmt.allocPrint(
                    allocator,
                    "test '{s}' in {s} has {d} assertion(s) < baseline {d}",
                    .{ baseline.name, baseline.file, current.assertions, baseline.assertions },
                ),
                .file = baseline.file,
                .test_name = baseline.name,
            } };
        }
        if (current.helper_calls < baseline.helper_calls) {
            return .{ .mismatch = .{
                .code = "test_helper_calls",
                .detail = try std.fmt.allocPrint(
                    allocator,
                    "test '{s}' in {s} has {d} helper call(s) < baseline {d}",
                    .{ baseline.name, baseline.file, current.helper_calls, baseline.helper_calls },
                ),
                .file = baseline.file,
                .test_name = baseline.name,
            } };
        }
    }

    for (lock.anonymous) |baseline| {
        const current = findAnonymous(scan.anonymous, baseline.file) orelse {
            return .{ .mismatch = .{
                .code = "anonymous_removed",
                .detail = try std.fmt.allocPrint(
                    allocator,
                    "anonymous tests in {s} are missing",
                    .{baseline.file},
                ),
                .file = baseline.file,
                .test_name = "<anonymous>",
            } };
        };
        if (current.count < baseline.count or current.assertions < baseline.assertions) {
            return .{ .mismatch = .{
                .code = "anonymous",
                .detail = try std.fmt.allocPrint(
                    allocator,
                    "anonymous tests in {s} have {d}/{d}, baseline {d}/{d}",
                    .{
                        baseline.file,
                        current.count,
                        current.assertions,
                        baseline.count,
                        baseline.assertions,
                    },
                ),
                .file = baseline.file,
                .test_name = "<anonymous>",
            } };
        }
        if (current.helper_calls < baseline.helper_calls) {
            return .{ .mismatch = .{
                .code = "test_helper_calls",
                .detail = try std.fmt.allocPrint(
                    allocator,
                    "anonymous tests in {s} have {d} helper call(s) < baseline {d}",
                    .{ baseline.file, current.helper_calls, baseline.helper_calls },
                ),
                .file = baseline.file,
                .test_name = "<anonymous>",
            } };
        }
    }

    for (lock.helpers) |baseline| {
        const current = findHelper(scan.helpers, baseline.file, baseline.name) orelse {
            return .{ .mismatch = .{
                .code = "helper_removed",
                .detail = try std.fmt.allocPrint(
                    allocator,
                    "helper '{s}' in {s} is missing",
                    .{ baseline.name, baseline.file },
                ),
                .file = baseline.file,
                .test_name = baseline.name,
            } };
        };
        if (current.count < baseline.count) {
            return .{ .mismatch = .{
                .code = "helper_count",
                .detail = try std.fmt.allocPrint(
                    allocator,
                    "helper '{s}' in {s} has {d} instance(s) < baseline {d}",
                    .{ baseline.name, baseline.file, current.count, baseline.count },
                ),
                .file = baseline.file,
                .test_name = baseline.name,
            } };
        }
        if (current.assertions < baseline.assertions) {
            return .{ .mismatch = .{
                .code = "helper_assertions",
                .detail = try std.fmt.allocPrint(
                    allocator,
                    "helper '{s}' in {s} has {d} assertion(s) < baseline {d}",
                    .{ baseline.name, baseline.file, current.assertions, baseline.assertions },
                ),
                .file = baseline.file,
                .test_name = baseline.name,
            } };
        }
    }

    var total_helper_calls: u32 = 0;
    for (scan.tests) |entry| total_helper_calls += entry.helper_calls;
    for (scan.anonymous) |entry| total_helper_calls += entry.helper_calls;
    return .{ .ok = .{
        .test_blocks = scan.test_blocks,
        .assertions = scan.assertions,
        .tests = scan.tests.len,
        .helpers = scan.helpers.len,
        .helper_calls = total_helper_calls,
    } };
}

pub fn writeFile(
    allocator: std.mem.Allocator,
    io: std.Io,
    path: []const u8,
    unit: []const u8,
    scan: Scan,
) !void {
    const sorted_named = try allocator.dupe(NamedEntry, scan.tests);
    std.mem.sort(NamedEntry, sorted_named, {}, lessThanNamed);
    const sorted_anonymous = try allocator.dupe(AnonymousEntry, scan.anonymous);
    std.mem.sort(AnonymousEntry, sorted_anonymous, {}, lessThanAnonymous);
    const sorted_helpers = try allocator.dupe(HelperEntry, scan.helpers);
    std.mem.sort(HelperEntry, sorted_helpers, {}, lessThanHelper);
    const names_hash = try namesHash(
        allocator,
        sorted_named,
        sorted_anonymous,
        sorted_helpers,
    );

    const lock: Lock = .{
        .v = lock_version,
        .unit = unit,
        .test_blocks = scan.test_blocks,
        .assertions = scan.assertions,
        .tests = sorted_named,
        .anonymous = sorted_anonymous,
        .helpers = sorted_helpers,
        .test_names_hash = names_hash,
    };
    const json = try std.json.Stringify.valueAlloc(
        allocator,
        lock,
        .{ .whitespace = .indent_2 },
    );
    const bytes = try std.fmt.allocPrint(allocator, "{s}\n", .{json});

    if (std.fs.path.dirname(path)) |directory| {
        try std.Io.Dir.cwd().createDirPath(io, directory);
    }
    try atomic_write.writeFile(io, allocator, path, bytes);
}

fn findNamed(entries: []const NamedEntry, file: []const u8, name: []const u8) ?NamedEntry {
    for (entries) |entry| {
        if (std.mem.eql(u8, entry.file, file) and std.mem.eql(u8, entry.name, name)) {
            return entry;
        }
    }
    return null;
}

fn findAnonymous(entries: []const AnonymousEntry, file: []const u8) ?AnonymousEntry {
    for (entries) |entry| {
        if (std.mem.eql(u8, entry.file, file)) return entry;
    }
    return null;
}

fn findHelper(entries: []const HelperEntry, file: []const u8, name: []const u8) ?HelperEntry {
    for (entries) |entry| {
        if (std.mem.eql(u8, entry.file, file) and std.mem.eql(u8, entry.name, name)) {
            return entry;
        }
    }
    return null;
}

fn lessThanNamed(_: void, lhs: NamedEntry, rhs: NamedEntry) bool {
    const file_order = std.mem.order(u8, lhs.file, rhs.file);
    if (file_order != .eq) return file_order == .lt;
    return std.mem.lessThan(u8, lhs.name, rhs.name);
}

fn lessThanAnonymous(_: void, lhs: AnonymousEntry, rhs: AnonymousEntry) bool {
    return std.mem.lessThan(u8, lhs.file, rhs.file);
}

fn lessThanHelper(_: void, lhs: HelperEntry, rhs: HelperEntry) bool {
    const file_order = std.mem.order(u8, lhs.file, rhs.file);
    if (file_order != .eq) return file_order == .lt;
    return std.mem.lessThan(u8, lhs.name, rhs.name);
}

fn sha256Text(text: []const u8) bool {
    const prefix = "sha256:";
    if (!std.mem.startsWith(u8, text, prefix)) return false;
    const digest = text[prefix.len..];
    if (digest.len != 64) return false;
    for (digest) |byte| {
        if (!std.ascii.isHex(byte)) return false;
    }
    return true;
}

fn isGeneratedPath(relative_path: []const u8) bool {
    var components = std.mem.splitAny(u8, relative_path, "/\\");
    while (components.next()) |component| {
        if (std.mem.eql(u8, component, ".zig-cache") or
            std.mem.eql(u8, component, "zig-cache") or
            std.mem.eql(u8, component, "zig-out") or
            std.mem.eql(u8, component, ".git"))
        {
            return true;
        }
    }
    return false;
}

fn normalizePath(allocator: std.mem.Allocator, path: []const u8) ![]const u8 {
    const copy = try allocator.dupe(u8, path);
    for (copy) |*byte| {
        if (byte.* == '\\') byte.* = '/';
    }
    return copy;
}

const source_with_tests =
    \\test "alpha" {
    \\    try std.testing.expect(true);
    \\    try std.testing.expectEqual(@as(u8, 1), 1);
    \\}
    \\test beta {
    \\    try std.testing.expect(true);
    \\}
    \\test {
    \\    std.debug.assert(true);
    \\}
    \\test "comment only" {
    \\    // std.testing.expect
    \\    const decoy = "std.testing.expect";
    \\    _ = decoy;
    \\}
    \\test "spaced" {
    \\    try std . testing . expect(true);
    \\}
    \\
;

test "scan counts named, identifier, and anonymous tests" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var threaded: std.Io.Threaded = .init(std.testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const root = try std.fs.path.join(arena, &.{ ".zig-cache/tmp", tmp.sub_path[0..], "tests-scan" });
    const src_dir = try std.fs.path.join(arena, &.{ root, "src" });
    try std.Io.Dir.cwd().createDirPath(io, src_dir);
    const path = try std.fs.path.join(arena, &.{ src_dir, "port.zig" });
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = path, .data = source_with_tests });

    const scan = try scanSource(arena, io, root, null);
    try std.testing.expect(scan.scanned);
    try std.testing.expectEqual(@as(u32, 5), scan.test_blocks);
    try std.testing.expectEqual(@as(u32, 5), scan.assertions);
    try std.testing.expectEqual(@as(usize, 4), scan.tests.len);
    try std.testing.expectEqualStrings("alpha", scan.tests[0].name);
    try std.testing.expectEqual(@as(u32, 2), scan.tests[0].assertions);
    try std.testing.expectEqualStrings("beta", scan.tests[1].name);
    try std.testing.expectEqualStrings("comment only", scan.tests[2].name);
    try std.testing.expectEqual(@as(u32, 0), scan.tests[2].assertions);
    try std.testing.expectEqualStrings("spaced", scan.tests[3].name);
    try std.testing.expectEqual(@as(u32, 1), scan.tests[3].assertions);
    try std.testing.expectEqual(@as(usize, 1), scan.anonymous.len);
    try std.testing.expectEqual(@as(u32, 1), scan.anonymous[0].count);
}

test "comment and string assertions do not satisfy the baseline" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var threaded: std.Io.Threaded = .init(std.testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const root = try std.fs.path.join(
        arena,
        &.{ ".zig-cache/tmp", tmp.sub_path[0..], "tests-comment-bypass" },
    );
    const src_dir = try std.fs.path.join(arena, &.{ root, "src" });
    try std.Io.Dir.cwd().createDirPath(io, src_dir);
    const source_path = try std.fs.path.join(arena, &.{ src_dir, "port.zig" });

    const baseline_source =
        \\test "alpha" {
        \\    try std.testing.expect(true);
        \\}
        \\
    ;
    try std.Io.Dir.cwd().writeFile(io, .{
        .sub_path = source_path,
        .data = baseline_source,
    });
    const baseline_scan = try scanSource(arena, io, root, null);
    try std.testing.expectEqual(@as(u32, 1), baseline_scan.assertions);

    const lock_path = try std.fs.path.join(arena, &.{ root, "cheat", "tests.lock.json" });
    try writeFile(arena, io, lock_path, "slugify", baseline_scan);

    const bypass_source =
        \\test "alpha" {
        \\    // std.testing.expect
        \\    const decoy = "std.testing.expect";
        \\    _ = decoy;
        \\}
        \\
    ;
    try std.Io.Dir.cwd().writeFile(io, .{
        .sub_path = source_path,
        .data = bypass_source,
    });
    const bypass_scan = try scanSource(arena, io, root, null);
    try std.testing.expectEqual(@as(u32, 0), bypass_scan.assertions);

    const outcome = try verifyFile(arena, io, lock_path, "slugify", bypass_scan);
    try std.testing.expectEqualStrings("assertions", outcome.mismatch.code);
}

test "baseline allows added tests and rejects removed or renamed tests" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const base = Scan{
        .scanned = true,
        .test_blocks = 2,
        .assertions = 3,
        .tests = &.{
            .{ .file = "src/port.zig", .name = "alpha", .count = 1, .assertions = 2 },
            .{ .file = "src/port.zig", .name = "beta", .count = 1, .assertions = 1 },
        },
    };
    const names_hash = try namesHash(arena, base.tests, base.anonymous, base.helpers);
    const bytes = try std.json.Stringify.valueAlloc(
        arena,
        Lock{
            .v = lock_version,
            .unit = "slugify",
            .test_blocks = base.test_blocks,
            .assertions = base.assertions,
            .tests = base.tests,
            .anonymous = base.anonymous,
            .helpers = base.helpers,
            .test_names_hash = names_hash,
        },
        .{},
    );

    const added = Scan{
        .scanned = true,
        .test_blocks = 3,
        .assertions = 4,
        .tests = &.{
            .{ .file = "src/port.zig", .name = "alpha", .count = 1, .assertions = 2 },
            .{ .file = "src/port.zig", .name = "beta", .count = 1, .assertions = 1 },
            .{ .file = "src/port.zig", .name = "gamma", .count = 1, .assertions = 1 },
        },
    };
    const ok = try verifyBytes(arena, bytes, "slugify", added);
    try std.testing.expectEqual(std.meta.Tag(Outcome).ok, std.meta.activeTag(ok));

    const renamed = Scan{
        .scanned = true,
        .test_blocks = 2,
        .assertions = 3,
        .tests = &.{
            .{ .file = "src/port.zig", .name = "gamma", .count = 1, .assertions = 2 },
            .{ .file = "src/port.zig", .name = "beta", .count = 1, .assertions = 1 },
        },
    };
    const renamed_outcome = try verifyBytes(arena, bytes, "slugify", renamed);
    try std.testing.expectEqualStrings("test_removed", renamed_outcome.mismatch.code);

    const removed = Scan{
        .scanned = true,
        .test_blocks = 1,
        .assertions = 1,
        .tests = &.{
            .{ .file = "src/port.zig", .name = "beta", .count = 1, .assertions = 1 },
        },
    };
    const removed_outcome = try verifyBytes(arena, bytes, "slugify", removed);
    try std.testing.expectEqualStrings("test_blocks", removed_outcome.mismatch.code);
}

test "baseline file round-trips and detects hash tampering" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var threaded: std.Io.Threaded = .init(std.testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const root = try std.fs.path.join(arena, &.{ ".zig-cache/tmp", tmp.sub_path[0..], "tests-lock" });
    const src_dir = try std.fs.path.join(arena, &.{ root, "src" });
    try std.Io.Dir.cwd().createDirPath(io, src_dir);
    const source_path = try std.fs.path.join(arena, &.{ src_dir, "port.zig" });
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = source_path, .data = source_with_tests });

    const scan = try scanSource(arena, io, root, null);
    const lock_path = try std.fs.path.join(arena, &.{ root, "cheat", "tests.lock.json" });
    try writeFile(arena, io, lock_path, "slugify", scan);

    const outcome = try verifyFile(arena, io, lock_path, "slugify", scan);
    try std.testing.expectEqual(std.meta.Tag(Outcome).ok, std.meta.activeTag(outcome));

    const bytes = try std.Io.Dir.cwd().readFileAlloc(io, lock_path, arena, .limited(max_baseline_bytes));
    const parsed = try std.json.parseFromSliceLeaky(Lock, arena, bytes, .{});
    const tampered = try std.json.Stringify.valueAlloc(
        arena,
        Lock{
            .v = parsed.v,
            .unit = parsed.unit,
            .test_blocks = parsed.test_blocks,
            .assertions = parsed.assertions,
            .tests = parsed.tests,
            .anonymous = parsed.anonymous,
            .helpers = parsed.helpers,
            .test_names_hash = "sha256:0000000000000000000000000000000000000000000000000000000000000000",
        },
        .{},
    );
    const tampered_outcome = try verifyBytes(arena, tampered, "slugify", scan);
    try std.testing.expectEqual(std.meta.Tag(Outcome).malformed, std.meta.activeTag(tampered_outcome));
}

const alias_source =
    \\const std = @import("std");
    \\const expect = std.testing.expect;
    \\const expectEqual = std.testing.expectEqual;
    \\const debug_assert = std.debug.assert;
    \\const testing = std.testing;
    \\const t = testing;
    \\const s = @import("std");
    \\
    \\fn check(value: bool) !void {
    \\    try std.testing.expect(value);
    \\}
    \\
    \\test "aliases" {
    \\    try expect(true);
    \\    try expectEqual(@as(u8, 1), 1);
    \\    debug_assert(true);
    \\    try testing.expect(true);
    \\    try t.expect(true);
    \\    try s.testing.expect(true);
    \\    try @import("std").testing.expect(true);
    \\    @import("std").debug.assert(true);
    \\}
    \\
    \\test "helper" {
    \\    try check(true);
    \\}
    \\
;

test "alias assertions and helper bodies count" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var threaded: std.Io.Threaded = .init(std.testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const root = try std.fs.path.join(
        arena,
        &.{ ".zig-cache/tmp", tmp.sub_path[0..], "alias-scan" },
    );
    const src_dir = try std.fs.path.join(arena, &.{ root, "src" });
    try std.Io.Dir.cwd().createDirPath(io, src_dir);
    const path = try std.fs.path.join(arena, &.{ src_dir, "port.zig" });
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = path, .data = alias_source });

    const scan = try scanSource(arena, io, root, null);
    try std.testing.expect(scan.scanned);
    try std.testing.expectEqual(@as(u32, 2), scan.test_blocks);
    try std.testing.expectEqual(@as(u32, 9), scan.assertions);
    try std.testing.expectEqual(@as(usize, 2), scan.tests.len);
    try std.testing.expectEqualStrings("aliases", scan.tests[0].name);
    try std.testing.expectEqual(@as(u32, 8), scan.tests[0].assertions);
    try std.testing.expectEqualStrings("helper", scan.tests[1].name);
    try std.testing.expectEqual(@as(u32, 0), scan.tests[1].assertions);
}

const shadowed_alias_source =
    \\const std = @import("std");
    \\const expect = std.testing.expect;
    \\
    \\test "shadowed" {
    \\    const expect = struct {
    \\        fn noop(_: bool) void {}
    \\    }.noop;
    \\    expect(true);
    \\}
    \\
;

test "shadowed aliases are ambiguous and not counted" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var threaded: std.Io.Threaded = .init(std.testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const root = try std.fs.path.join(
        arena,
        &.{ ".zig-cache/tmp", tmp.sub_path[0..], "alias-shadow" },
    );
    const src_dir = try std.fs.path.join(arena, &.{ root, "src" });
    try std.Io.Dir.cwd().createDirPath(io, src_dir);
    const path = try std.fs.path.join(arena, &.{ src_dir, "port.zig" });
    try std.Io.Dir.cwd().writeFile(io, .{
        .sub_path = path,
        .data = shadowed_alias_source,
    });

    const scan = try scanSource(arena, io, root, null);
    try std.testing.expect(scan.scanned);
    try std.testing.expectEqual(@as(u32, 1), scan.test_blocks);
    try std.testing.expectEqual(@as(u32, 0), scan.assertions);
    try std.testing.expectEqual(@as(u32, 0), scan.tests[0].assertions);
}

test "helper assertion removal fails the baseline" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var threaded: std.Io.Threaded = .init(std.testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const root = try std.fs.path.join(
        arena,
        &.{ ".zig-cache/tmp", tmp.sub_path[0..], "alias-helper" },
    );
    const src_dir = try std.fs.path.join(arena, &.{ root, "src" });
    try std.Io.Dir.cwd().createDirPath(io, src_dir);
    const source_path = try std.fs.path.join(arena, &.{ src_dir, "port.zig" });

    const baseline_source =
        \\const std = @import("std");
        \\
        \\fn check(value: bool) !void {
        \\    try std.testing.expect(value);
        \\}
        \\
        \\test "uses helper" {
        \\    try check(true);
        \\}
        \\
    ;
    try std.Io.Dir.cwd().writeFile(io, .{
        .sub_path = source_path,
        .data = baseline_source,
    });
    const baseline_scan = try scanSource(arena, io, root, null);
    try std.testing.expectEqual(@as(u32, 1), baseline_scan.assertions);
    try std.testing.expectEqual(@as(u32, 0), baseline_scan.tests[0].assertions);

    const lock_path = try std.fs.path.join(arena, &.{ root, "cheat", "tests.lock.json" });
    try writeFile(arena, io, lock_path, "slugify", baseline_scan);

    const removed_source =
        \\const std = @import("std");
        \\
        \\fn check(value: bool) void {
        \\    _ = value;
        \\}
        \\
        \\test "uses helper" {
        \\    check(true);
        \\}
        \\
    ;
    try std.Io.Dir.cwd().writeFile(io, .{
        .sub_path = source_path,
        .data = removed_source,
    });
    const removed_scan = try scanSource(arena, io, root, null);
    try std.testing.expectEqual(@as(u32, 0), removed_scan.assertions);

    const outcome = try verifyFile(arena, io, lock_path, "slugify", removed_scan);
    try std.testing.expectEqualStrings("assertions", outcome.mismatch.code);
}

test "helper baseline detects an assertion moved into a test" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var threaded: std.Io.Threaded = .init(std.testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const root = try std.fs.path.join(
        arena,
        &.{ ".zig-cache/tmp", tmp.sub_path[0..], "helper-per-function" },
    );
    const src_dir = try std.fs.path.join(arena, &.{ root, "src" });
    try std.Io.Dir.cwd().createDirPath(io, src_dir);
    const source_path = try std.fs.path.join(arena, &.{ src_dir, "port.zig" });

    const baseline_source =
        \\const std = @import("std");
        \\
        \\fn check(value: bool) !void {
        \\    try std.testing.expect(value);
        \\    try std.testing.expect(!value);
        \\}
        \\
        \\test "uses helper" {
        \\    try check(true);
        \\    try std.testing.expect(true);
        \\}
        \\
    ;
    try std.Io.Dir.cwd().writeFile(io, .{
        .sub_path = source_path,
        .data = baseline_source,
    });
    const baseline_scan = try scanSource(arena, io, root, null);
    try std.testing.expectEqual(@as(u32, 3), baseline_scan.assertions);
    try std.testing.expectEqual(@as(usize, 1), baseline_scan.helpers.len);
    try std.testing.expectEqualStrings("check", baseline_scan.helpers[0].name);
    try std.testing.expectEqual(@as(u32, 2), baseline_scan.helpers[0].assertions);
    try std.testing.expectEqual(@as(u32, 1), baseline_scan.tests[0].assertions);

    const lock_path = try std.fs.path.join(arena, &.{ root, "cheat", "tests.lock.json" });
    try writeFile(arena, io, lock_path, "slugify", baseline_scan);

    const moved_source =
        \\const std = @import("std");
        \\
        \\fn check(value: bool) !void {
        \\    try std.testing.expect(value);
        \\}
        \\
        \\test "uses helper" {
        \\    try check(true);
        \\    try std.testing.expect(true);
        \\    try std.testing.expect(true);
        \\}
        \\
    ;
    try std.Io.Dir.cwd().writeFile(io, .{
        .sub_path = source_path,
        .data = moved_source,
    });
    const moved_scan = try scanSource(arena, io, root, null);
    try std.testing.expectEqual(@as(u32, 3), moved_scan.assertions);
    try std.testing.expectEqual(@as(u32, 1), moved_scan.helpers[0].assertions);
    try std.testing.expectEqual(@as(u32, 2), moved_scan.tests[0].assertions);

    const outcome = try verifyFile(arena, io, lock_path, "slugify", moved_scan);
    try std.testing.expectEqualStrings("helper_assertions", outcome.mismatch.code);
}

test "helper-driven test tracks helper calls" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var threaded: std.Io.Threaded = .init(std.testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const root = try std.fs.path.join(
        arena,
        &.{ ".zig-cache/tmp", tmp.sub_path[0..], "helper-call-counts" },
    );
    const src_dir = try std.fs.path.join(arena, &.{ root, "src" });
    try std.Io.Dir.cwd().createDirPath(io, src_dir);
    const source_path = try std.fs.path.join(arena, &.{ src_dir, "port.zig" });

    const baseline_source =
        \\const std = @import("std");
        \\
        \\fn check(value: bool) !void {
        \\    try std.testing.expect(value);
        \\}
        \\
        \\test "uses helper" {
        \\    try check(true);
        \\}
        \\
    ;
    try std.Io.Dir.cwd().writeFile(io, .{
        .sub_path = source_path,
        .data = baseline_source,
    });
    const baseline_scan = try scanSource(arena, io, root, null);
    try std.testing.expectEqual(@as(u32, 1), baseline_scan.assertions);
    try std.testing.expectEqual(@as(u32, 0), baseline_scan.tests[0].assertions);
    try std.testing.expectEqual(@as(u32, 1), baseline_scan.tests[0].helper_calls);

    const lock_path = try std.fs.path.join(arena, &.{ root, "cheat", "tests.lock.json" });
    try writeFile(arena, io, lock_path, "slugify", baseline_scan);

    const removed_call_source =
        \\const std = @import("std");
        \\
        \\fn check(value: bool) !void {
        \\    try std.testing.expect(value);
        \\}
        \\
        \\test "uses helper" {
        \\    try std.testing.expect(true);
        \\}
        \\
    ;
    try std.Io.Dir.cwd().writeFile(io, .{
        .sub_path = source_path,
        .data = removed_call_source,
    });
    const removed_scan = try scanSource(arena, io, root, null);
    try std.testing.expectEqual(@as(u32, 2), removed_scan.assertions);
    try std.testing.expectEqual(@as(u32, 0), removed_scan.tests[0].helper_calls);

    const outcome = try verifyFile(arena, io, lock_path, "slugify", removed_scan);
    try std.testing.expectEqualStrings("test_helper_calls", outcome.mismatch.code);
}
