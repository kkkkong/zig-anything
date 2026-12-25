//! Public surface for the reusable zig-anything process runner.
//!
//! Fixture CLIs and the MCP server import this aggregate instead of reaching
//! into individual files. The modules contain no fixture-specific defaults,
//! interpreter commands, or unit names.

pub const runner = @import("runner.zig");
pub const command = @import("command.zig");
pub const process_tree = @import("process_tree.zig");
pub const canonical = @import("canonical.zig");
pub const diff = @import("diff.zig");
pub const bench = @import("bench.zig");
pub const record = @import("record.zig");
pub const case_identity = @import("case_identity.zig");
pub const hash = @import("hash.zig");

pub const Driver = runner.Driver;
pub const StderrSink = runner.StderrSink;
pub const Config = runner.Config;
pub const RequestError = runner.RequestError;

test {
    _ = runner;
    _ = command;
    _ = process_tree;
    _ = canonical;
    _ = diff;
    _ = bench;
    _ = record;
    _ = case_identity;
    _ = hash;
}
