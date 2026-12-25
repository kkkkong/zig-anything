//! Supervised one-shot command execution for gate build/test checks.
//!
//! Unlike `std.process.run`, this captures a process-tree kill handle before
//! the child can spawn descendants, enforces one wall-clock deadline across
//! both pipes, and returns partial output when the deadline fires.

const std = @import("std");
const builtin = @import("builtin");
const process_tree = @import("process_tree.zig");

const Io = std.Io;
const Child = std.process.Child;

const is_windows = builtin.os.tag == .windows;

pub const default_output_limit: usize = 1024 * 1024;

pub const Options = struct {
    argv: []const []const u8,
    cwd: []const u8 = ".",
    /// Hard wall-clock deadline for the whole command, including startup.
    timeout_ms: u64,
    stdout_limit: usize = default_output_limit,
    stderr_limit: usize = default_output_limit,
    reserve_amount: usize = 4096,
};

pub const Result = struct {
    stdout: []u8,
    stderr: []u8,
    term: Child.Term,
    /// True when the supervisor killed the process tree at the deadline.
    timed_out: bool,

    pub fn success(self: Result) bool {
        return !self.timed_out and self.term.success();
    }

    /// Chooses the most useful stream for an error report. Zig build failures
    /// normally use stderr, but a failing build step may write to stdout.
    pub fn output(self: Result) []const u8 {
        return if (self.stderr.len > 0) self.stderr else self.stdout;
    }

    pub fn deinit(self: *Result, gpa: std.mem.Allocator) void {
        gpa.free(self.stdout);
        gpa.free(self.stderr);
        self.stdout = &.{};
        self.stderr = &.{};
    }
};

pub const RunError = error{
    EmptyArgv,
    StreamTooLong,
    JobObjectUnavailable,
    ResumeFailed,
} || std.mem.Allocator.Error ||
    std.process.SpawnError ||
    std.Thread.SpawnError ||
    Child.WaitError ||
    Io.Batch.AwaitConcurrentError ||
    Io.File.MultiReader.UnendingError;

/// Runs `options.argv` in `options.cwd`, capturing bounded stdout/stderr. On
/// timeout the process tree is killed and the partial output is returned with
/// `timed_out = true`.
pub fn run(gpa: std.mem.Allocator, io: Io, options: Options) RunError!Result {
    if (options.argv.len == 0) return error.EmptyArgv;

    var job: ?process_tree.Job = process_tree.Job.create();
    if (is_windows and job == null) return error.JobObjectUnavailable;
    errdefer if (job) |j| j.close();

    var child = try std.process.spawn(io, .{
        .argv = options.argv,
        .cwd = .{ .path = options.cwd },
        // A new process group lets POSIX kill the whole tree. On Windows the
        // child starts suspended so it cannot outrun its Job Object.
        .pgid = if (!is_windows) 0 else null,
        .start_suspended = is_windows,
        .stdin = .ignore,
        .stdout = .pipe,
        .stderr = .pipe,
        .create_no_window = true,
    });
    defer child.kill(io);

    if (job) |j| {
        if (is_windows and !j.assign(child.id.?)) return error.JobObjectUnavailable;
    }

    const snapshot = try process_tree.Snapshot.create(job, &child);
    job = null; // ownership moved to `snapshot`
    defer snapshot.close();

    if (is_windows) {
        if (std.os.windows.ntdll.NtResumeThread(child.thread_handle, null) != .SUCCESS) {
            return error.ResumeFailed;
        }
    }

    // The watchdog guarantees the tree is killed at the deadline even when the
    // child closes both stdio pipes and then hangs inside `Child.wait()`.
    var watchdog: process_tree.Watchdog = .{ .io = io, .snapshot = snapshot };
    try watchdog.start();
    defer watchdog.stop();

    var multi_reader_buffer: Io.File.MultiReader.Buffer(2) = undefined;
    var multi_reader: Io.File.MultiReader = undefined;
    multi_reader.init(gpa, io, multi_reader_buffer.toStreams(), &.{ child.stdout.?, child.stderr.? });
    var multi_reader_deinited = false;
    defer if (!multi_reader_deinited) multi_reader.deinit();

    const stdout_reader = multi_reader.reader(0);
    const stderr_reader = multi_reader.reader(1);

    watchdog.begin(options.timeout_ms);

    const bounded_ms: i64 = @intCast(@min(options.timeout_ms, @as(u64, std.math.maxInt(i64))));
    const deadline = Io.Timestamp.now(io, .awake)
        .addDuration(Io.Duration.fromMilliseconds(bounded_ms));

    var timed_out = false;
    fill_loop: while (true) {
        const remaining = Io.Timestamp.now(io, .awake).durationTo(deadline);
        if (remaining.nanoseconds <= 0) {
            timed_out = true;
            break :fill_loop;
        }

        multi_reader.fill(options.reserve_amount, .{
            .duration = .{ .raw = remaining, .clock = .awake },
        }) catch |err| switch (err) {
            error.EndOfStream => break :fill_loop,
            error.Timeout => {
                timed_out = true;
                break :fill_loop;
            },
            error.Canceled, error.ConcurrencyUnavailable => {
                // Terminate before deinit: cancelling a pending pipe read can
                // wait for I/O that only completes when the child dies.
                snapshot.terminate();
                multi_reader.deinit();
                multi_reader_deinited = true;
                _ = child.wait(io) catch {};
                return switch (err) {
                    error.Canceled => error.Canceled,
                    error.ConcurrencyUnavailable => error.ConcurrencyUnavailable,
                    else => unreachable,
                };
            },
        };

        if (stdout_reader.buffered().len > options.stdout_limit or
            stderr_reader.buffered().len > options.stderr_limit)
        {
            snapshot.terminate();
            multi_reader.deinit();
            multi_reader_deinited = true;
            _ = child.wait(io) catch {};
            return error.StreamTooLong;
        }
    }

    if (!timed_out) {
        multi_reader.checkAnyError() catch |err| {
            snapshot.terminate();
            multi_reader.deinit();
            multi_reader_deinited = true;
            _ = child.wait(io) catch {};
            return err;
        };
    }

    var captured_stdout: ?[]u8 = null;
    errdefer if (captured_stdout) |bytes| gpa.free(bytes);
    var captured_stderr: ?[]u8 = null;
    errdefer if (captured_stderr) |bytes| gpa.free(bytes);

    if (timed_out) {
        // Pending reads still reference the pipes. Take ownership of whatever
        // already arrived, kill the tree so those reads can complete, then
        // cancel the batch before `Child.wait()` closes the parent handles.
        captured_stdout = try multi_reader.toOwnedSlice(0);
        captured_stderr = try multi_reader.toOwnedSlice(1);
        snapshot.terminate();
        multi_reader.deinit();
        multi_reader_deinited = true;
    }

    const term = child.wait(io) catch |err| {
        snapshot.terminate();
        return err;
    };
    const watchdog_fired = watchdog.end();
    timed_out = timed_out or watchdog_fired;

    if (captured_stdout == null) {
        captured_stdout = try multi_reader.toOwnedSlice(0);
        captured_stderr = try multi_reader.toOwnedSlice(1);
        if (watchdog_fired) {
            // Reached EOF before the hang, so there are no pending reads.
            multi_reader.deinit();
            multi_reader_deinited = true;
        }
    }

    return .{
        .stdout = captured_stdout.?,
        .stderr = captured_stderr.?,
        .term = term,
        .timed_out = timed_out,
    };
}

test "supervised command times out even when the child produces no output" {
    var threaded: std.Io.Threaded = .init(std.testing.allocator, .{});
    defer threaded.deinit();

    const argv: []const []const u8 = if (is_windows)
        // `cmd` + redirected `ping` is a native, silent, long-running child.
        // The absolute path avoids relying on the test Io's inherited PATH.
        &.{ "cmd", "/c", "C:\\Windows\\System32\\ping.exe -n 60 127.0.0.1 >nul" }
    else
        &.{ "/bin/sh", "-c", "sleep 60" };

    var result = try run(std.testing.allocator, threaded.io(), .{
        .argv = argv,
        .timeout_ms = 1_000,
    });
    defer result.deinit(std.testing.allocator);

    if (!result.timed_out) {
        std.debug.print(
            "unexpected early exit: term={any} stdout='{s}' stderr='{s}'\n",
            .{ result.term, result.stdout, result.stderr },
        );
    }
    try std.testing.expect(result.timed_out);
    try std.testing.expect(!result.success());
}

test "supervised command times out when stdio closes before the child exits" {
    var threaded: std.Io.Threaded = .init(std.testing.allocator, .{});
    defer threaded.deinit();

    const argv: []const []const u8 = if (is_windows)
        // Redirect both pipes to NUL: the parent sees EOF while `cmd` waits.
        &.{ "cmd", "/c", "C:\\Windows\\System32\\ping.exe -n 60 127.0.0.1 >nul 2>nul" }
    else
        &.{ "/bin/sh", "-c", "sleep 60 >/dev/null 2>&1" };

    var result = try run(std.testing.allocator, threaded.io(), .{
        .argv = argv,
        .timeout_ms = 1_000,
    });
    defer result.deinit(std.testing.allocator);

    try std.testing.expect(result.timed_out);
    try std.testing.expect(!result.success());
}

test "supervised command kills a hanging child at the deadline" {
    var threaded: std.Io.Threaded = .init(std.testing.allocator, .{});
    defer threaded.deinit();

    const argv: []const []const u8 = if (is_windows)
        // `ping` is a native, long-running child with continuous stdout, so
        // the deadline must hold across reads rather than only idle periods.
        &.{ "ping", "-n", "60", "127.0.0.1" }
    else
        &.{ "/bin/sh", "-c", "sleep 60" };

    const started = Io.Timestamp.now(threaded.io(), .awake);
    var result = try run(std.testing.allocator, threaded.io(), .{
        .argv = argv,
        .timeout_ms = 500,
    });
    defer result.deinit(std.testing.allocator);

    const elapsed = started.durationTo(Io.Timestamp.now(threaded.io(), .awake));
    try std.testing.expect(result.timed_out);
    try std.testing.expect(!result.success());
    try std.testing.expect(elapsed.nanoseconds < 15 * std.time.ns_per_s);
}
