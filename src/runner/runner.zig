//! Supervised JSONL child-process runner.
//!
//! Safety properties:
//!   - stderr is drained continuously by its own thread, with a bounded tail;
//!   - every request has a deadline enforced by a watchdog thread;
//!   - timed-out children are killed as a process tree (POSIX process group or
//!     Windows Job Object), never with a bare single-process terminate;
//!   - stdout is read one line at a time; requests are never pipelined.

const std = @import("std");
const builtin = @import("builtin");
const windows = std.os.windows;

const process_tree = @import("process_tree.zig");

const Io = std.Io;
const File = Io.File;
const Child = std.process.Child;

const is_windows = builtin.os.tag == .windows;
const Job = process_tree.Job;
const Snapshot = process_tree.Snapshot;

pub const stderr_tail_limit: usize = 64 * 1024;
pub const default_stdin_buffer: usize = 64 * 1024;
pub const default_stdout_buffer: usize = 1024 * 1024;
pub const shutdown_grace_ms: u64 = 5_000;

pub const Config = struct {
    argv: []const []const u8,
    /// Per-request deadline. The clock starts before the request is written and
    /// stops after the matching response line has been read.
    timeout_ms: u64 = 30_000,
};

pub const RequestError = error{
    WriteFailed,
    ReadFailed,
    ResponseTooLong,
    Timeout,
    EndOfStream,
} || std.mem.Allocator.Error;

pub const Driver = struct {
    gpa: std.mem.Allocator,
    io: Io,
    child: Child,
    term: ?Child.Term,
    exited: bool,
    timeout_ms: u64,

    stdin_buffer: []u8,
    stdout_buffer: []u8,
    stdin_writer: File.Writer,
    stdout_reader: File.Reader,

    stderr_sink: *StderrSink,
    stderr_thread: std.Thread,
    stderr_joined: bool,

    snapshot: Snapshot,
    watchdog: Watchdog,

    /// Spawns a child and starts the stderr drain and watchdog threads.
    pub fn create(
        gpa: std.mem.Allocator,
        io: Io,
        config: Config,
    ) !*Driver {
        if (config.argv.len == 0) return error.EmptyArgv;

        const self = try gpa.create(Driver);
        errdefer gpa.destroy(self);

        var job: ?Job = Job.create();
        if (is_windows and job == null) return error.JobObjectUnavailable;
        errdefer if (job) |j| j.close();

        var child = try std.process.spawn(io, .{
            .argv = config.argv,
            // A new process group lets POSIX kill the whole tree. On Windows the
            // child starts suspended so it cannot outrun its Job Object.
            .pgid = if (!is_windows) 0 else null,
            .start_suspended = is_windows,
            .stdin = .pipe,
            .stdout = .pipe,
            .stderr = .pipe,
            .create_no_window = true,
        });

        errdefer child.kill(io);

        if (job) |j| {
            if (is_windows) {
                if (!j.assign(child.id.?)) {
                    // Never continue without a Job Object: a direct-process
                    // terminate cannot guarantee process-tree cleanup.
                    return error.JobObjectUnavailable;
                }
            }
        }

        // Capture the kill target while the child is still suspended: the
        // watchdog must never read `Child`, because `Child.wait()` mutates it.
        const snapshot = try Snapshot.create(job, &child);
        job = null; // ownership moved to `snapshot`
        errdefer snapshot.close();

        if (is_windows) {
            if (windows.ntdll.NtResumeThread(child.thread_handle, null) != .SUCCESS) {
                return error.ResumeFailed;
            }
        }

        const stdin_buffer = try gpa.alloc(u8, default_stdin_buffer);
        errdefer gpa.free(stdin_buffer);

        const stdout_buffer = try gpa.alloc(u8, default_stdout_buffer);
        errdefer gpa.free(stdout_buffer);

        const sink = try gpa.create(StderrSink);
        errdefer gpa.destroy(sink);
        sink.* = .{
            .io = io,
            .file = child.stderr.?,
            .mutex = .init,
            .tail_len = 0,
            .total = 0,
            .tail_buf = undefined,
        };

        const stderr_thread = try std.Thread.spawn(.{}, StderrSink.run, .{sink});
        errdefer {
            // Make the drain thread observe EOF before its sink is destroyed.
            child.kill(io);
            stderr_thread.join();
        }

        self.* = .{
            .gpa = gpa,
            .io = io,
            .child = child,
            .term = null,
            .exited = false,
            .timeout_ms = config.timeout_ms,
            .stdin_buffer = stdin_buffer,
            .stdout_buffer = stdout_buffer,
            .stdin_writer = child.stdin.?.writerStreaming(io, stdin_buffer),
            .stdout_reader = child.stdout.?.readerStreaming(io, stdout_buffer),
            .stderr_sink = sink,
            .stderr_thread = stderr_thread,
            .stderr_joined = false,
            .snapshot = snapshot,
            .watchdog = .{
                .io = io,
                .snapshot = snapshot,
            },
        };

        try self.watchdog.start();
        return self;
    }

    /// Sends exactly one request line and reads exactly one response line.
    /// The returned bytes are a caller-owned copy with a trailing `\r`
    /// stripped; parsing happens outside this function.
    pub fn request(
        self: *Driver,
        allocator: std.mem.Allocator,
        line: []const u8,
    ) RequestError![]u8 {
        self.watchdog.begin(self.timeout_ms);
        var armed = true;
        defer {
            if (armed) _ = self.watchdog.end();
        }

        self.stdin_writer.interface.writeAll(line) catch {
            const fired = self.watchdog.end();
            armed = false;
            if (fired) return error.Timeout;
            return error.WriteFailed;
        };
        self.stdin_writer.interface.writeByte('\n') catch {
            const fired = self.watchdog.end();
            armed = false;
            if (fired) return error.Timeout;
            return error.WriteFailed;
        };
        self.stdin_writer.flush() catch {
            const fired = self.watchdog.end();
            armed = false;
            if (fired) return error.Timeout;
            return error.WriteFailed;
        };

        const maybe_line = self.stdout_reader.interface.takeDelimiter('\n') catch |err| switch (err) {
            error.StreamTooLong => {
                const fired = self.watchdog.end();
                armed = false;
                if (fired) return error.Timeout;
                return error.ResponseTooLong;
            },
            error.ReadFailed => {
                const fired = self.watchdog.end();
                armed = false;
                if (fired) return error.Timeout;
                return error.ReadFailed;
            },
        };

        const fired = self.watchdog.end();
        armed = false;
        if (fired) return error.Timeout;

        const raw = maybe_line orelse return error.EndOfStream;
        const trimmed = std.mem.trimEnd(u8, raw, "\r");
        return try allocator.dupe(u8, trimmed);
    }

    /// Flushes and closes stdin, then waits for stderr EOF and child exit.
    /// Keeps a shutdown watchdog armed so a driver that ignores EOF cannot hang
    /// the harness forever.
    pub fn waitForExit(self: *Driver) void {
        if (self.exited) return;

        self.watchdog.begin(shutdown_grace_ms);
        self.stdin_writer.interface.flush() catch {};
        if (self.child.stdin) |stdin_file| {
            stdin_file.close(self.io);
            self.child.stdin = null;
        }

        if (!self.stderr_joined) {
            self.stderr_thread.join();
            self.stderr_joined = true;
        }

        if (self.child.stderr) |stderr_file| {
            // The drain thread has finished, so the parent-side read handle is
            // ours to close. Clearing the field prevents Child.wait from
            // closing it a second time.
            stderr_file.close(self.io);
            self.child.stderr = null;
        }

        // The watchdog uses only `snapshot`, never `Child`, so `wait()` may
        // clear the Child fields without racing the kill path.
        self.term = self.child.wait(self.io) catch null;
        _ = self.watchdog.end();

        // Join before closing the snapshot handles: the watchdog may still be
        // inside terminate() until this returns. `stop()` is idempotent.
        self.watchdog.stop();
        self.snapshot.close();

        self.exited = true;
    }

    /// Changes the per-request deadline for subsequent requests. The runner
    /// uses this to shrink a request deadline to the remaining global budget.
    pub fn setTimeout(self: *Driver, timeout_ms: u64) void {
        self.timeout_ms = timeout_ms;
    }

    /// Requests a kill immediately. Safe while `request` is blocked on a read.
    /// After `waitForExit`, the snapshot handle is closed; killing then is a
    /// no-op because the child is already gone.
    pub fn kill(self: *Driver) void {
        if (self.exited) return;
        self.snapshot.terminate();
    }

    pub fn stderrTail(self: *Driver, allocator: std.mem.Allocator) std.mem.Allocator.Error![]u8 {
        return self.stderr_sink.copyTail(allocator);
    }

    pub fn stderrTotal(self: *Driver) u64 {
        return self.stderr_sink.totalBytes();
    }

    pub fn deinit(self: *Driver) void {
        if (!self.exited) self.waitForExit();
        // `waitForExit()` already stopped the watchdog and closed the snapshot.
        self.watchdog.stop();

        self.gpa.free(self.stdin_buffer);
        self.gpa.free(self.stdout_buffer);
        self.gpa.destroy(self.stderr_sink);
        self.gpa.destroy(self);
    }
};

/// Bounded stderr tail. The thread drains until EOF; only the last
/// `stderr_tail_limit` bytes are retained.
pub const StderrSink = struct {
    io: Io,
    file: File,
    mutex: Io.Mutex,
    tail_buf: [stderr_tail_limit]u8,
    tail_len: usize,
    total: u64,

    fn run(self: *StderrSink) void {
        var read_buffer: [8192]u8 = undefined;
        var reader = self.file.readerStreaming(self.io, &read_buffer);
        var chunk: [4096]u8 = undefined;

        while (true) {
            const n = reader.interface.readSliceShort(&chunk) catch break;
            if (n == 0) break;
            self.append(chunk[0..n]);
        }
    }

    fn append(self: *StderrSink, bytes: []const u8) void {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);

        self.total += bytes.len;

        if (bytes.len >= self.tail_buf.len) {
            @memcpy(&self.tail_buf, bytes[bytes.len - self.tail_buf.len ..]);
            self.tail_len = self.tail_buf.len;
            return;
        }

        if (self.tail_len + bytes.len > self.tail_buf.len) {
            const drop = self.tail_len + bytes.len - self.tail_buf.len;
            const remaining = self.tail_len - drop;
            std.mem.copyForwards(u8, self.tail_buf[0..remaining], self.tail_buf[drop..self.tail_len]);
            self.tail_len = remaining;
        }

        @memcpy(self.tail_buf[self.tail_len .. self.tail_len + bytes.len], bytes);
        self.tail_len += bytes.len;
    }

    fn copyTail(self: *StderrSink, allocator: std.mem.Allocator) std.mem.Allocator.Error![]u8 {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        return allocator.dupe(u8, self.tail_buf[0..self.tail_len]);
    }

    fn totalBytes(self: *StderrSink) u64 {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        return self.total;
    }
};

const Watchdog = process_tree.Watchdog;

// ---------------------------------------------------------------------------
// Unit tests that do not need a child process
// ---------------------------------------------------------------------------

test "bounded stderr tail keeps the last bytes" {
    var sink: StderrSink = .{
        .io = undefined,
        .file = undefined,
        .mutex = .init,
        .tail_len = 0,
        .total = 0,
        .tail_buf = undefined,
    };
    // Avoid touching the mutex in this test; append needs an Io only for the
    // lock, so give it a page-backed threaded instance.
    var threaded: std.Io.Threaded = .init(std.testing.allocator, .{});
    defer threaded.deinit();
    sink.io = threaded.io();

    var payload: [stderr_tail_limit + 1024]u8 = undefined;
    for (&payload, 0..) |*byte, index| byte.* = @truncate(index);

    sink.append(payload[0..100]);
    sink.append(payload[100..]);
    try std.testing.expectEqual(@as(usize, stderr_tail_limit), sink.tail_len);
    try std.testing.expectEqual(@as(u64, payload.len), sink.total);

    const tail = try sink.copyTail(std.testing.allocator);
    defer std.testing.allocator.free(tail);
    try std.testing.expectEqualSlices(u8, payload[payload.len - stderr_tail_limit ..], tail);
}
