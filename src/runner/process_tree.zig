//! Process-tree primitives shared by the supervised runner and one-shot
//! command supervisor.
//!
//! POSIX uses a dedicated process group; Windows uses a Job Object created
//! with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`. Both guarantee that killing the
//! captured handle terminates descendants, not only the direct child.

const std = @import("std");
const builtin = @import("builtin");
const windows = std.os.windows;

const Io = std.Io;
const Child = std.process.Child;

pub const is_windows = builtin.os.tag == .windows;

/// An immutable kill target captured at spawn time. The watchdog must never
/// read `Child`: `Child.wait()` mutates and closes its fields concurrently.
///
/// POSIX stores the process-group id. Windows stores the Job Object handle.
/// The handle is owned by the Driver and closed only after the watchdog has
/// been joined.
///
/// If a Windows host denies a Job Object, creation fails with
/// `error.JobObjectUnavailable` instead of silently degrading to a
/// single-process terminate, which would break the process-tree guarantee.
pub const Snapshot = if (is_windows) struct {
    job: windows.HANDLE,

    pub fn create(job: ?Job, child: *Child) !Snapshot {
        _ = child;
        const j = job orelse return error.JobObjectUnavailable;
        return .{ .job = j.handle };
    }

    pub fn terminate(self: Snapshot) void {
        _ = TerminateJobObject(self.job, 1);
    }

    pub fn close(self: Snapshot) void {
        self.terminate();
        windows.CloseHandle(self.job);
    }
} else struct {
    pid: std.posix.pid_t,

    pub fn create(job: ?Job, child: *Child) !Snapshot {
        _ = job;
        return .{ .pid = child.id.? };
    }

    pub fn terminate(self: Snapshot) void {
        killPosixGroup(self.pid);
    }

    pub fn close(self: Snapshot) void {
        // After `wait()`, the direct child is reaped. Only signal the process
        // group: falling back to `kill(pid)` could hit a reused pid.
        std.posix.kill(-self.pid, std.posix.SIG.KILL) catch {};
    }
};

/// Kills the captured process tree if `begin()`'s deadline expires. The
/// watchdog never reads `Child`; it only calls `Snapshot.terminate()`, so it is
/// safe while the owner is blocked in `Child.wait()`.
pub const Watchdog = struct {
    io: Io,
    snapshot: Snapshot,
    mutex: Io.Mutex = .init,
    condition: Io.Condition = .init,
    deadline: ?Io.Timestamp = null,
    stop_requested: bool = false,
    stopped: bool = false,
    fired: std.atomic.Value(bool) = .init(false),
    thread: std.Thread = undefined,

    pub fn start(self: *Watchdog) !void {
        self.thread = try std.Thread.spawn(.{}, Watchdog.run, .{self});
    }

    fn run(self: *Watchdog) void {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);

        while (!self.stop_requested) {
            const deadline = self.deadline orelse {
                self.condition.waitUncancelable(self.io, &self.mutex);
                continue;
            };

            self.condition.waitTimeout(self.io, &self.mutex, .{
                .deadline = deadline.withClock(.awake),
            }) catch |err| switch (err) {
                error.Canceled => continue,
                error.Timeout => {
                    if (self.stop_requested or self.deadline == null) continue;
                    if (deadline.durationTo(Io.Timestamp.now(self.io, .awake)).nanoseconds < 0) {
                        // Spurious early wakeup; wait for the real deadline.
                        continue;
                    }

                    self.fired.store(true, .release);
                    self.deadline = null;
                    self.snapshot.terminate();
                },
            };
        }
    }

    pub fn begin(self: *Watchdog, timeout_ms: u64) void {
        const bounded_ms: i64 = @intCast(@min(timeout_ms, @as(u64, std.math.maxInt(i64))));
        const deadline = Io.Timestamp.now(self.io, .awake)
            .addDuration(Io.Duration.fromMilliseconds(bounded_ms));

        self.mutex.lockUncancelable(self.io);
        self.fired.store(false, .release);
        self.deadline = deadline;
        self.condition.signal(self.io);
        self.mutex.unlock(self.io);
    }

    /// Clears the deadline and reports whether the watchdog killed the child.
    pub fn end(self: *Watchdog) bool {
        self.mutex.lockUncancelable(self.io);
        self.deadline = null;
        self.condition.signal(self.io);
        self.mutex.unlock(self.io);
        return self.fired.load(.acquire);
    }

    /// Idempotent. Handles must not be closed until this has joined the thread.
    pub fn stop(self: *Watchdog) void {
        if (self.stopped) return;
        self.stopped = true;

        self.mutex.lockUncancelable(self.io);
        self.stop_requested = true;
        self.deadline = null;
        self.condition.signal(self.io);
        self.mutex.unlock(self.io);
        self.thread.join();
    }
};

pub fn killPosixGroup(pid: std.posix.pid_t) void {
    if (comptime is_windows) return;
    std.posix.kill(-pid, std.posix.SIG.KILL) catch {
        std.posix.kill(pid, std.posix.SIG.KILL) catch {};
    };
}

// ---------------------------------------------------------------------------
// Windows Job Object support
// ---------------------------------------------------------------------------

const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: windows.DWORD = 0x00002000;
const JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS: windows.DWORD = 9;

const JobBasicLimitInformation = extern struct {
    PerProcessUserTimeLimit: windows.LARGE_INTEGER,
    PerJobUserTimeLimit: windows.LARGE_INTEGER,
    LimitFlags: windows.DWORD,
    MinimumWorkingSetSize: windows.SIZE_T,
    MaximumWorkingSetSize: windows.SIZE_T,
    ActiveProcessLimit: windows.DWORD,
    Affinity: windows.ULONG_PTR,
    PriorityClass: windows.DWORD,
    SchedulingClass: windows.DWORD,
};

const IoCounters = extern struct {
    ReadOperationCount: u64,
    WriteOperationCount: u64,
    OtherOperationCount: u64,
    ReadTransferCount: u64,
    WriteTransferCount: u64,
    OtherTransferCount: u64,
};

const JobExtendedLimitInformation = extern struct {
    BasicLimitInformation: JobBasicLimitInformation,
    IoInfo: IoCounters,
    ProcessMemoryLimit: windows.SIZE_T,
    JobMemoryLimit: windows.SIZE_T,
    PeakProcessMemoryUsed: windows.SIZE_T,
    PeakJobMemoryUsed: windows.SIZE_T,
};

pub const Job = if (is_windows) struct {
    handle: windows.HANDLE,

    pub fn create() ?Job {
        const handle = CreateJobObjectW(null, null) orelse return null;

        var info: JobExtendedLimitInformation = std.mem.zeroes(JobExtendedLimitInformation);
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        if (SetInformationJobObject(
            handle,
            JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS,
            &info,
            @sizeOf(JobExtendedLimitInformation),
        ) == .FALSE) {
            windows.CloseHandle(handle);
            return null;
        }

        return .{ .handle = handle };
    }

    pub fn assign(self: Job, process: windows.HANDLE) bool {
        return AssignProcessToJobObject(self.handle, process) != .FALSE;
    }

    /// Returns false when the Job Object could not terminate its processes.
    pub fn terminate(self: Job) bool {
        return TerminateJobObject(self.handle, 1) != .FALSE;
    }

    pub fn close(self: Job) void {
        windows.CloseHandle(self.handle);
    }
} else struct {
    pub fn create() ?@This() {
        return null;
    }

    pub fn assign(self: @This(), process: usize) bool {
        _ = self;
        _ = process;
        return false;
    }

    pub fn terminate(self: @This()) bool {
        _ = self;
        return false;
    }

    pub fn close(self: @This()) void {
        _ = self;
    }
};

extern "kernel32" fn CreateJobObjectW(
    lpJobAttributes: ?*anyopaque,
    lpName: ?windows.LPCWSTR,
) callconv(.winapi) ?windows.HANDLE;

extern "kernel32" fn SetInformationJobObject(
    hJob: windows.HANDLE,
    job_object_information_class: windows.DWORD,
    lpJobObjectInformation: *const anyopaque,
    cbJobObjectInformationLength: windows.DWORD,
) callconv(.winapi) windows.BOOL;

extern "kernel32" fn AssignProcessToJobObject(
    hJob: windows.HANDLE,
    hProcess: windows.HANDLE,
) callconv(.winapi) windows.BOOL;

extern "kernel32" fn TerminateJobObject(
    hJob: windows.HANDLE,
    uExitCode: windows.UINT,
) callconv(.winapi) windows.BOOL;

test "Windows job limit information has the documented size" {
    if (!is_windows) return;
    try std.testing.expectEqual(@as(usize, 144), @sizeOf(JobExtendedLimitInformation));
}
