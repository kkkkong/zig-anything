//! Shared secret redactor for error and diagnostic surfaces.
//!
//! The redactor is deliberately byte-oriented and makes no UTF-8 assumption:
//! it is safe on arbitrary bytes, including NULs and invalid UTF-8, runs in
//! O(input) time with no recursion, propagates allocation failure, and is
//! idempotent (`redact(redact(x)) == redact(x)`). It performs pattern-based
//! detection only; it does not scan case inputs or outputs and does not
//! attempt high-entropy detection.

const std = @import("std");

pub const aws_access_key_id_placeholder = "[REDACTED:aws_access_key_id]";
pub const github_token_placeholder = "[REDACTED:github_token]";
pub const api_key_placeholder = "[REDACTED:api_key]";
pub const slack_token_placeholder = "[REDACTED:slack_token]";
pub const jwt_placeholder = "[REDACTED:jwt]";
pub const private_key_placeholder = "[REDACTED:private_key]";
pub const bearer_token_placeholder = "[REDACTED:bearer_token]";
pub const credential_placeholder = "[REDACTED:credential]";

const Match = struct {
    /// Start of the bytes to replace. May be after the position where the
    /// match was detected (for example, a credential value or a bearer token
    /// keeps its key/prefix).
    start: usize,
    end: usize,
    replacement: []const u8,
};

/// Returns whether `input` contains at least one recognizable secret pattern.
pub fn containsSecret(input: []const u8) bool {
    var i: usize = 0;
    while (i < input.len) {
        if (findMatchAt(input, i)) |match| {
            _ = match;
            return true;
        }
        i += 1;
    }
    return false;
}

/// Replaces recognized secret patterns with stable `[REDACTED:<kind>]`
/// placeholders. The returned slice is owned by `allocator`.
pub fn redact(allocator: std.mem.Allocator, input: []const u8) ![]u8 {
    var out: std.array_list.Managed(u8) = .init(allocator);
    errdefer out.deinit();

    var last: usize = 0;
    var i: usize = 0;
    while (i < input.len) {
        if (findMatchAt(input, i)) |match| {
            if (match.start >= last) {
                try out.appendSlice(input[last..match.start]);
                try out.appendSlice(match.replacement);
                last = match.end;
                i = match.end;
            } else {
                i += 1;
            }
        } else {
            i += 1;
        }
    }
    try out.appendSlice(input[last..]);
    return out.toOwnedSlice();
}

fn findMatchAt(input: []const u8, i: usize) ?Match {
    if (matchPrivateKey(input, i)) |match| return match;
    if (matchTokenSpecific(input, i)) |match| return match;
    if (matchCredential(input, i)) |match| return match;
    return null;
}

fn matchTokenSpecific(input: []const u8, i: usize) ?Match {
    if (matchAwsAccessKey(input, i)) |match| return match;
    if (matchGithubToken(input, i)) |match| return match;
    if (matchApiKey(input, i)) |match| return match;
    if (matchSlackToken(input, i)) |match| return match;
    if (matchJwt(input, i)) |match| return match;
    if (matchBearerToken(input, i)) |match| return match;
    return null;
}

fn matchPrivateKey(input: []const u8, i: usize) ?Match {
    const header_prefix = "-----BEGIN ";
    if (!std.mem.startsWith(u8, input[i..], header_prefix)) return null;
    const label_start = i + header_prefix.len;
    const close_rel = std.mem.indexOf(u8, input[label_start..], "-----") orelse return null;
    const label_end = label_start + close_rel;
    const label = input[label_start..label_end];
    if (label.len == 0) return null;
    if (!std.mem.endsWith(u8, label, "PRIVATE KEY")) return null;
    for (label) |ch| {
        if (!(isAsciiAlnum(ch) or ch == ' ' or ch == '-')) return null;
    }

    const header_end = label_end + 5;
    const end = findPrivateKeyEnd(input, header_end, label) orelse input.len;
    return .{ .start = i, .end = end, .replacement = private_key_placeholder };
}

fn findPrivateKeyEnd(input: []const u8, from: usize, label: []const u8) ?usize {
    const marker = "-----END ";
    var search_from = from;
    while (search_from < input.len) {
        const rel = std.mem.indexOf(u8, input[search_from..], marker) orelse return null;
        const found = search_from + rel;
        const label_start = found + marker.len;
        if (label_start + label.len + 5 <= input.len and
            std.mem.eql(u8, input[label_start .. label_start + label.len], label) and
            std.mem.eql(u8, input[label_start + label.len .. label_start + label.len + 5], "-----"))
        {
            return label_start + label.len + 5;
        }
        search_from = found + 1;
    }
    return null;
}

fn matchAwsAccessKey(input: []const u8, i: usize) ?Match {
    if (!atTokenBoundary(input, i)) return null;
    if (!std.mem.startsWith(u8, input[i..], "AKIA")) return null;
    const end = i + 20;
    if (end > input.len) return null;
    for (input[i + 4 .. end]) |ch| {
        if (!(isAsciiUpper(ch) or isAsciiDigit(ch))) return null;
    }
    if (end < input.len and isTokenChar(input[end])) return null;
    return .{ .start = i, .end = end, .replacement = aws_access_key_id_placeholder };
}

fn matchGithubToken(input: []const u8, i: usize) ?Match {
    if (!atTokenBoundary(input, i)) return null;

    const pat_prefix = "github_pat_";
    if (std.mem.startsWith(u8, input[i..], pat_prefix)) {
        var k = i + pat_prefix.len;
        while (k < input.len and isWordChar(input[k])) : (k += 1) {}
        if (k - (i + pat_prefix.len) >= 20) {
            return .{ .start = i, .end = k, .replacement = github_token_placeholder };
        }
        return null;
    }

    const prefixes = [_][]const u8{ "ghp_", "gho_", "ghu_", "ghs_", "ghr_" };
    for (prefixes) |prefix| {
        if (!std.mem.startsWith(u8, input[i..], prefix)) continue;
        var k = i + prefix.len;
        while (k < input.len and isWordChar(input[k])) : (k += 1) {}
        if (k - (i + prefix.len) >= 20) {
            return .{ .start = i, .end = k, .replacement = github_token_placeholder };
        }
        return null;
    }
    return null;
}

fn matchApiKey(input: []const u8, i: usize) ?Match {
    if (!atTokenBoundary(input, i)) return null;
    if (!std.mem.startsWith(u8, input[i..], "sk-")) return null;
    var k = i + 3;
    while (k < input.len and isTokenChar(input[k])) : (k += 1) {}
    if (k - (i + 3) >= 20) {
        return .{ .start = i, .end = k, .replacement = api_key_placeholder };
    }
    return null;
}

fn matchSlackToken(input: []const u8, i: usize) ?Match {
    if (!atTokenBoundary(input, i)) return null;
    if (i + 5 > input.len) return null;
    if (!std.mem.startsWith(u8, input[i..], "xox")) return null;
    switch (input[i + 3]) {
        'b', 'a', 'p', 'r', 's' => {},
        else => return null,
    }
    if (input[i + 4] != '-') return null;
    var k = i + 5;
    while (k < input.len) : (k += 1) {
        const ch = input[k];
        if (!(isAsciiAlnum(ch) or ch == '-')) break;
    }
    if (k - (i + 5) >= 10) {
        return .{ .start = i, .end = k, .replacement = slack_token_placeholder };
    }
    return null;
}

fn matchJwt(input: []const u8, i: usize) ?Match {
    if (i > 0 and (isTokenChar(input[i - 1]) or input[i - 1] == '.')) return null;
    if (!std.mem.startsWith(u8, input[i..], "eyJ")) return null;

    var k = i;
    while (k < input.len and (isBase64Url(input[k]) or input[k] == '.')) : (k += 1) {}
    // Sentence punctuation such as a trailing period is not part of the JWT.
    var end = k;
    while (end > i and input[end - 1] == '.') : (end -= 1) {}
    if (end == i) return null;
    const token = input[i..end];

    var segments = std.mem.splitScalar(u8, token, '.');
    var count: usize = 0;
    var lengths = [4]usize{ 0, 0, 0, 0 };
    while (segments.next()) |segment| {
        if (count >= lengths.len) return null;
        lengths[count] = segment.len;
        count += 1;
    }
    if (count != 3) return null;
    if (lengths[0] < 6 or lengths[1] < 2 or lengths[2] < 2) return null;
    return .{ .start = i, .end = end, .replacement = jwt_placeholder };
}

fn matchBearerToken(input: []const u8, i: usize) ?Match {
    if (!atTokenBoundary(input, i)) return null;
    if (i + 6 >= input.len) return null;
    if (!eqlIgnoreCase(input[i .. i + 6], "Bearer")) return null;
    if (input[i + 6] != ' ') return null;
    const token_start = i + 7;
    // A PEM private key can follow `Bearer `; redact the whole PEM block
    // before the bearer token character class consumes only the header prefix.
    if (matchPrivateKey(input, token_start)) |pem| return pem;
    if (token_start + 8 > input.len) return null;

    var k = token_start;
    while (k < input.len and isBearerTokenChar(input[k])) : (k += 1) {}
    if (k - token_start < 8) return null;
    return .{ .start = token_start, .end = k, .replacement = bearer_token_placeholder };
}

const credential_keys = [_][]const u8{
    "secret_access_key",
    "access_key_id",
    "client_secret",
    "access_token",
    "auth_token",
    "access_key",
    "secret_key",
    "password",
    "api_key",
    "apikey",
    "passwd",
    "secret",
};

/// Recognizes an exact sensitive key name or an environment-style key ending
/// in `_<key>`/`-<key>` (for example `DB_PASSWORD`, `MY_API_KEY`,
/// `AWS_SECRET_ACCESS_KEY`). Bare `token` is deliberately not sensitive.
fn isSensitiveKeyToken(token: []const u8) bool {
    for (credential_keys) |key| {
        if (eqlKeyName(token, key)) return true;
        if (token.len > key.len) {
            const sep_index = token.len - key.len - 1;
            const sep = token[sep_index];
            if ((sep == '_' or sep == '-') and eqlKeyName(token[sep_index + 1 ..], key)) {
                return true;
            }
        }
    }
    return false;
}

fn eqlKeyName(a: []const u8, b: []const u8) bool {
    if (a.len != b.len) return false;
    for (a, b) |x, y| {
        const left = normalizeKeyChar(x);
        const right = normalizeKeyChar(y);
        if (left != right) return false;
    }
    return true;
}

fn normalizeKeyChar(ch: u8) u8 {
    return if (ch == '-') '_' else lowerAscii(ch);
}

fn matchCredential(input: []const u8, i: usize) ?Match {
    // Key tokens may be standalone or prefixed with environment/header
    // separators (`_`/`-`); reject only when glued to a preceding alphanumeric.
    if (i > 0 and isAsciiAlnum(input[i - 1])) return null;

    var key_end = i;
    while (key_end < input.len) : (key_end += 1) {
        const ch = input[key_end];
        if (!(isAsciiAlnum(ch) or ch == '_' or ch == '-')) break;
    }
    if (key_end == i) return null;
    if (!isSensitiveKeyToken(input[i..key_end])) return null;

    var j = key_end;
    // Accept JSON-style quoted keys: `"password": "..."` and
    // `"DB_PASSWORD": "..."`.
    if (j < input.len and (input[j] == '"' or input[j] == '\'') and
        i > 0 and input[i - 1] == input[j])
    {
        j += 1;
    }
    while (j < input.len and (input[j] == ' ' or input[j] == '\t')) : (j += 1) {}
    if (j >= input.len) return null;
    if (input[j] != '=' and input[j] != ':') return null;
    j += 1;
    while (j < input.len and (input[j] == ' ' or input[j] == '\t')) : (j += 1) {}
    if (j >= input.len) return null;

    // A PEM private key block can begin immediately after a credential
    // separator. Detect it before the whitespace token scan so the whole
    // multi-line block (header, body, and END marker) is redacted as one unit.
    if (matchPrivateKey(input, j)) |pem| return pem;

    if (input[j] == '"' or input[j] == '\'') {
        const quote = input[j];
        const value_start = j + 1;
        if (matchPrivateKey(input, value_start)) |pem| return pem;
        var k = value_start;
        while (k < input.len) {
            const ch = input[k];
            if (ch == '\n' or ch == '\r') return null;
            if (ch == '\\') {
                if (k + 1 >= input.len) return null;
                k += 2;
                continue;
            }
            if (ch == quote) break;
            k += 1;
        }
        if (k >= input.len or input[k] != quote) return null;
        const value = input[value_start..k];
        if (value.len == 0) return null;
        if (isBenignCredentialValue(value)) return null;
        if (matchTokenSpecific(input, value_start)) |specific| {
            if (specific.start >= value_start and specific.end <= k) return specific;
        }
        return .{ .start = value_start, .end = k, .replacement = credential_placeholder };
    }

    const value_start = j;
    var k = j;
    while (k < input.len and !isAsciiWhitespace(input[k])) : (k += 1) {}
    const value = input[value_start..k];
    if (value.len < 4) return null;
    if (eqlIgnoreCase(value, "bearer")) return null;
    if (isBenignCredentialValue(value)) return null;
    if (matchTokenSpecific(input, value_start)) |specific| {
        if (specific.start >= value_start and specific.end <= k) return specific;
    }
    return .{ .start = value_start, .end = k, .replacement = credential_placeholder };
}

fn isBenignCredentialValue(value: []const u8) bool {
    if (std.mem.indexOf(u8, value, "[REDACTED:") != null) return true;
    if (eqlIgnoreCase(value, "true") or eqlIgnoreCase(value, "false") or eqlIgnoreCase(value, "null")) return true;
    if (eqlIgnoreCase(value, "sha256")) return true;
    if (startsWithIgnoreCase(value, "za_e_")) return true;
    // Only explicitly prefixed hashes are exempt. Arbitrary hex strings and
    // filenames under a sensitive key are redacted conservatively.
    if (startsWithIgnoreCase(value, "sha256:") or startsWithIgnoreCase(value, "sha256-")) return true;
    return false;
}

fn atTokenBoundary(input: []const u8, i: usize) bool {
    return i == 0 or !isTokenChar(input[i - 1]);
}

fn isAsciiUpper(ch: u8) bool {
    return ch >= 'A' and ch <= 'Z';
}

fn isAsciiDigit(ch: u8) bool {
    return ch >= '0' and ch <= '9';
}

fn isAsciiAlnum(ch: u8) bool {
    return isAsciiUpper(ch) or (ch >= 'a' and ch <= 'z') or isAsciiDigit(ch);
}

fn isWordChar(ch: u8) bool {
    return isAsciiAlnum(ch) or ch == '_';
}

fn isTokenChar(ch: u8) bool {
    return isWordChar(ch) or ch == '-';
}

fn isBase64Url(ch: u8) bool {
    return isAsciiAlnum(ch) or ch == '_' or ch == '-';
}

fn isBearerTokenChar(ch: u8) bool {
    return isAsciiAlnum(ch) or ch == '.' or ch == '_' or ch == '~' or
        ch == '+' or ch == '/' or ch == '=' or ch == '-';
}

fn isAsciiWhitespace(ch: u8) bool {
    return ch == ' ' or ch == '\t' or ch == '\n' or ch == '\r' or ch == 0x0b or ch == 0x0c;
}

fn lowerAscii(ch: u8) u8 {
    return if (ch >= 'A' and ch <= 'Z') ch + 32 else ch;
}

fn eqlIgnoreCase(a: []const u8, b: []const u8) bool {
    if (a.len != b.len) return false;
    for (a, b) |x, y| {
        if (lowerAscii(x) != lowerAscii(y)) return false;
    }
    return true;
}

fn startsWithIgnoreCase(haystack: []const u8, prefix: []const u8) bool {
    return haystack.len >= prefix.len and eqlIgnoreCase(haystack[0..prefix.len], prefix);
}

fn expectRedaction(expected: []const u8, input: []const u8) !void {
    try std.testing.expect(containsSecret(input));
    const actual = try redact(std.testing.allocator, input);
    defer std.testing.allocator.free(actual);
    try std.testing.expectEqualStrings(expected, actual);

    const again = try redact(std.testing.allocator, actual);
    defer std.testing.allocator.free(again);
    try std.testing.expectEqualStrings(actual, again);
}

test "aws access key ids redact only at token boundaries" {
    try expectRedaction(
        "key [REDACTED:aws_access_key_id] end",
        "key AKIAIOSFODNN7EXAMPLE end",
    );
    try expectRedaction(
        "key=[REDACTED:aws_access_key_id]",
        "key=AKIAIOSFODNN7EXAMPLE",
    );
    const negatives = [_][]const u8{
        "AKIAIOSFODNN7EXAMPL",
        "AKIAIOSFODNN7EXAMPLEX",
        "xAKIAIOSFODNN7EXAMPLE",
        "task-AKIAIOSFODNN7EXAMPLE",
        "AKIAiosfodnn7example",
    };
    for (negatives) |input| {
        try std.testing.expect(!containsSecret(input));
        const actual = try redact(std.testing.allocator, input);
        defer std.testing.allocator.free(actual);
        try std.testing.expectEqualStrings(input, actual);
    }
}

test "github tokens redact known prefixes" {
    try expectRedaction(
        "token [REDACTED:github_token] ok",
        "token ghp_ABCDEFGHIJKLMNOPQRST ok",
    );
    try expectRedaction(
        "x=[REDACTED:github_token]",
        "x=gho_abcdefghijklmnopqrst1234",
    );
    try expectRedaction(
        "x=[REDACTED:github_token]",
        "x=ghu_0123456789abcdefghij",
    );
    try expectRedaction(
        "x=[REDACTED:github_token]",
        "x=ghs_0123456789abcdefghij",
    );
    try expectRedaction(
        "x=[REDACTED:github_token]",
        "x=ghr_0123456789abcdefghij",
    );
    try expectRedaction(
        "x=[REDACTED:github_token]",
        "x=github_pat_11ABCDEFG0123456789_abcdef",
    );
    try expectRedaction(
        "token [REDACTED:github_token]-extra suffix",
        "token ghp_ABCDEFGHIJKLMNOPQRST-extra suffix",
    );
    try std.testing.expect(!containsSecret("ghp_short"));
    try std.testing.expect(!containsSecret("xghp_ABCDEFGHIJKLMNOPQRST"));
}

test "api keys redact sk- tokens with at least 20 suffix chars" {
    try expectRedaction(
        "key [REDACTED:api_key] end",
        "key sk-abcdefghijklmnopqrst end",
    );
    try expectRedaction(
        "key [REDACTED:api_key] end",
        "key sk-proj-ABC_def-1234567890abcdef end",
    );
    try expectRedaction(
        "api_key=[REDACTED:api_key]",
        "api_key=sk-abcdefghijklmnopqrst",
    );
    try std.testing.expect(!containsSecret("sk-abcdefghijklmnopqrs"));
    try std.testing.expect(!containsSecret("task-abcdefghijklmnopqrstuvwxyz"));
    try std.testing.expect(!containsSecret("xsk-abcdefghijklmnopqrst"));
}

test "slack tokens redact xox[baprs] prefixes" {
    for ([_][]const u8{ "xoxb", "xoxa", "xoxp", "xoxr", "xoxs" }) |prefix| {
        const input = try std.fmt.allocPrint(
            std.testing.allocator,
            "token {s}-1234567890-ABCDEF end",
            .{prefix},
        );
        defer std.testing.allocator.free(input);
        try expectRedaction("token [REDACTED:slack_token] end", input);
    }
    try std.testing.expect(!containsSecret("xoxb-123456789"));
    try std.testing.expect(!containsSecret("xoxz-1234567890"));
    try std.testing.expect(!containsSecret("xxoxb-1234567890"));
}

test "jwt tokens redact three base64url segments" {
    try expectRedaction(
        "Authorization=[REDACTED:jwt]",
        "Authorization=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcDEF123_-xyz",
    );
    try expectRedaction(
        "got [REDACTED:jwt], retry",
        "got eyJhbGciOiJub25lIn0.eyJzdWIiOiIxIn0.abcdef, retry",
    );
    const negatives = [_][]const u8{
        "eyJhbGciOiJIUzI1NiJ9",
        "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0",
        "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig.extra",
        "eyJ.a.b",
        "eyJhbGciOiJIUzI1NiJ9..abcdef",
    };
    for (negatives) |input| {
        try std.testing.expect(!containsSecret(input));
        const actual = try redact(std.testing.allocator, input);
        defer std.testing.allocator.free(actual);
        try std.testing.expectEqualStrings(input, actual);
    }
}

test "jwt trailing sentence periods are punctuation, not extra segments" {
    try expectRedaction(
        "auth failed token [REDACTED:jwt]. retry",
        "auth failed token eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abcdef. retry",
    );
    try expectRedaction(
        "token [REDACTED:jwt]..",
        "token eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abcdef..",
    );
    try expectRedaction(
        "(token [REDACTED:jwt]).",
        "(token eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abcdef).",
    );
    // A real fourth non-empty segment is not a JWT and must not be partially
    // rewritten or stripped of its trailing segment.
    const four = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abcdef.extra";
    try std.testing.expect(!containsSecret(four));
    const actual = try redact(std.testing.allocator, four);
    defer std.testing.allocator.free(actual);
    try std.testing.expectEqualStrings(four, actual);
}

test "PEM private keys redact through matching END or EOF as one placeholder" {
    const complete =
        "before\n-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\nabc123\n-----END RSA PRIVATE KEY-----\nafter";
    try expectRedaction(
        "before\n[REDACTED:private_key]\nafter",
        complete,
    );

    const unterminated =
        "before\n-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASC\nstill going";
    try expectRedaction(
        "before\n[REDACTED:private_key]",
        unterminated,
    );

    const withPublic = "-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----";
    try std.testing.expect(!containsSecret(withPublic));
    const actual = try redact(std.testing.allocator, withPublic);
    defer std.testing.allocator.free(actual);
    try std.testing.expectEqualStrings(withPublic, actual);
}

test "bearer tokens keep the prefix and redact case-insensitively" {
    try expectRedaction(
        "Authorization: Bearer [REDACTED:bearer_token]",
        "Authorization: Bearer eyJ_not_actually_a_jwt.abc123",
    );
    try expectRedaction(
        "authorization: bearer [REDACTED:bearer_token]",
        "authorization: bearer abcDEF123._~+/=-",
    );
    try expectRedaction(
        "Bearer [REDACTED:bearer_token]",
        "Bearer abcdefgh",
    );
    try std.testing.expect(!containsSecret("Bearer short"));
    try std.testing.expect(!containsSecret("NotBearer abcdefgh"));
    const short = try redact(std.testing.allocator, "Bearer short");
    defer std.testing.allocator.free(short);
    try std.testing.expectEqualStrings("Bearer short", short);
}

test "Bearer prefix followed by a PEM private key redacts the whole PEM block" {
    try expectRedaction(
        "Bearer [REDACTED:private_key] trailing",
        "Bearer -----BEGIN RSA PRIVATE KEY-----\nSUPERSECRETPEMBODY\n-----END RSA PRIVATE KEY----- trailing",
    );
    try expectRedaction(
        "password=Bearer [REDACTED:private_key]",
        "password=Bearer -----BEGIN EC PRIVATE KEY-----\nECBODYLINE\n-----END EC PRIVATE KEY-----",
    );
    try expectRedaction(
        "Authorization: Bearer [REDACTED:private_key]",
        "Authorization: Bearer -----BEGIN PRIVATE KEY-----\nBODY\n-----END PRIVATE KEY-----",
    );
    try expectRedaction(
        "password=\"Bearer [REDACTED:private_key]\"",
        "password=\"Bearer -----BEGIN PRIVATE KEY-----\nBODY\n-----END PRIVATE KEY-----\"",
    );
}

test "credential assignments redact values and preserve key separator and quotes" {
    try expectRedaction(
        "password=[REDACTED:credential] user=bob",
        "password=hunter2 user=bob",
    );
    try expectRedaction(
        "password = [REDACTED:credential]",
        "password = hunter2",
    );
    try expectRedaction(
        "PASSWD:[REDACTED:credential]",
        "PASSWD:hunter2",
    );
    try expectRedaction(
        "secret = \"[REDACTED:credential]\"",
        "secret = \"hunter2\"",
    );
    try expectRedaction(
        "{\"api_key\": \"[REDACTED:credential]\"}",
        "{\"api_key\": \"s3cr3tvalue\"}",
    );
    try expectRedaction(
        "client_secret='[REDACTED:credential]'",
        "client_secret='s3cr3tvalue'",
    );
    try expectRedaction(
        "access_token=[REDACTED:credential] auth_token=[REDACTED:credential]",
        "access_token=abcdefgh auth_token=ijklmnop",
    );
    try expectRedaction(
        "apikey=[REDACTED:credential]",
        "apikey=abcdefgh",
    );
    try expectRedaction(
        "secret=[REDACTED:github_token]",
        "secret=ghp_ABCDEFGHIJKLMNOPQRST",
    );
}

test "quoted credentials with escaped quotes redact the entire value" {
    try expectRedaction(
        "password=\"[REDACTED:credential]\"",
        "password=\"abc\\\"hunter2\"",
    );
    try expectRedaction(
        "{\"password\":\"[REDACTED:credential]\"}",
        "{\"password\":\"abc\\\"hunter2\"}",
    );
    try expectRedaction(
        "password='[REDACTED:credential]'",
        "password='abc\\'hunter2'",
    );
    try expectRedaction(
        "secret=\"[REDACTED:credential]\"",
        "secret=\"abc\\\\\"",
    );
}

test "environment-style and prefixed credential keys redact" {
    try expectRedaction("DB_PASSWORD=[REDACTED:credential]", "DB_PASSWORD=hunter2value");
    try expectRedaction("MY_API_KEY=[REDACTED:credential]", "MY_API_KEY=abcdefghijkl");
    try expectRedaction(
        "AWS_SECRET_ACCESS_KEY=[REDACTED:credential]",
        "AWS_SECRET_ACCESS_KEY=supersecretvalue",
    );
    try expectRedaction("AWS_SECRET_KEY=[REDACTED:credential]", "AWS_SECRET_KEY=supersecretvalue");
    try expectRedaction("AWS_ACCESS_KEY_ID=[REDACTED:credential]", "AWS_ACCESS_KEY_ID=abcdefghijkl");
    try expectRedaction("APP_CLIENT_SECRET=[REDACTED:credential]", "APP_CLIENT_SECRET=s3cr3tvalue");
    try expectRedaction(
        "{\"DB_PASSWORD\": \"[REDACTED:credential]\"}",
        "{\"DB_PASSWORD\": \"hunter2value\"}",
    );
    try expectRedaction("db_password=[REDACTED:credential]", "db_password=hunter2value");
    try expectRedaction("X-API-KEY=[REDACTED:credential]", "X-API-KEY=abcdefghijkl");
    try expectRedaction("--password=[REDACTED:credential]", "--password=hunter2value");
}

test "credentials redact hex and filename-like values conservatively" {
    try expectRedaction(
        "password=[REDACTED:credential]",
        "password=0123456789abcdef0123456789abcdef",
    );
    try expectRedaction(
        "password=[REDACTED:credential]",
        "password=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    );
    try expectRedaction("password=[REDACTED:credential]", "password=mysecret.json");
    try expectRedaction("password=[REDACTED:credential]", "password=mysecret.txt");
    try expectRedaction("secret=[REDACTED:credential]", "secret=cases.jsonl");
    try expectRedaction(
        "DB_PASSWORD=[REDACTED:credential] and token=cases.jsonl unchanged",
        "DB_PASSWORD=0123456789abcdef0123456789abcdef and token=cases.jsonl unchanged",
    );
}

test "credential pattern ignores booleans null short values and ordinary tokens" {
    const benign = [_][]const u8{
        "password=null",
        "password=true",
        "secret=false",
        "api_key=abc",
        "token=cases.jsonl",
        "secret=ZA_E_USAGE",
        "password=sha256",
        "password=sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        "password=sha256-0123456789abcdef0123456789abcdef",
        "cases.jsonl",
        "ZA_E_TIMEOUT",
        "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        "DB_PASSWORD=null",
        "DB_PASSWORD=abc",
    };
    for (benign) |input| {
        try std.testing.expect(!containsSecret(input));
        const actual = try redact(std.testing.allocator, input);
        defer std.testing.allocator.free(actual);
        try std.testing.expectEqualStrings(input, actual);
    }
}

test "PEM private keys redact when they follow a credential assignment" {
    try expectRedaction(
        "password=[REDACTED:private_key] trailing",
        "password=-----BEGIN RSA PRIVATE KEY-----\nFAKEPEMBODY\n-----END RSA PRIVATE KEY----- trailing",
    );
    try expectRedaction(
        "secret: [REDACTED:private_key]",
        "secret: -----BEGIN PRIVATE KEY-----\nBODYLINE1\nBODYLINE2\n-----END PRIVATE KEY-----",
    );
    try expectRedaction(
        "DB_PASSWORD=[REDACTED:private_key]",
        "DB_PASSWORD=-----BEGIN EC PRIVATE KEY-----\nBODY\n-----END EC PRIVATE KEY-----",
    );
    try expectRedaction(
        "password=[REDACTED:private_key]",
        "password=-----BEGIN PRIVATE KEY-----\nBODYLINE",
    );
    try expectRedaction(
        "password=\"[REDACTED:private_key]\"",
        "password=\"-----BEGIN RSA PRIVATE KEY-----\nBODY\n-----END RSA PRIVATE KEY-----\"",
    );
}

test "specific token placeholders win over the generic credential placeholder" {
    try expectRedaction(
        "api_key=[REDACTED:api_key]",
        "api_key=sk-abcdefghijklmnopqrst",
    );
    try expectRedaction(
        "secret=[REDACTED:aws_access_key_id]",
        "secret=AKIAIOSFODNN7EXAMPLE",
    );
    try expectRedaction(
        "password=\"[REDACTED:github_token]\"",
        "password=\"ghp_ABCDEFGHIJKLMNOPQRST\"",
    );
    try expectRedaction(
        "access_token=[REDACTED:jwt]",
        "access_token=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abcdef",
    );
    try expectRedaction(
        "secret=Bearer [REDACTED:bearer_token]",
        "secret=Bearer abcdefgh",
    );
}

test "mixed secrets redact in one pass and remain idempotent" {
    const input =
        "env: AWS=AKIAIOSFODNN7EXAMPLE GH=ghp_ABCDEFGHIJKLMNOPQRST password=\"hunter2\" " ++
        "Authorization: Bearer abcdefgh12345678 url=https://x.test/?key=sk-abcdefghijklmnopqrst " ++
        "slack=xoxb-1234567890-ABCDEF jwt=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abcdef";
    const expected =
        "env: AWS=[REDACTED:aws_access_key_id] GH=[REDACTED:github_token] password=\"[REDACTED:credential]\" " ++
        "Authorization: Bearer [REDACTED:bearer_token] url=https://x.test/?key=[REDACTED:api_key] " ++
        "slack=[REDACTED:slack_token] jwt=[REDACTED:jwt]";
    try expectRedaction(expected, input);
}

test "binary, NUL, and invalid UTF-8 input is preserved around redactions" {
    const input = [_]u8{ 0xff, 0x00, 'p', 'a', 's', 's', 'w', 'o', 'r', 'd', '=', 'h', 'u', 'n', 't', 'e', 'r', '2', ' ', 0x80, 0xfe };
    const actual = try redact(std.testing.allocator, &input);
    defer std.testing.allocator.free(actual);
    const middle = "password=[REDACTED:credential]";
    const expected = [_]u8{ 0xff, 0x00 } ++ middle[0..middle.len].* ++ [_]u8{ ' ', 0x80, 0xfe };
    try std.testing.expectEqualSlices(u8, &expected, actual);
    try std.testing.expect(containsSecret(&input));

    const clean = [_]u8{ 0xff, 0x00, 0xfe, 'a', 'b', 'c' };
    const untouched = try redact(std.testing.allocator, &clean);
    defer std.testing.allocator.free(untouched);
    try std.testing.expectEqualSlices(u8, &clean, untouched);
    try std.testing.expect(!containsSecret(&clean));
}

test "empty input has no secrets and redacts to empty" {
    try std.testing.expect(!containsSecret(""));
    const actual = try redact(std.testing.allocator, "");
    defer std.testing.allocator.free(actual);
    try std.testing.expectEqualStrings("", actual);
}

fn redactForOomTest(allocator: std.mem.Allocator, input: []const u8) !void {
    const actual = try redact(allocator, input);
    defer allocator.free(actual);
    try std.testing.expectEqualStrings(
        "password=[REDACTED:credential] key=[REDACTED:api_key]",
        actual,
    );
}

test "redact propagates allocation failures without leaks" {
    try std.testing.checkAllAllocationFailures(
        std.testing.allocator,
        redactForOomTest,
        .{"password=hunter2 key=sk-abcdefghijklmnopqrst"},
    );
}

test "large input with many secrets stays linear and correct" {
    const unit = "prefix password=hunter2 suffix AKIAIOSFODNN7EXAMPLE ";
    var input: std.array_list.Managed(u8) = .init(std.testing.allocator);
    defer input.deinit();
    var count: usize = 0;
    while (count < 2000) : (count += 1) {
        try input.appendSlice(unit);
    }
    const actual = try redact(std.testing.allocator, input.items);
    defer std.testing.allocator.free(actual);
    try std.testing.expect(std.mem.indexOf(u8, actual, "hunter2") == null);
    try std.testing.expect(std.mem.indexOf(u8, actual, "AKIAIOSFODNN7EXAMPLE") == null);
    var placeholders: usize = 0;
    var pos: usize = 0;
    while (std.mem.indexOfPos(u8, actual, pos, "[REDACTED:credential]")) |found| {
        placeholders += 1;
        pos = found + 1;
    }
    try std.testing.expectEqual(@as(usize, 2000), placeholders);
}
