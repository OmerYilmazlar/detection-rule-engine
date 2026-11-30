const std = @import("std");
pub const Value = std.json.Value;
pub const Op = enum { eq, neq, contains, starts_with, ends_with, exists, gt, gte, lt, lte };
pub const Condition = struct { field: []const u8, op: Op, value: Value = .null, ignore_case: bool = false };
pub const Step = struct { all: []const Condition };
pub const Rule = struct {
    id: []const u8,
    title: []const u8,
    severity: enum { low, medium, high, critical },
    group_by: []const []const u8 = &.{"pid"},
    window_ms: u64,
    steps: []const Step,
};
pub const RuleSet = struct { version: u32, rules: []const Rule };
pub const Evidence = struct { line: u64, timestamp_unix_100ns: i64 };
pub const Alert = struct {
    schema_version: u8 = 1,
    rule_id: []const u8,
    title: []const u8,
    severity: []const u8,
    group_by: []const []const u8,
    group_values: Value,
    matched_events: []const Evidence,
};
const State = struct { rule: usize, key: []const u8, count: usize, evidence: [16]Evidence };
pub const Stats = struct {
    events: u64 = 0,
    alerts: u64 = 0,
    expired_states: u64 = 0,
    missing_group: u64 = 0,
    peak_states: usize = 0,
};

pub fn validate(set: RuleSet) !void {
    if (set.version != 1) return error.UnsupportedRuleVersion;
    if (set.rules.len == 0 or set.rules.len > 256) return error.InvalidRuleCount;
    for (set.rules, 0..) |r, i| {
        if (r.id.len == 0 or r.id.len > 128 or r.title.len == 0 or r.title.len > 512) return error.InvalidRuleIdentity;
        for (set.rules[0..i]) |prior| if (std.mem.eql(u8, r.id, prior.id)) return error.DuplicateRuleId;
        if (r.steps.len == 0 or r.steps.len > 16) return error.InvalidStepCount;
        if (r.window_ms == 0 or r.window_ms > 86400000) return error.InvalidWindow;
        if (r.group_by.len == 0 or r.group_by.len > 8) return error.InvalidGrouping;
        for (r.group_by, 0..) |f, j| {
            try validPath(f);
            for (r.group_by[0..j]) |prior| if (std.mem.eql(u8, prior, f)) return error.DuplicateGroupField;
        }
        for (r.steps) |s| {
            if (s.all.len == 0 or s.all.len > 32) return error.InvalidConditionCount;
            for (s.all) |cond| {
                try validPath(cond.field);
                switch (cond.op) {
                    .contains, .starts_with, .ends_with => if (cond.value != .string or cond.value.string.len == 0) return error.ExpectedNonemptyString,
                    .gt, .gte, .lt, .lte => if (cond.value != .integer) return error.ExpectedInteger,
                    .exists => if (cond.value != .bool) return error.ExpectedBoolean,
                    .eq, .neq => if (cond.value != .string and cond.value != .integer and cond.value != .bool) return error.ExpectedScalar,
                }
                if (cond.ignore_case and cond.value != .string) return error.InvalidCaseOption;
                if (cond.value == .string and cond.value.string.len > 4096) return error.ConditionTooLong;
            }
        }
    }
}

fn validPath(path: []const u8) !void {
    if (path.len == 0 or path.len > 256) return error.InvalidFieldPath;
    var parts = std.mem.splitScalar(u8, path, '.');
    while (parts.next()) |part| if (part.len == 0) return error.InvalidFieldPath;
}

// pid is a normalized alias; explicit process_id/header_pid still address exact fields.
// fields.Name works with both ordinary objects and the ETW collector's named-field array.
pub fn lookup(event: Value, path: []const u8) ?Value {
    if (std.mem.eql(u8, path, "pid") and event == .object) {
        for ([_][]const u8{ "process_id", "pid", "header_pid" }) |key| {
            if (event.object.get(key)) |v| if (v != .null) return v;
        }
        return null;
    }
    var current = event;
    var parts = std.mem.splitScalar(u8, path, '.');
    while (parts.next()) |part| {
        if (current == .object) {
            current = current.object.get(part) orelse return null;
        } else if (current == .array) {
            var found: ?Value = null;
            for (current.array.items) |item| {
                if (item != .object) continue;
                const name = item.object.get("name") orelse continue;
                if (name == .string and std.mem.eql(u8, name.string, part)) {
                    // Ambiguous duplicate field names never produce a match.
                    if (found != null) return null;
                    found = item.object.get("value") orelse return null;
                }
            }
            current = found orelse return null;
        } else return null;
    }
    return if (current == .null) null else current;
}

fn equal(a: Value, b: Value, ignore_case: bool) bool {
    return switch (a) {
        .string => b == .string and (if (ignore_case) std.ascii.eqlIgnoreCase(a.string, b.string) else std.mem.eql(u8, a.string, b.string)),
        .integer => b == .integer and a.integer == b.integer,
        .bool => b == .bool and a.bool == b.bool,
        else => false,
    };
}

fn stringMatch(haystack: []const u8, needle: []const u8, op: Op, ignore_case: bool) bool {
    if (haystack.len < needle.len) return false;
    if (op == .starts_with) return if (ignore_case) std.ascii.eqlIgnoreCase(haystack[0..needle.len], needle) else std.mem.startsWith(u8, haystack, needle);
    if (op == .ends_with) return if (ignore_case) std.ascii.eqlIgnoreCase(haystack[haystack.len - needle.len ..], needle) else std.mem.endsWith(u8, haystack, needle);
    if (!ignore_case) return std.mem.indexOf(u8, haystack, needle) != null;
    for (0..haystack.len - needle.len + 1) |i| if (std.ascii.eqlIgnoreCase(haystack[i..][0..needle.len], needle)) return true;
    return false;
}

pub fn matches(step: Step, event: Value) bool {
    for (step.all) |cond| {
        const got = lookup(event, cond.field);
        if (cond.op == .exists) {
            if ((got != null) != cond.value.bool) return false;
            continue;
        }
        const actual = got orelse return false; // Missing does not satisfy neq.
        const ok = switch (cond.op) {
            .eq => equal(actual, cond.value, cond.ignore_case),
            .neq => switch (actual) {
                .string, .integer, .bool => std.meta.activeTag(actual) == std.meta.activeTag(cond.value) and !equal(actual, cond.value, cond.ignore_case),
                else => false,
            },
            .contains, .starts_with, .ends_with => actual == .string and stringMatch(actual.string, cond.value.string, cond.op, cond.ignore_case),
            .gt => actual == .integer and actual.integer > cond.value.integer,
            .gte => actual == .integer and actual.integer >= cond.value.integer,
            .lt => actual == .integer and actual.integer < cond.value.integer,
            .lte => actual == .integer and actual.integer <= cond.value.integer,
            .exists => unreachable,
        };
        if (!ok) return false;
    }
    return true;
}

pub fn timestamp(event: Value) !i64 {
    if (event != .object) return error.ExpectedEventObject;
    if (event.object.get("timestamp_unix_100ns")) |v| {
        if (v != .integer) return error.ExpectedIntegerTimestamp;
        return v.integer;
    }
    if (event.object.get("timestamp_ms")) |v| {
        if (v != .integer) return error.ExpectedIntegerTimestamp;
        return std.math.mul(i64, v.integer, 10000) catch error.TimestampOverflow;
    }
    return error.MissingTimestamp;
}

pub const Engine = struct {
    allocator: std.mem.Allocator,
    rules: []const Rule,
    max_states: usize,
    states: std.ArrayList(State) = .empty,
    stats: Stats = .{},
    per_rule: []u64,
    previous_time: ?i64 = null,

    pub fn init(a: std.mem.Allocator, set: RuleSet, max_states: usize) !Engine {
        try validate(set);
        if (max_states == 0 or max_states > 1000000) return error.InvalidStateLimit;
        const counts = try a.alloc(u64, set.rules.len);
        @memset(counts, 0);
        return .{ .allocator = a, .rules = set.rules, .max_states = max_states, .per_rule = counts };
    }

    pub fn deinit(self: *Engine) void {
        for (self.states.items) |s| self.allocator.free(s.key);
        self.states.deinit(self.allocator);
        self.allocator.free(self.per_rule);
    }

    fn add(self: *Engine, state: State) !void {
        if (self.states.items.len >= self.max_states) return error.StateLimitExceeded;
        var saved = state;
        saved.key = try self.allocator.dupe(u8, state.key);
        errdefer self.allocator.free(saved.key);
        try self.states.append(self.allocator, saved);
        self.stats.peak_states = @max(self.stats.peak_states, self.states.items.len);
    }

    fn alert(self: *Engine, state: State, temp: std.mem.Allocator, sink: anytype) !void {
        const r = self.rules[state.rule];
        const parsed = try std.json.parseFromSlice(Value, temp, state.key, .{});
        defer parsed.deinit();
        try sink.write(Alert{ .rule_id = r.id, .title = r.title, .severity = @tagName(r.severity), .group_by = r.group_by, .group_values = parsed.value, .matched_events = state.evidence[0..state.count] });
        self.stats.alerts += 1;
        self.per_rule[state.rule] += 1;
    }

    pub fn feed(self: *Engine, event: Value, line: u64, temp: std.mem.Allocator, sink: anytype) !void {
        const now = try timestamp(event);
        if (self.previous_time) |prev| if (now < prev) return error.OutOfOrderTimestamp;
        self.previous_time = now;
        self.stats.events += 1;
        // Stable compaction avoids quadratic array shifting when many states expire.
        var retained: usize = 0;
        for (self.states.items) |s| {
            const age = @as(i128, now) - s.evidence[0].timestamp_unix_100ns;
            if (age > @as(i128, self.rules[s.rule].window_ms) * 10000) {
                self.allocator.free(s.key);
                self.stats.expired_states += 1;
            } else {
                self.states.items[retained] = s;
                retained += 1;
            }
        }
        self.states.items.len = retained;
        for (self.rules, 0..) |rule, ri| {
            var values = std.json.Array.init(temp);
            var missing = false;
            for (rule.group_by) |field| {
                const v = lookup(event, field) orelse {
                    missing = true;
                    break;
                };
                if (v != .string and v != .integer and v != .bool) return error.InvalidGroupValue;
                if (v == .string and v.string.len > 4096) return error.GroupValueTooLong;
                try values.append(v);
            }
            if (missing) {
                self.stats.missing_group += 1;
                continue;
            }
            const key = try std.json.Stringify.valueAlloc(temp, Value{ .array = values }, .{});
            if (key.len > 8192) return error.GroupKeyTooLong;
            // Only states existing before this event can advance: one event cannot
            // satisfy two sequence steps. Retain prefixes to enumerate overlapping paths.
            const before = self.states.items.len;
            for (0..before) |si| {
                const s = self.states.items[si];
                if (s.rule != ri or !std.mem.eql(u8, s.key, key) or !matches(rule.steps[s.count], event)) continue;
                var next = s;
                next.evidence[next.count] = .{ .line = line, .timestamp_unix_100ns = now };
                next.count += 1;
                if (next.count == rule.steps.len) try self.alert(next, temp, sink) else try self.add(next);
            }
            if (matches(rule.steps[0], event)) {
                var first = State{ .rule = ri, .key = key, .count = 1, .evidence = undefined };
                first.evidence[0] = .{ .line = line, .timestamp_unix_100ns = now };
                if (rule.steps.len == 1) try self.alert(first, temp, sink) else try self.add(first);
            }
        }
    }
};

const TestSink = struct {
    count: usize = 0,
    last: [16]Evidence = undefined,
    len: usize = 0,
    pub fn write(self: *TestSink, alert_value: Alert) !void {
        self.count += 1;
        self.len = alert_value.matched_events.len;
        @memcpy(self.last[0..self.len], alert_value.matched_events);
    }
};
const seq_rules =
    \\{"version":1,"rules":[{"id":"SEQ","title":"Sequence","severity":"high","window_ms":1000,"steps":[{"all":[{"field":"kind","op":"eq","value":"A"}]},{"all":[{"field":"kind","op":"eq","value":"B"}]},{"all":[{"field":"kind","op":"eq","value":"C"}]}]}]}
;
fn feedText(e: *Engine, text: []const u8, line: u64, sink: *TestSink) !void {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const parsed = try std.json.parseFromSlice(Value, arena.allocator(), text, .{});
    try e.feed(parsed.value, line, arena.allocator(), sink);
}

test "overlapping paths preserve alternatives; groups stay isolated; inclusive window" {
    const parsed = try std.json.parseFromSlice(RuleSet, std.testing.allocator, seq_rules, .{});
    defer parsed.deinit();
    var e = try Engine.init(std.testing.allocator, parsed.value, 100);
    defer e.deinit();
    var sink: TestSink = .{};
    try feedText(&e, "{\"timestamp_ms\":0,\"pid\":1,\"kind\":\"A\"}", 1, &sink);
    try feedText(&e, "{\"timestamp_ms\":100,\"pid\":2,\"kind\":\"B\"}", 2, &sink);
    try feedText(&e, "{\"timestamp_ms\":200,\"pid\":1,\"kind\":\"B\"}", 3, &sink);
    try feedText(&e, "{\"timestamp_ms\":500,\"pid\":1,\"kind\":\"B\"}", 4, &sink);
    try feedText(&e, "{\"timestamp_ms\":1000,\"pid\":1,\"kind\":\"C\"}", 5, &sink);
    try std.testing.expectEqual(@as(usize, 2), sink.count);
    try std.testing.expectEqual(@as(u64, 4), sink.last[1].line);
    try feedText(&e, "{\"timestamp_ms\":1001,\"pid\":1,\"kind\":\"C\"}", 6, &sink);
    try std.testing.expectEqual(@as(usize, 2), sink.count);
    try std.testing.expectEqual(@as(usize, 0), e.states.items.len);
}

test "time order, resource bound and missing timestamps fail explicitly" {
    const parsed = try std.json.parseFromSlice(RuleSet, std.testing.allocator, seq_rules, .{});
    defer parsed.deinit();
    var e = try Engine.init(std.testing.allocator, parsed.value, 1);
    defer e.deinit();
    var sink: TestSink = .{};
    try feedText(&e, "{\"timestamp_ms\":10,\"pid\":1,\"kind\":\"A\"}", 1, &sink);
    try std.testing.expectError(error.OutOfOrderTimestamp, feedText(&e, "{\"timestamp_ms\":9,\"pid\":1}", 2, &sink));
    try std.testing.expectError(error.MissingTimestamp, feedText(&e, "{\"pid\":1}", 3, &sink));
    try std.testing.expectError(error.StateLimitExceeded, feedText(&e, "{\"timestamp_ms\":11,\"pid\":1,\"kind\":\"A\"}", 4, &sink));
}

test "typed conditions, absent neq, ETW named fields and pid alias" {
    const parsed = try std.json.parseFromSlice(Value, std.testing.allocator,
        \\{"process_id":42,"header_pid":999,"fields":[{"name":"ImageName","value":"C:\\TOOLS\\PowerShell.EXE"}],"n":12}
    , .{});
    defer parsed.deinit();
    const event = parsed.value;
    try std.testing.expectEqual(@as(i64, 42), lookup(event, "pid").?.integer);
    try std.testing.expect(matches(.{ .all = &.{ .{ .field = "fields.ImageName", .op = .ends_with, .value = .{ .string = "powershell.exe" }, .ignore_case = true }, .{ .field = "n", .op = .gte, .value = .{ .integer = 12 } } } }, event));
    try std.testing.expect(!matches(.{ .all = &.{.{ .field = "absent", .op = .neq, .value = .{ .string = "x" } }} }, event));
    try std.testing.expect(!matches(.{ .all = &.{.{ .field = "n", .op = .eq, .value = .{ .string = "12" } }} }, event));
    try std.testing.expect(matches(.{ .all = &.{.{ .field = "absent", .op = .exists, .value = .{ .bool = false } }} }, event));
}

test "one event cannot satisfy two steps; equal timestamps keep input order" {
    const text =
        \\{"version":1,"rules":[{"id":"SAME","title":"Repeated event","severity":"low","window_ms":1,"steps":[{"all":[{"field":"kind","op":"eq","value":"A"}]},{"all":[{"field":"kind","op":"eq","value":"A"}]}]}]}
    ;
    const parsed = try std.json.parseFromSlice(RuleSet, std.testing.allocator, text, .{});
    defer parsed.deinit();
    var e = try Engine.init(std.testing.allocator, parsed.value, 100);
    defer e.deinit();
    var sink: TestSink = .{};
    try feedText(&e, "{\"timestamp_ms\":0,\"pid\":1,\"kind\":\"A\"}", 1, &sink);
    try std.testing.expectEqual(@as(usize, 0), sink.count);
    try feedText(&e, "{\"timestamp_ms\":0,\"pid\":1,\"kind\":\"A\"}", 2, &sink);
    try std.testing.expectEqual(@as(usize, 1), sink.count);
    try std.testing.expectEqual(@as(u64, 1), sink.last[0].line);
    try std.testing.expectEqual(@as(u64, 2), sink.last[1].line);
}

test "validation rejects bad operators, duplicate IDs and empty conditions" {
    const cond = Condition{ .field = "pid", .op = .gt, .value = .{ .string = "10" } };
    const r = Rule{ .id = "BAD", .title = "Bad", .severity = .low, .window_ms = 100, .steps = &.{.{ .all = &.{cond} }} };
    try std.testing.expectError(error.ExpectedInteger, validate(.{ .version = 1, .rules = &.{r} }));
    var good = r;
    good.steps = &.{.{ .all = &.{.{ .field = "pid", .op = .exists, .value = .{ .bool = true } }} }};
    try std.testing.expectError(error.DuplicateRuleId, validate(.{ .version = 1, .rules = &.{ good, good } }));
    good.steps = &.{.{ .all = &.{} }};
    try std.testing.expectError(error.InvalidConditionCount, validate(.{ .version = 1, .rules = &.{good} }));
}

test "group keys cannot collide through delimiters or scalar types" {
    const text =
        \\{"version":1,"rules":[{"id":"GROUP","title":"Groups","severity":"low","group_by":["host","pid"],"window_ms":1000,"steps":[{"all":[{"field":"kind","op":"eq","value":"A"}]},{"all":[{"field":"kind","op":"eq","value":"B"}]}]}]}
    ;
    const parsed = try std.json.parseFromSlice(RuleSet, std.testing.allocator, text, .{});
    defer parsed.deinit();
    var e = try Engine.init(std.testing.allocator, parsed.value, 100);
    defer e.deinit();
    var sink: TestSink = .{};
    try feedText(&e, "{\"timestamp_ms\":0,\"host\":\"a|b\",\"pid\":\"c\",\"kind\":\"A\"}", 1, &sink);
    try feedText(&e, "{\"timestamp_ms\":1,\"host\":\"a\",\"pid\":\"b|c\",\"kind\":\"B\"}", 2, &sink);
    try feedText(&e, "{\"timestamp_ms\":2,\"host\":\"x\",\"pid\":1,\"kind\":\"A\"}", 3, &sink);
    try feedText(&e, "{\"timestamp_ms\":3,\"host\":\"x\",\"pid\":\"1\",\"kind\":\"B\"}", 4, &sink);
    try std.testing.expectEqual(@as(usize, 0), sink.count);
    try feedText(&e, "{\"timestamp_ms\":4,\"host\":\"a|b\",\"pid\":\"c\",\"kind\":\"B\"}", 5, &sink);
    try std.testing.expectEqual(@as(usize, 1), sink.count);
    try feedText(&e, "{\"timestamp_ms\":5,\"pid\":1,\"kind\":\"A\"}", 6, &sink);
    try std.testing.expectEqual(@as(u64, 1), e.stats.missing_group);
}

test "100ns precision preserved and milliseconds cannot overflow" {
    const parsed = try std.json.parseFromSlice(Value, std.testing.allocator, "{\"timestamp_ms\":9223372036854775807}", .{});
    defer parsed.deinit();
    try std.testing.expectError(error.TimestampOverflow, timestamp(parsed.value));
    const ticks = try std.json.parseFromSlice(Value, std.testing.allocator, "{\"timestamp_unix_100ns\":9007199254740993,\"timestamp_ms\":0}", .{});
    defer ticks.deinit();
    try std.testing.expectEqual(@as(i64, 9007199254740993), try timestamp(ticks.value));
}
