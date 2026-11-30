const std = @import("std");
const engine = @import("engine.zig");
const a = std.heap.page_allocator;
const Options = struct {
    rules: ?[]const u8 = null,
    input: ?[]const u8 = null,
    output: []const u8 = "alerts.jsonl",
    max_states: usize = 10000,
    validate_only: bool = false,
    fail_on_alert: bool = false,
};
fn usage() void {
    std.debug.print(
        \\Detection Rule Engine - Zig 0.15.2
        \\  ruleengine --rules rules.json --input events.jsonl --out alerts.jsonl
        \\             [--max-states 10000] [--fail-on-alert]
        \\  ruleengine --rules rules.json --validate
        \\Input must be timestamp-ordered JSONL. Existing outputs are protected.
        \\Exit: 0 success, 1 error/incomplete analysis, 2 alerts with --fail-on-alert.
        \\
    , .{});
}
fn parse(args: []const []const u8) !Options {
    var o: Options = .{};
    var i: usize = 1;
    while (i < args.len) : (i += 1) {
        const arg = args[i];
        if (std.mem.eql(u8, arg, "--validate")) {
            o.validate_only = true;
            continue;
        }
        if (std.mem.eql(u8, arg, "--fail-on-alert")) {
            o.fail_on_alert = true;
            continue;
        }
        if (i + 1 >= args.len) return error.MissingOptionValue;
        i += 1;
        const v = args[i];
        if (v.len == 0) return error.EmptyOptionValue;
        if (std.mem.eql(u8, arg, "--rules")) o.rules = v else if (std.mem.eql(u8, arg, "--input")) o.input = v else if (std.mem.eql(u8, arg, "--out")) o.output = v else if (std.mem.eql(u8, arg, "--max-states")) o.max_states = try std.fmt.parseInt(usize, v, 10) else return error.UnknownOption;
    }
    if (o.rules == null) return error.MissingRules;
    if (!o.validate_only and o.input == null) return error.MissingInput;
    if (o.max_states == 0 or o.max_states > 1000000) return error.InvalidStateLimit;
    return o;
}

const Sink = struct {
    file: std.fs.File,
    scratch: []u8,
    pub fn write(self: *Sink, alert: engine.Alert) !void {
        var fixed = std.heap.FixedBufferAllocator.init(self.scratch);
        const json = try std.json.Stringify.valueAlloc(fixed.allocator(), alert, .{});
        try self.file.writeAll(json);
        try self.file.writeAll("\n");
    }
};
const RuleCount = struct { id: []const u8, alerts: u64 };
const Summary = struct {
    schema_version: u8 = 1,
    completed: bool,
    input: []const u8,
    rules_file: []const u8,
    stats: engine.Stats,
    pending_states: usize,
    max_states: usize,
    rule_counts: []const RuleCount,
    error_name: ?[]const u8,
    error_line: ?u64,
};

pub fn main() void {
    const exit_code = run() catch |err| {
        std.debug.print("Error: {s}\n", .{@errorName(err)});
        std.process.exit(1);
    };
    if (exit_code != 0) std.process.exit(exit_code);
}

fn run() !u8 {
    const args = try std.process.argsAlloc(a);
    defer std.process.argsFree(a, args);
    if (args.len == 1 or (args.len == 2 and std.mem.eql(u8, args[1], "--help"))) {
        usage();
        return 0;
    }
    const opts = parse(args) catch |err| {
        usage();
        return err;
    };
    const rule_text = try std.fs.cwd().readFileAlloc(a, opts.rules.?, 4 * 1024 * 1024);
    defer a.free(rule_text);
    const parsed = try std.json.parseFromSlice(engine.RuleSet, a, rule_text, .{ .allocate = .alloc_always, .max_value_len = 4 * 1024 * 1024 });
    defer parsed.deinit();
    var matcher = try engine.Engine.init(a, parsed.value, opts.max_states);
    defer matcher.deinit();
    if (opts.validate_only) {
        std.debug.print("Valid: {d} rules.\n", .{parsed.value.rules.len});
        return 0;
    }
    const input = try std.fs.cwd().openFile(opts.input.?, .{});
    defer input.close();
    const output = try std.fs.cwd().createFile(opts.output, .{ .exclusive = true });
    defer output.close();
    const summary_path = try std.fmt.allocPrint(a, "{s}.summary.json", .{opts.output});
    defer a.free(summary_path);
    const summary_file = try std.fs.cwd().createFile(summary_path, .{ .exclusive = true });
    defer summary_file.close();
    const alert_scratch = try a.alloc(u8, 256 * 1024);
    defer a.free(alert_scratch);
    var sink = Sink{ .file = output, .scratch = alert_scratch };
    var current_line: u64 = 1;
    var failure: ?anyerror = null;
    scan(input, &matcher, &sink, &current_line) catch |err| {
        failure = err;
    };
    const counts = try a.alloc(RuleCount, matcher.rules.len);
    defer a.free(counts);
    for (matcher.rules, 0..) |r, i| counts[i] = .{ .id = r.id, .alerts = matcher.per_rule[i] };
    const report = Summary{
        .completed = failure == null,
        .input = opts.input.?,
        .rules_file = opts.rules.?,
        .stats = matcher.stats,
        .pending_states = matcher.states.items.len,
        .max_states = opts.max_states,
        .rule_counts = counts,
        .error_name = if (failure) |err| @errorName(err) else null,
        .error_line = if (failure != null) current_line else null,
    };
    const json = try std.json.Stringify.valueAlloc(a, report, .{ .whitespace = .indent_2 });
    defer a.free(json);
    try summary_file.writeAll(json);
    try summary_file.writeAll("\n");
    std.debug.print("Processed {d} events; emitted {d} alerts.\nOutput: {s}\nSummary: {s}\n", .{ matcher.stats.events, matcher.stats.alerts, opts.output, summary_path });
    if (failure) |err| {
        std.debug.print("Analysis incomplete at input line {d}.\n", .{current_line});
        return err;
    }
    return if (opts.fail_on_alert and matcher.stats.alerts > 0) 2 else 0;
}

fn processLine(bytes: []const u8, matcher: *engine.Engine, sink: *Sink, line: u64, scratch: []u8) !void {
    var text = std.mem.trim(u8, bytes, " \t\r");
    if (line == 1 and std.mem.startsWith(u8, text, "\xef\xbb\xbf")) text = text[3..];
    if (text.len == 0) return;
    var fixed = std.heap.FixedBufferAllocator.init(scratch);
    const temp = fixed.allocator();
    const parsed = try std.json.parseFromSlice(engine.Value, temp, text, .{ .max_value_len = 1024 * 1024 });
    try matcher.feed(parsed.value, line, temp, sink);
}

fn scan(input: std.fs.File, matcher: *engine.Engine, sink: *Sink, line: *u64) !void {
    const scratch = try a.alloc(u8, 16 * 1024 * 1024);
    defer a.free(scratch);
    var pending: std.ArrayList(u8) = .empty;
    defer pending.deinit(a);
    var buffer: [65536]u8 = undefined;
    while (true) {
        const n = try input.read(&buffer);
        if (n == 0) break;
        var start: usize = 0;
        for (buffer[0..n], 0..) |b, i| {
            if (b != '\n') continue;
            if (pending.items.len + i - start > 1024 * 1024) return error.LineTooLong;
            try pending.appendSlice(a, buffer[start..i]);
            try processLine(pending.items, matcher, sink, line.*, scratch);
            pending.clearRetainingCapacity();
            line.* += 1;
            start = i + 1;
        }
        if (pending.items.len + n - start > 1024 * 1024) return error.LineTooLong;
        try pending.appendSlice(a, buffer[start..n]);
    }
    if (pending.items.len > 0) try processLine(pending.items, matcher, sink, line.*, scratch);
}

test {
    _ = engine;
}
