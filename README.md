# Detection Rule Engine (Zig)

`ruleengine` runs configurable detection rules against timestamp-ordered JSONL
events. Rules can match a single event or an ordered sequence correlated by process,
host, target, or other fields within a time window. Every alert includes the exact
input line numbers that satisfied its steps.

Built and tested with **Zig 0.15.2**, **Windows x64**. No administrator privileges,
network access, external packages, or running services are required. This project
analyzes supplied data; it does not collect system telemetry itself.

## Build and run

From this folder in PowerShell:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\build.ps1
.\ruleengine.exe --rules .\rules_default.json --validate
.\ruleengine.exe --rules .\rules_default.json --input .\samples\suspicious.jsonl --out .\alerts.jsonl
```

The suspicious sample produces three alerts. The benign sample produces none:

```powershell
.\ruleengine.exe --rules .\rules_default.json --input .\samples\benign.jsonl --out .\alerts-benign.jsonl
```

`build.ps1` produces `ruleengine.exe` in ReleaseSafe mode and keeps compiler caches
inside the project. `ExecutionPolicy Bypass` affects only the launched PowerShell
process. A direct build is also available:

```powershell
zig build-exe .\ruleengine.zig -target x86_64-windows-gnu -O ReleaseSafe '-femit-bin=ruleengine.exe' --cache-dir .zig-cache --global-cache-dir .zig-global-cache
```

## Default rules

| Rule | Behavior | Required telemetry |
| --- | --- | --- |
| `DRE-REMOTE-THREAD` | Matches a `CreateRemoteThread` API event | API-level events with `api` and `pid` |
| `DRE-INJECTION-SEQUENCE` | Matches `WriteProcessMemory` then `CreateRemoteThread` within 5 seconds, with the same process and target | API-level events with `api`, `pid`, and `target_pid` |
| `DRE-SCRIPT-HOST-IMAGE` | Matches a PowerShell process start followed by an image load from a temporary directory within 10 seconds | Process/image events with `kind`, subject PID, and `fields.ImageName` |

These are transparent example detections, not proof of malicious behavior. Legitimate
debuggers and administrative tools can match them. Severity is a rule author's
label, not a calibrated probability. Tune rules and validate against your own data.

## Use ETW collector output

```powershell
.\ruleengine.exe --rules .\rules_default.json --input '..\ETW Telemetry Collector\events-live.jsonl' --out .\alerts-etw.jsonl
```

The ETW project's `timestamp_unix_100ns`, `kind`, subject PID, and named-field array
are understood directly. The first two rules need API telemetry that the ETW
Kernel-Process provider does not supply. They remain inactive on those records;
the process/image rule uses the fields that provider can supply.

The included ETW fixture sample contains test messages, so it parses successfully
and produces zero default-rule alerts. That compatibility check is part of the
test suite when the sibling project is present.

## Input contract

Input is UTF-8 JSONL: one JSON object per line. CRLF, blank lines, a first-line UTF-8
BOM, records spanning read buffers, and a final line without a newline are supported.

Each event must contain an integer timestamp:

- `timestamp_unix_100ns`: signed 64-bit ticks since the Unix epoch; preferred if
  both timestamp fields are present.
- Or `timestamp_ms`: signed Unix milliseconds, converted with overflow checking.

Input must be globally nondecreasing by timestamp. Equal timestamps retain input
line order. A late event stops analysis with `OutOfOrderTimestamp`; the program
does not reorder or silently discard it. Merge and order multi-source logs before
analysis. Missing timestamps and malformed records also stop with a line number.

Example API event:

```json
{"timestamp_ms":1000,"pid":4120,"target_pid":5560,"api":"WriteProcessMemory"}
```

Example ETW-shaped event:

```json
{"timestamp_unix_100ns":20000000,"process_id":9000,"header_pid":4,"kind":"process_start","fields":[{"name":"ImageName","value":"C:\\Windows\\powershell.exe","encoding":"utf8"}]}
```

These small timestamps are synthetic sample values. Real data should use actual
Unix timestamps in the documented units. Source line numbers include blank lines.

## Rule format

A rule file contains `version: 1` and a nonempty `rules` array. Each rule has a unique
`id`, a `title`, a severity (`low`, `medium`, `high`, or `critical`), `window_ms`, and
one or more ordered `steps`. `group_by` defaults to `["pid"]`.

```json
{
  "version": 1,
  "rules": [{
    "id": "EXAMPLE-SEQUENCE",
    "title": "Write then remote thread",
    "severity": "high",
    "group_by": ["pid", "target_pid"],
    "window_ms": 5000,
    "steps": [
      {"all": [{"field": "api", "op": "eq", "value": "WriteProcessMemory"}]},
      {"all": [{"field": "api", "op": "eq", "value": "CreateRemoteThread"}]}
    ]
  }]
}
```

All conditions in a step must match the same event. A single-step rule emits one
alert for each matching event with all required grouping fields. Unknown rule
properties, unknown operators, invalid value types, and duplicate IDs are errors.
Use `--validate` to check rules without creating output.

### Field access and types

- Dot paths traverse nested objects: `user.name`, `network.destination_port`.
- `fields.ImageName` also searches the ETW collector's named-field array. Duplicate
  matching names are treated as ambiguous/missing.
- `pid` is an alias: first non-null `process_id`, then `pid`, then `header_pid`.
  Explicit `header_pid` accesses only that field.
- Missing and null values are treated as absent.
- Strings, integers, and booleans are distinct. `42` does not equal `"42"`.
- ETW named-field values remain strings, matching the collector's schema. Use a
  string comparison for those values; numeric comparisons require a JSON integer.
- Floating-point comparison, regex, array indexing, literal dotted key names,
  aggregation, and negative/absence sequence steps are not implemented.

| Operator | Value type | Meaning |
| --- | --- | --- |
| `eq`, `neq` | String, integer, boolean | Typed equality or inequality |
| `contains`, `starts_with`, `ends_with` | Nonempty string | String comparison |
| `gt`, `gte`, `lt`, `lte` | Integer | Numeric comparison |
| `exists` | Boolean | Whether the field has a non-null value |

`ignore_case: true` enables ASCII-insensitive string comparison; Unicode case
folding is not performed. `neq` requires the field to exist with the same scalar
type as the rule value. Use `exists: false` to explicitly match an absent field.

### Sequence semantics

- Every step uses a distinct, later input event. One event cannot satisfy two
  steps in the same sequence, even if their conditions are identical.
- Unrelated events may occur between steps.
- All matched events have identical typed `group_by` values. Missing grouping
  fields skip that rule for the event; arrays/objects as group values are errors.
- The window runs from the first matched event to the last, with an inclusive
  boundary. A 5000 ms window includes a final event exactly 5000 ms later.
- All matching ordered paths are retained, including overlaps. `A, B, B, C` can
  produce two `A -> B -> C` alerts. Completed paths do not consume their prefixes.
- An event can finish one sequence and start another. At EOF, incomplete sequences
  remain pending and do not emit alerts.
- Group values are serialized as a JSON array, avoiding delimiter collisions and
  preserving type distinctions. Group-key strings are compared case-sensitively.

For multi-host input, include a host identifier in `group_by` to avoid correlating
the same PID across machines. PIDs can be reused; include a stable process identity
when your telemetry supplies one. The engine does not infer process lifetimes.

## Output and exit codes

The selected output is JSONL alerts. `<output>.summary.json` includes:

- `completed`, error name and input line on failure.
- Processed event count, alert count, per-rule counts, expired and pending states.
- Peak active states and the configured state limit.
- `missing_group`: number of rule/event pairs skipped for missing grouping fields.

Alerts include rule identity/severity, grouping fields and values, and ordered
`matched_events` with original input line numbers and 100ns timestamps. No event
body or inferred attack evidence is invented. `samples/expected_alerts.jsonl`
contains the expected results for the suspicious fixture.

Existing output and summary files are never overwritten. If processing stops
midway, any alerts already written remain valid partial results, but the summary
has `completed: false`. Do not treat that as a completed scan with no findings.

| Exit code | Meaning |
| --- | --- |
| `0` | Successful validation or completed analysis |
| `1` | Invalid input/rules, IO error, or incomplete analysis |
| `2` | Completed analysis found alerts and `--fail-on-alert` was requested |

```powershell
.\ruleengine.exe --rules .\rules_default.json --input .\samples\suspicious.jsonl --out .\alerts-gate.jsonl --fail-on-alert
```

Timestamps in alerts are exact JSON integers. Use an integer-preserving JSON reader;
JavaScript `Number` cannot represent all 100ns timestamps exactly.

## Resource limits

- Rule file: 4 MiB; 1–256 rules; 1–16 steps per rule; 1–32 conditions per step.
- Window: 1–86,400,000 milliseconds. Grouping: 1–8 fields; serialized key at most 8 KiB.
- Input line: at most 1 MiB. Input is streamed using a 64 KiB read buffer.
- Per-event scratch space: 16 MiB; per-alert serialization space: 256 KiB.
- Default active sequence-state limit: 10,000, adjustable with `--max-states`
  from 1 to 1,000,000. Higher limits can use substantial memory.

Reaching a limit fails explicitly with an incomplete summary. State is not silently
evicted to hide resource exhaustion. Matching scans active states; broad overlapping
rules can grow state rapidly. No production throughput claim is made.

## Tests

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\test.ps1
```

The script builds the executable, runs unit tests, and checks suspicious/benign
fixtures, exact evidence lines, ETW compatibility, output protection, malformed
JSON, invalid rules, event ordering, state limits, oversized lines, read-buffer
boundaries, and exit codes. Every run retains artifacts in a unique `.validation`
folder. See `VALIDATION.md` for the observed results.

## Files

- `engine.zig`: rule schema/validation, field matching, sequence state, unit tests.
- `ruleengine.zig`: CLI, streaming JSONL input, alert output, completion summaries.
- `rules_default.json`: three editable example rules.
- `samples/`: synthetic positive/negative inputs and expected alerts.
- `build.ps1`, `test.ps1`: build and automated verification.

License: MIT; see `LICENSE`.
