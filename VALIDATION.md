# Validation results

Environment: Zig 0.15.2, Windows x64. Executable built in ReleaseSafe mode.

## Build and unit tests

`build.ps1` successfully produced `ruleengine.exe`. All eight reported Zig tests
passed (seven behavioral tests and the test-module import):

- Overlapping sequence paths, group isolation, inclusive window boundary, expiration.
- Out-of-order events, missing timestamps, explicit state-limit failure.
- Typed field comparisons, absent-field inequality, ETW field arrays and subject PID.
- Distinct events per sequence step and equal-timestamp input ordering.
- Invalid rule types, duplicate IDs, and empty conditions.
- Group-key collision resistance, scalar type separation, missing-group accounting.
- Exact 64-bit timestamp preservation and millisecond conversion overflow.

## Integration checks

All passed through the built command-line executable:

| Check | Observed result |
| --- | --- |
| Default-rule validation | Success |
| Suspicious sample | Exactly three alerts, one per default rule |
| Injection evidence | Input lines 1 and 3; PID 4120, target 5560 |
| ETW-shaped process/image evidence | Input lines 4 and 5; subject PID 9000 rather than header PID 4 |
| Benign sample | Five events, zero alerts |
| Actual sibling ETW fixture sample | Four events parsed, zero alerts |
| `--fail-on-alert` | Exit 2 for suspicious data; exit 0 for benign data |
| Existing output | Rejected; original file hash unchanged |
| Out-of-order input | Exit 1; incomplete summary names input line 2 |
| State exhaustion | Exit 1; explicit `StateLimitExceeded` |
| Malformed JSON | Exit 1; incomplete summary names input line 1 |
| Invalid rules | Rejected before output creation |
| 70,000-character record without final newline | One event parsed across read-buffer boundaries |
| Input line larger than 1 MiB | Explicit `LineTooLong` |

The final full suite was rerun after improving expired-state removal to a linear
compaction pass. The sample alerts are saved in `samples/expected_alerts.jsonl`.

## Reproduce

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\test.ps1
```

Each run retains outputs and summaries under `.validation/<unique-run-id>/`.
The ETW compatibility check runs when the sibling project's fixture sample exists;
the script explicitly reports when it is skipped. It ran and passed here.

These are deterministic correctness checks, not a production detection-accuracy
or throughput benchmark. Sample suspicious behavior is synthetic and is not proof
that a matching real-world process is malicious. No elevated permissions were
needed, and no checks were blocked by Windows permissions.
