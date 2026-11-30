# Test samples

- `suspicious.jsonl`: five synthetic API and ETW-shaped events. Expected alerts:
  one remote-thread event, one write/thread sequence, and one process/image sequence.
- `benign.jsonl`: five synthetic events that do not satisfy the default rules.
  The process and temporary-image events use different PIDs to exercise isolation.
- `expected_alerts.jsonl`: actual output from the suspicious sample, including
  evidence line numbers and typed grouping values.

Timestamps are small synthetic Unix times chosen to make time windows easy to
inspect. No actual system activity or malicious payload is included.
