$ErrorActionPreference = 'Stop'
Push-Location $PSScriptRoot
try {
    & "$PSScriptRoot\build.ps1"
    & zig test .\ruleengine.zig -target x86_64-windows-gnu --cache-dir .zig-cache --global-cache-dir .zig-global-cache
    if ($LASTEXITCODE -ne 0) { throw 'Unit tests failed' }
    $runDir = Join-Path $PSScriptRoot ('.validation\' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $runDir | Out-Null
    function Invoke-Engine {
        param([string[]]$EngineArgs, [int]$Expected = 0)
        $savedPreference = $ErrorActionPreference
        $ErrorActionPreference = 'Continue'
        try {
            $messages = & "$PSScriptRoot\ruleengine.exe" @EngineArgs 2>&1
            $actual = $LASTEXITCODE
        } finally { $ErrorActionPreference = $savedPreference }
        if ($actual -ne $Expected) { throw "Expected exit $Expected, got $actual : $messages" }
    }
    function Write-Utf8([string]$Path, [string]$Text) {
        [IO.File]::WriteAllText($Path, $Text, [Text.UTF8Encoding]::new($false))
    }
    $rules = Join-Path $PSScriptRoot 'rules_default.json'
    Invoke-Engine -EngineArgs @('--rules', $rules, '--validate')
    $alertsPath = Join-Path $runDir 'suspicious.jsonl'
    Invoke-Engine -EngineArgs @('--rules', $rules, '--input', 'samples\suspicious.jsonl', '--out', $alertsPath, '--fail-on-alert') -Expected 2
    $alerts = @(Get-Content -Encoding UTF8 $alertsPath | ForEach-Object { $_ | ConvertFrom-Json })
    if ($alerts.Count -ne 3) { throw 'Expected exactly three suspicious-sample alerts' }
    foreach ($id in @('DRE-REMOTE-THREAD','DRE-INJECTION-SEQUENCE','DRE-SCRIPT-HOST-IMAGE')) {
        if (@($alerts | Where-Object rule_id -eq $id).Count -ne 1) { throw "Wrong count for $id" }
    }
    $sequence = $alerts | Where-Object rule_id -eq 'DRE-INJECTION-SEQUENCE'
    if (($sequence.matched_events.line -join ',') -ne '1,3') { throw 'Incorrect injection evidence lines' }
    $scriptAlert = $alerts | Where-Object rule_id -eq 'DRE-SCRIPT-HOST-IMAGE'
    if (($scriptAlert.matched_events.line -join ',') -ne '4,5' -or $scriptAlert.group_values[0] -ne 9000) { throw 'ETW payload PID or named-field adapter failed' }
    $summary = Get-Content -Raw ($alertsPath + '.summary.json') | ConvertFrom-Json
    if (-not $summary.completed -or $summary.stats.events -ne 5 -or $summary.stats.alerts -ne 3) { throw 'Wrong completion summary' }
    $benignPath = Join-Path $runDir 'benign.jsonl'
    Invoke-Engine -EngineArgs @('--rules', $rules, '--input', 'samples\benign.jsonl', '--out', $benignPath, '--fail-on-alert')
    if ((Get-Item $benignPath).Length -ne 0) { throw 'Benign fixture produced alerts' }
    $before = (Get-FileHash $alertsPath).Hash
    Invoke-Engine -EngineArgs @('--rules', $rules, '--input', 'samples\suspicious.jsonl', '--out', $alertsPath) -Expected 1
    if ((Get-FileHash $alertsPath).Hash -ne $before) { throw 'Existing output was modified' }
    $lateInput = Join-Path $runDir 'late.jsonl'
    Write-Utf8 $lateInput ('{"timestamp_ms":2,"pid":1}' + "`n" + '{"timestamp_ms":1,"pid":1}')
    $lateOutput = Join-Path $runDir 'late-alerts.jsonl'
    Invoke-Engine -EngineArgs @('--rules', $rules, '--input', $lateInput, '--out', $lateOutput) -Expected 1
    $lateSummary = Get-Content -Raw ($lateOutput + '.summary.json') | ConvertFrom-Json
    if ($lateSummary.completed -or $lateSummary.error_name -ne 'OutOfOrderTimestamp' -or $lateSummary.error_line -ne 2) { throw 'Late event was not reported precisely' }
    $limitInput = Join-Path $runDir 'state-limit.jsonl'
    $startEvent = '{"timestamp_ms":0,"pid":1,"target_pid":2,"api":"WriteProcessMemory"}'
    Write-Utf8 $limitInput ($startEvent + "`n" + $startEvent)
    $limitOutput = Join-Path $runDir 'limit-alerts.jsonl'
    Invoke-Engine -EngineArgs @('--rules', $rules, '--input', $limitInput, '--out', $limitOutput, '--max-states', '1') -Expected 1
    $limitSummary = Get-Content -Raw ($limitOutput + '.summary.json') | ConvertFrom-Json
    if ($limitSummary.completed -or $limitSummary.error_name -ne 'StateLimitExceeded') { throw 'State exhaustion was hidden' }
    $invalidInput = Join-Path $runDir 'malformed.jsonl'
    Write-Utf8 $invalidInput '{bad json'
    $invalidOutput = Join-Path $runDir 'invalid-alerts.jsonl'
    Invoke-Engine -EngineArgs @('--rules', $rules, '--input', $invalidInput, '--out', $invalidOutput) -Expected 1
    $invalidSummary = Get-Content -Raw ($invalidOutput + '.summary.json') | ConvertFrom-Json
    if ($invalidSummary.completed -or $invalidSummary.error_line -ne 1) { throw 'Malformed record was hidden' }
    $badRules = Join-Path $runDir 'bad-rules.json'
    Write-Utf8 $badRules '{"version":1,"rules":[],"typo":true}'
    $badOutput = Join-Path $runDir 'bad-rule-alerts.jsonl'
    Invoke-Engine -EngineArgs @('--rules', $badRules, '--input', 'samples\benign.jsonl', '--out', $badOutput) -Expected 1
    if (Test-Path $badOutput) { throw 'Invalid rules created output' }
    $largeInput = Join-Path $runDir 'buffer-boundary.jsonl'
    Write-Utf8 $largeInput ('{"timestamp_ms":0,"pid":1,"text":"' + ('x' * 70000) + '"}')
    $largeOutput = Join-Path $runDir 'buffer-alerts.jsonl'
    Invoke-Engine -EngineArgs @('--rules', $rules, '--input', $largeInput, '--out', $largeOutput)
    $largeSummary = Get-Content -Raw ($largeOutput + '.summary.json') | ConvertFrom-Json
    if ($largeSummary.stats.events -ne 1) { throw 'Read-buffer boundary or final unterminated line failed' }
    $oversizeInput = Join-Path $runDir 'oversize.jsonl'
    Write-Utf8 $oversizeInput ('x' * (1024 * 1024 + 1))
    $oversizeOutput = Join-Path $runDir 'oversize-alerts.jsonl'
    Invoke-Engine -EngineArgs @('--rules', $rules, '--input', $oversizeInput, '--out', $oversizeOutput) -Expected 1
    $oversizeSummary = Get-Content -Raw ($oversizeOutput + '.summary.json') | ConvertFrom-Json
    if ($oversizeSummary.error_name -ne 'LineTooLong') { throw 'Line size bound failed' }
    $etwSample = Join-Path $PSScriptRoot '..\ETW Telemetry Collector\samples\fixture_events.jsonl'
    if (Test-Path $etwSample) {
        $etwOutput = Join-Path $runDir 'etw-alerts.jsonl'
        Invoke-Engine -EngineArgs @('--rules', $rules, '--input', $etwSample, '--out', $etwOutput)
        $etwSummary = Get-Content -Raw ($etwOutput + '.summary.json') | ConvertFrom-Json
        if ($etwSummary.stats.events -ne 4 -or $etwSummary.stats.alerts -ne 0) { throw 'Actual ETW collector sample compatibility failed' }
        Write-Host 'ETW collector sample compatibility passed.'
    } else { Write-Host 'Sibling ETW sample unavailable; cross-project check skipped.' }
    Write-Host "All integration checks passed. Artifacts: $runDir"
} finally { Pop-Location }
