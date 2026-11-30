$ErrorActionPreference = 'Stop'
Push-Location $PSScriptRoot
try {
    & zig build-exe .\ruleengine.zig -target x86_64-windows-gnu -O ReleaseSafe '-femit-bin=ruleengine.exe' --cache-dir .zig-cache --global-cache-dir .zig-global-cache
    if ($LASTEXITCODE -ne 0) { throw 'Build failed' }
    Write-Host 'Built ruleengine.exe'
} finally { Pop-Location }
