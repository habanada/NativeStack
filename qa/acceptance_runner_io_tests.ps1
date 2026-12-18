# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Selahattin Erkoc
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$projectRoot = Split-Path -Parent $PSScriptRoot
. (Join-Path $PSScriptRoot 'Acceptance.Helpers.ps1')
$parseErrors = $null; $parseTokens = $null
$ast = [Management.Automation.Language.Parser]::ParseFile(
    (Join-Path $projectRoot 'Test-NativeStackAcceptance.ps1'), [ref]$parseTokens, [ref]$parseErrors)
if ($parseErrors.Count) { throw 'Runner parse failed' }
$definition = $ast.Find({ param($node)
    $node -is [Management.Automation.Language.FunctionDefinitionAst] -and
    $node.Name -eq 'Invoke-AcceptanceProgram'
}, $true)
Invoke-Expression $definition.Extent.Text
# Technical fixture output stays in this workspace; no ETW or Delphi executable is started.
$runFolder = Join-Path $PSScriptRoot ('fixtures\acceptance-io-' + [Guid]::NewGuid().ToString('N'))
[IO.Directory]::CreateDirectory($runFolder) | Out-Null
$binaryRoot = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0'
$latestSource = [DateTime]::MinValue
$results = [Collections.Generic.List[object]]::new()
function Run-Fixture([string]$Command, [int]$Timeout = 10, [string]$ReadyPattern = '', [int]$Limit = 16MB) {
    $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($Command))
    $item = Invoke-AcceptanceProgram powershell @('-NoProfile', '-NonInteractive', '-EncodedCommand', $encoded) `
        -Fixture -Timeout $Timeout -ReadyPattern $ReadyPattern -OutputLimitBytes $Limit 6>$null
    $results.Add($item)
    return $item
}
$item = Run-Fixture "[Console]::Out.WriteLine('READY fixture'); Start-Sleep -Milliseconds 2500; [Console]::Out.WriteLine('PASS: fixture'); [Console]::Error.WriteLine('diagnostic'); exit 0" -ReadyPattern '(?m)^READY fixture'
if ($item.Status -ne 'PASS' -or $item.ChildId -le 0) { throw "Capture/readiness regression: $($item.Reason)" }
$item = Run-Fixture "[Console]::Out.WriteLine('PASS: fixture'); exit 7"
if ($item.Status -ne 'FAIL' -or $item.ExitCode -ne 7) { throw 'Exit-code regression' }
$item = Run-Fixture 'Start-Sleep -Seconds 10' -Timeout 1
if ($item.Status -ne 'FAIL' -or $item.Reason -ne 'Process timeout') { throw 'Timeout regression' }
$item = Run-Fixture "[Console]::Out.WriteLine(('x' * 2048)); [Console]::Out.WriteLine('PASS: fixture'); exit 0" -Limit 1024
if ($item.Status -ne 'FAIL' -or $item.Reason -ne 'Output limit exceeded') { throw 'Fast-exit output limit regression' }
$item = Invoke-AcceptanceProgram powershell -Dependencies @('NativeStackMissingWorkerFixture') 6>$null
if ($item.Status -ne 'FAIL' -or $item.Reason -notlike 'Missing dependency:*' -or $null -ne $item.ExitCode) {
    throw 'Missing dependency started the inspector'
}
$encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes("[Console]::Out.WriteLine('PASS: dependency fixture')"))
$item = Invoke-AcceptanceProgram powershell @('-NoProfile', '-NonInteractive', '-EncodedCommand', $encoded) `
    -Fixture -Dependencies @('powershell') 6>$null
if ($item.Status -ne 'PASS') { throw "Valid dependency rejected: $($item.Reason)" }
$results.Add($item)
$pythonLauncher = Get-Command py -ErrorAction SilentlyContinue
if ($null -ne $pythonLauncher) {
    $pythonExe = (& $pythonLauncher.Source -3 -B -c 'import sys; print(sys.executable)').Trim()
    $previousBinaryRoot = $binaryRoot
    try {
        $binaryRoot = Split-Path -Parent $pythonExe
        $argumentValue = 'space and "quoted" path\'
        $item = Invoke-AcceptanceProgram ([IO.Path]::GetFileNameWithoutExtension($pythonExe)) `
            @('-B', '-c', 'import sys; print("VALUE=" + sys.argv[1]); print("PASS: arguments")', $argumentValue) -Fixture 6>$null
        if ($item.Status -ne 'PASS' -or $item.Stdout -notmatch ([regex]::Escape('VALUE=' + $argumentValue))) { throw 'Windows argument roundtrip failed' }
    } finally { $binaryRoot = $previousBinaryRoot }
}
$recoveryText = Get-Content (Join-Path $projectRoot 'Test-NativeStackEtwRecovery.ps1') -Raw
if ($recoveryText -notmatch '(?s)if \(-not \$passed\) \{ exit 1 \}\s*exit 0\s*$') {
    throw 'Recovery success does not set an explicit exit code'
}
Write-Output 'PASS: redirected capture, readiness, exit code, timeout, output bounds, dependency preflight and recovery success'
Write-Output "Fixture data: $runFolder"
