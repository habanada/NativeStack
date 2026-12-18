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
$branch = $ast.Find({ param($node)
    $node -is [Management.Automation.Language.IfStatementAst] -and
    $node.Extent.Text.StartsWith('if ($IncludeWow64 -or')
}, $true)
if ($null -eq $branch) { throw 'WoW64 runner branch missing' }
$IncludeWow64 = $true
$Suite = 'Compatibility'
$results = [Collections.Generic.List[object]]::new()
$targetIds = [Collections.Generic.List[int]]::new()
function Invoke-AcceptanceProgram {
    param([string]$Name, [string[]]$Arguments, [int]$Timeout, [switch]$Fixture)
    if ($Name -notin @('ProcessInspect', 'ModuleInspect') -or $Arguments.Count -ne 2 -or
        $Arguments[1] -ne '--expect-wow64' -or -not $Fixture) { throw 'WoW64 inspection contract changed' }
    $targetIds.Add([int]$Arguments[0])
    return [pscustomobject]@{ Name = $Name; Status = 'PASS'; Reason = ''; Stdout = 'PASS: WoW64 fixture' }
}
function Add-AcceptanceResult {
    param($Result, [string]$Check = '')
    if ($Check) { $Result.Status = 'FAIL'; $Result.Reason = $Check }
    $results.Add($Result)
}
# Executes only target startup/readiness/cleanup; Delphi inspectors are mocked above.
Invoke-Expression $branch.Extent.Text
if ($results.Count -ne 2 -or @($results | Where-Object Status -ne PASS).Count -ne 0 -or
    $targetIds.Count -ne 2 -or $targetIds[0] -ne $targetIds[1] -or $targetIds[0] -eq $PID) {
    throw ('WoW64 runner contract failed: ' + ($results | ConvertTo-Json -Compress))
}
if (Get-Process -Id $targetIds[0] -ErrorAction SilentlyContinue) { throw 'Controlled WoW64 target remained active' }
Write-Output 'PASS: x86 PE selection, real WoW64 readiness, two inspection contracts and owned target cleanup; no Delphi inspector executed'
