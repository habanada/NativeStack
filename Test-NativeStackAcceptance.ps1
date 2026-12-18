# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Selahattin Erkoc
[CmdletBinding()]
param(
    [ValidateSet('Debug', 'Release')][string]$Configuration = 'Debug',
    [ValidateSet('All', 'Focused', 'Compatibility', 'FileNames', 'Performance', 'Signatures', 'Handles', 'Jobs', 'Dns', 'Recording')][string]$Suite = 'All',
    [switch]$IncludeWow64,
    [switch]$IncludeLive,
    [switch]$IncludeRecovery,
    [ValidateRange(10, 60)][int]$TraceSeconds = 30,
    [ValidateRange(30, 1800)][int]$MonitoringCycles = 120
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if ($Suite -ne 'All' -and $IncludeRecovery) { throw 'Recovery belongs to the full suite, not a targeted rerun.' }
. (Join-Path $PSScriptRoot 'qa\Acceptance.Helpers.ps1')
$projectRoot = [IO.Path]::GetFullPath($PSScriptRoot)
$binaryRoot = Join-Path $projectRoot 'bin\64'
$runFolder = Join-Path $projectRoot ('test-output\' + $Configuration + '-' +
    (Get-Date -Format 'yyyyMMdd-HHmmss') + '-' + [Guid]::NewGuid().ToString('N').Substring(0, 8))
[IO.Directory]::CreateDirectory($runFolder) | Out-Null
$results = [Collections.Generic.List[object]]::new()
$sourceFiles = @(Get-ChildItem (Join-Path $projectRoot 'NativeProcesses\src'),
    (Join-Path $projectRoot 'NativeTrace\src'), (Join-Path $projectRoot 'tests'),
    (Join-Path $projectRoot 'samples') -Recurse -File | Where-Object { $_.Extension -in @('.pas', '.dpr', '.dproj', '.inc') })
$latestSource = ($sourceFiles | Sort-Object LastWriteTimeUtc -Descending | Select-Object -First 1).LastWriteTimeUtc

function Invoke-AcceptanceProgram {
    param([string]$Name, [string[]]$Arguments = @(), [int]$Timeout = 120,
        [switch]$Fixture, [string]$ReadyPattern = '', [string]$SessionPrefix = '', [int]$OutputLimitBytes = 16MB,
        [string[]]$Dependencies = @())
    $exe = Join-Path $binaryRoot ($Name + '.exe')
    $result = [ordered]@{ Name = $Name; Status = 'FAIL'; Reason = ''; ExitCode = $null;
        Sha256 = ''; ChildId = 0; Seconds = 0; FirstHandles = $null; LastHandles = $null;
        FirstPrivateBytes = $null; LastPrivateBytes = $null; PeakPrivateBytes = 0; Stdout = '' }
    $process = $null; $child = $null; $stdout = $null; $stderr = $null
    $outTask = $null; $errTask = $null; $started = $false
    $outFile = Join-Path $runFolder ("$($results.Count)-$Name.stdout.log")
    $errFile = Join-Path $runFolder ("$($results.Count)-$Name.stderr.log")
    $timer = [Diagnostics.Stopwatch]::StartNew()
    $nextNotice = 15
    Write-Host "Running $Name $($Arguments -join ' ')"
    try {
        foreach ($dependency in $Dependencies) {
            $dependencyPath = Join-Path $binaryRoot ($dependency + '.exe')
            if (-not (Test-Path -LiteralPath $dependencyPath -PathType Leaf)) { throw "Missing dependency: $dependency.exe" }
            $dependencyFile = Get-Item -LiteralPath $dependencyPath
            if ($dependencyFile.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw "Dependency is a reparse point: $dependency" }
            if ($dependencyFile.LastWriteTimeUtc -lt $latestSource) { throw "Dependency predates source changes: $dependency; rebuild the complete group" }
            $dependencyStream = [IO.File]::OpenRead($dependencyPath)
            try { if ((Get-AcceptanceMachine $dependencyStream) -ne 0x8664) { throw "Dependency is not AMD64: $dependency" } }
            finally { $dependencyStream.Dispose() }
        }
        if (-not (Test-Path -LiteralPath $exe -PathType Leaf)) { throw 'Missing executable' }
        $file = Get-Item -LiteralPath $exe
        if ($file.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Executable is a reparse point' }
        if ($file.LastWriteTimeUtc -lt $latestSource) { throw 'Executable predates source changes; rebuild the complete group' }
        $result.Sha256 = (Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash
        $peStream = [IO.File]::OpenRead($exe)
        try { if ((Get-AcceptanceMachine $peStream) -ne 0x8664) { throw 'Executable is not AMD64' } }
        finally { $peStream.Dispose() }
        $info = [Diagnostics.ProcessStartInfo]::new()
        $info.FileName = $exe; $info.Arguments = ConvertTo-AcceptanceCommandLine $Arguments
        $info.WorkingDirectory = $binaryRoot; $info.UseShellExecute = $false
        $info.CreateNoWindow = $true; $info.RedirectStandardOutput = $true; $info.RedirectStandardError = $true
        $info.RedirectStandardInput = $true
        $process = [Diagnostics.Process]::new(); $process.StartInfo = $info
        if (-not $process.Start()) { throw 'Process start failed' }
        $started = $true
        $process.StandardInput.Close()
        # Disable destination buffering so readiness markers are visible while the child runs.
        $stdout = [IO.FileStream]::new($outFile, [IO.FileMode]::CreateNew,
            [IO.FileAccess]::Write, [IO.FileShare]::ReadWrite, [int]1, [IO.FileOptions]::Asynchronous)
        $stderr = [IO.FileStream]::new($errFile, [IO.FileMode]::CreateNew,
            [IO.FileAccess]::Write, [IO.FileShare]::ReadWrite, [int]1, [IO.FileOptions]::Asynchronous)
        $outTask = $process.StandardOutput.BaseStream.CopyToAsync($stdout)
        $errTask = $process.StandardError.BaseStream.CopyToAsync($stderr)
        while (-not $process.WaitForExit(200)) {
            if ($timer.Elapsed.TotalSeconds -ge $nextNotice) {
                Write-Host ("  {0} still running: {1:N0}s elapsed (timeout {2}s)" -f $Name, $timer.Elapsed.TotalSeconds, $Timeout)
                $nextNotice += 15
            }
            if ($timer.Elapsed.TotalSeconds -gt $Timeout) { throw 'Process timeout' }
            if ($stdout.Length + $stderr.Length -gt $OutputLimitBytes) { throw 'Output limit exceeded' }
            try {
                $process.Refresh()
                if ($null -eq $result.FirstHandles -and $timer.Elapsed.TotalSeconds -ge 5) {
                    $result.FirstHandles = $process.HandleCount; $result.FirstPrivateBytes = $process.PrivateMemorySize64
                }
                $result.LastHandles = $process.HandleCount; $result.LastPrivateBytes = $process.PrivateMemorySize64
                $result.PeakPrivateBytes = [Math]::Max($result.PeakPrivateBytes, $process.PrivateMemorySize64)
            } catch {
                if ($process.HasExited) { break }
                throw
            }
            if ($ReadyPattern -and $null -eq $child -and (Read-AcceptanceOutput $outFile) -match $ReadyPattern) {
                $childInfo = [Diagnostics.ProcessStartInfo]::new()
                $childInfo.FileName = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
                $childInfo.Arguments = '-NoProfile -NonInteractive -Command "Start-Sleep -Seconds 2"'
                $childInfo.UseShellExecute = $false; $childInfo.CreateNoWindow = $true
                $child = [Diagnostics.Process]::Start($childInfo)
                $result.ChildId = $child.Id
            }
        }
        $result.ExitCode = $process.ExitCode
        if ($process.ExitCode -ne 0) { throw "Exit code $($process.ExitCode)" }
        if ($ReadyPattern -and $null -eq $child) { throw 'Readiness signal missing' }
        $result.Status = 'PASS'
    } catch { $result.Reason = $_.Exception.Message }
    finally {
        if ($null -ne $child) {
            try { if (-not $child.HasExited) { $child.Kill(); $null = $child.WaitForExit(5000) } }
            catch { if (-not $child.HasExited) { $result.Status = 'FAIL'; $result.Reason += '; Child cleanup failed' } }
            $child.Dispose()
        }
        try { if ($started -and -not $process.HasExited) { $process.Kill(); $null = $process.WaitForExit(5000) } }
        catch { if (-not $process.HasExited) { $result.Status = 'FAIL'; $result.Reason += '; Process cleanup failed' } }
        foreach ($task in @($outTask, $errTask)) {
            if ($null -ne $task) {
                try { if (-not $task.Wait(5000)) { throw 'Output capture timeout' } }
                catch { $result.Status = 'FAIL'; $result.Reason += '; ' + $_.Exception.Message }
            }
        }
        if ($null -ne $stdout) { $stdout.Dispose() }
        if ($null -ne $stderr) { $stderr.Dispose() }
        if ($SessionPrefix -and $started) {
            $sessionName = $SessionPrefix + $process.Id
            $logman = Join-Path $env:SystemRoot 'System32\logman.exe'
            & $logman query $sessionName -ets *> $null
            if ($LASTEXITCODE -eq 0) {
                & $logman stop $sessionName -ets *> $null
                $result.Status = 'FAIL'; $result.Reason += '; ETW session remained active; own-session cleanup attempted'
            }
        }
        if ($null -ne $process) { $process.Dispose() }
    }
    $timer.Stop(); $result.Seconds = [Math]::Round($timer.Elapsed.TotalSeconds, 2)
    $capturedBytes = 0L
    foreach ($capture in @($outFile, $errFile)) {
        if (Test-Path -LiteralPath $capture) { $capturedBytes += (Get-Item -LiteralPath $capture).Length }
    }
    if ($capturedBytes -gt $OutputLimitBytes) {
        $result.Status = 'FAIL'; $result.Reason = 'Output limit exceeded'
    }
    if (Test-Path -LiteralPath $outFile) { $result.Stdout = [IO.File]::ReadAllText($outFile) }
    $errorText = if (Test-Path -LiteralPath $errFile) { [IO.File]::ReadAllText($errFile) } else { '' }
    if ($result.Status -eq 'PASS' -and ($result.Stdout + "`n" + $errorText) -match '(?im)^\s*(FAIL|ERROR):') {
        $result.Status = 'FAIL'; $result.Reason = 'Failure text in output'
    }
    if ($Fixture -and $result.Status -eq 'PASS' -and $result.Stdout -notmatch '(?m)^PASS:') {
        $result.Status = 'FAIL'; $result.Reason = 'Fixture PASS marker missing'
    }
    return [pscustomobject]$result
}

function Add-AcceptanceResult {
    param($Result, [string]$Check = '')
    if ($Check -and $Result.Status -eq 'PASS') { $Result.Status = 'FAIL'; $Result.Reason = $Check }
    $results.Add($Result)
    Write-Host "$($Result.Name): $($Result.Status) $($Result.Reason)"
}

[xml]$group = Get-Content -LiteralPath (Join-Path $projectRoot 'NativeStack.groupproj') -Raw
$fixtures = @($group.SelectNodes('//*[local-name()="Projects"]') | ForEach-Object {
    if ($_.GetAttribute('Include') -match '^tests\\([A-Za-z0-9_]+Tests)\.dproj$') { $matches[1] }
} | Sort-Object -Unique)
if ($fixtures.Count -eq 0) { throw 'No fixture projects found' }
if ($Suite -eq 'Focused') {
    $fixtures = @($fixtures | Where-Object { $_ -in @('NetworkSnapshotTests', 'TraceQueueTests') })
}
if ($Suite -eq 'Compatibility') {
    $fixtures = @($fixtures | Where-Object { $_ -in @('ResourceEventTests', 'ProcessDetailTests',
        'ImageSnapshotSourceTests', 'PipelineFanoutTests') })
}
if ($Suite -eq 'FileNames') {
    $fixtures = @($fixtures | Where-Object { $_ -in @('ResourceEventTests', 'PipelineFanoutTests', 'TraceQueueTests') })
}
if ($Suite -eq 'Performance') {
    $fixtures = @($fixtures | Where-Object { $_ -in @('PerformanceEventTests', 'PipelineFanoutTests', 'MonitoringIoTests', 'ObservationHistoryTests') })
}
if ($Suite -eq 'Signatures') {
    $fixtures = @($fixtures | Where-Object { $_ -eq 'SignatureTests' })
}
if ($Suite -eq 'Handles') {
    $fixtures = @($fixtures | Where-Object { $_ -in @('HandleDetailTests', 'HandleSnapshotTests', 'ObjectQueryTests') })
}
if ($Suite -eq 'Jobs') {
    $fixtures = @($fixtures | Where-Object { $_ -eq 'JobLimitTests' })
}
if ($Suite -eq 'Dns') {
    $fixtures = @($fixtures | Where-Object { $_ -in @('DnsEventTests', 'ObservationHistoryTests', 'PipelineFanoutTests') })
}
if ($Suite -eq 'Recording') {
    $fixtures = @($fixtures | Where-Object { $_ -eq 'RecordingTests' })
}
foreach ($name in $fixtures) { Add-AcceptanceResult (Invoke-AcceptanceProgram $name -Fixture) }
$inspectionSamples = @('ProcessInspect', 'MemoryInspect', 'ModuleInspect', 'NetworkInspect', 'PssInspect', 'StackInspect', 'SecurityInspect', 'WmiInspect')
if ($Suite -eq 'Focused') { $inspectionSamples = @('NetworkInspect') }
if ($Suite -in @('Compatibility', 'FileNames', 'Performance', 'Signatures', 'Handles', 'Jobs', 'Dns', 'Recording')) { $inspectionSamples = @() }
foreach ($name in $inspectionSamples) {
    Add-AcceptanceResult (Invoke-AcceptanceProgram $name)
}
if ($IncludeWow64 -or $Suite -eq 'Compatibility') {
    $target = $null; $targetErrorTask = $null
    try {
        $targetPath = Join-Path $env:SystemRoot 'SysWOW64\WindowsPowerShell\v1.0\powershell.exe'
        $targetPe = [IO.File]::OpenRead($targetPath)
        try { if ((Get-AcceptanceMachine $targetPe) -ne 0x014C) { throw 'WoW64 fixture is not an x86 executable' } }
        finally { $targetPe.Dispose() }
        $targetInfo = [Diagnostics.ProcessStartInfo]::new()
        $targetInfo.FileName = $targetPath
        $targetCommand = "[Console]::Out.WriteLine('READY WoW64'); Start-Sleep -Seconds 60"
        $targetInfo.Arguments = '-NoProfile -NonInteractive -EncodedCommand ' +
            [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($targetCommand))
        $targetInfo.UseShellExecute = $false; $targetInfo.CreateNoWindow = $true
        $targetInfo.RedirectStandardOutput = $true; $targetInfo.RedirectStandardError = $true
        $target = [Diagnostics.Process]::Start($targetInfo)
        $targetErrorTask = $target.StandardError.ReadToEndAsync()
        $ready = $target.StandardOutput.ReadLineAsync()
        if (-not $ready.Wait(15000) -or $ready.Result -ne 'READY WoW64') { throw 'WoW64 fixture readiness missing' }
        foreach ($name in @('ProcessInspect', 'ModuleInspect')) {
            $item = Invoke-AcceptanceProgram $name @([string]$target.Id, '--expect-wow64') -Timeout 15 -Fixture
            if ($item.Stdout -notmatch '(?m)^PASS: WoW64 ') { Add-AcceptanceResult $item 'Explicit WoW64 evidence missing' }
            else { Add-AcceptanceResult $item }
        }
    } catch {
        Add-AcceptanceResult ([pscustomobject]@{ Name = 'WoW64Target'; Status = 'FAIL';
            Reason = $_.Exception.Message; Stdout = '' })
    } finally {
        if ($null -ne $target) {
            try { if (-not $target.HasExited) { $target.Kill(); $null = $target.WaitForExit(5000) } }
            finally {
                if ($null -ne $targetErrorTask) { $null = $targetErrorTask.Wait(5000) }
                $target.Dispose()
            }
        }
    }
}
if ($Suite -eq 'Recording') {
    $item = Invoke-AcceptanceProgram RecordReplay @('--self-test', '--output', $runFolder) -Timeout 30 -Fixture
    Add-AcceptanceResult $item (Test-ReplayAcceptance $item.Stdout)
}
if ($IncludeLive) {
    if ($Suite -eq 'Recording') {
        $archivePath = Join-Path $runFolder 'controlled-live.nstr'
        $item = Invoke-AcceptanceProgram DnsTrace @([string]$TraceSeconds, '--self-test', '--record', $archivePath) `
            -Timeout ($TraceSeconds + 30) -SessionPrefix 'NativeStackDns_' -Fixture
        $failure = Test-DnsAcceptance $item.Stdout
        if (-not $failure -and $item.Stdout -notmatch '(?m)^recording complete=TRUE dropped=0 pending=0\s*$') {
            $failure = 'Recording completion or zero-drop evidence missing'
        }
        Add-AcceptanceResult $item $failure
        $item = Invoke-AcceptanceProgram RecordReplay @($archivePath) -Timeout 30
        Add-AcceptanceResult $item (Test-ReplayAcceptance $item.Stdout -RequireLiveCapture)
    } elseif ($Suite -eq 'Dns') {
        $item = Invoke-AcceptanceProgram DnsTrace @([string]$TraceSeconds, '--self-test') `
            -Timeout ($TraceSeconds + 30) -SessionPrefix 'NativeStackDns_' -Fixture
        Add-AcceptanceResult $item (Test-DnsAcceptance $item.Stdout)
    } elseif ($Suite -eq 'Jobs') {
        Add-AcceptanceResult (Invoke-AcceptanceProgram JobInspect @('--self-test') -Timeout 30 -Fixture)
    } elseif ($Suite -eq 'Handles') {
        Add-AcceptanceResult (Invoke-AcceptanceProgram HandleInspect @('--self-test') -Timeout 30 -Fixture -Dependencies @('HandleQueryWorker'))
    } elseif ($Suite -eq 'Signatures') {
        $item = Invoke-AcceptanceProgram SignatureInspect @('--self-test') -Timeout 90 -Fixture
        Add-AcceptanceResult $item (Test-SignatureAcceptance $item.Stdout)
    } elseif ($Suite -eq 'Performance') {
        $item = Invoke-AcceptanceProgram PerformanceTrace @([string]$TraceSeconds, '--profile', '--threat-intelligence') `
            -Timeout ($TraceSeconds + 40) -SessionPrefix 'NativeStackPerformance_'
        Add-AcceptanceResult $item (Test-PerformanceAcceptance $item.Stdout)
    } else {
    $item = Invoke-AcceptanceProgram ResourceTrace @([string]$TraceSeconds, '--read-self') `
        -Timeout ($TraceSeconds + 45) -ReadyPattern '(?m)^READY ResourceTrace PID=' -SessionPrefix 'NativeStackResources_'
    $failure = Test-ResourceAcceptance $item.Stdout
    if (-not $failure -and $Suite -in @('Compatibility', 'FileNames')) { $failure = Test-FileNameAcceptance $item.Stdout }
    Add-AcceptanceResult $item $failure
    if ($Suite -eq 'All') {
        $item = Invoke-AcceptanceProgram WmiInspect @('--watch', '15') -Timeout 60 -ReadyPattern '(?m)^READY WMI events PID='
        Add-AcceptanceResult $item (Test-WmiAcceptance $item.Stdout $item.ChildId)
        $item = Invoke-AcceptanceProgram LiveMonitoring @('--cycles', [string]$MonitoringCycles, '--health') `
            -Timeout ($MonitoringCycles * 2 + 60) -SessionPrefix 'NativeStackLive_'
        Add-AcceptanceResult $item (Test-MonitoringAcceptance $item.Stdout $MonitoringCycles)
    }
    }
}
$recovery = 'NOT_RUN'
if ($IncludeRecovery) {
    try {
        & (Join-Path $projectRoot 'Test-NativeStackEtwRecovery.ps1') -ReportDirectory (Join-Path $runFolder 'recovery')
        $recovery = if ($LASTEXITCODE -eq 0) { 'PASS' } else { 'FAIL' }
    } catch { $recovery = 'FAIL'; Write-Host "Recovery failed: $($_.Exception.Message)" }
}
$summaryItems = @($results | Select-Object * -ExcludeProperty Stdout)
$report = [ordered]@{ ConfigurationLabel = $Configuration; ConfigurationVerifiedFromBinary = $false; Suite = $Suite;
    RunUtc = [DateTime]::UtcNow.ToString('o'); Fixtures = $fixtures.Count; IncludeLive = [bool]$IncludeLive;
    IncludeWow64 = [bool]($IncludeWow64 -or $Suite -eq 'Compatibility');
    Recovery = $recovery; Passed = @($results | Where-Object Status -eq PASS).Count;
    Failed = @($results | Where-Object Status -ne PASS).Count; Results = $summaryItems;
    ResourceSummary = @($results | Where-Object Name -eq ResourceTrace | ForEach-Object {
        $lines = @([regex]::Matches($_.Stdout, '(?m)^observed=.*$')); if ($lines.Count) { $lines[-1].Value }
    }); PerformanceSummary = @($results | Where-Object Name -eq PerformanceTrace | ForEach-Object {
        $lines = @([regex]::Matches($_.Stdout, '(?m)^(performance decoded=|threatIntelligence state=).*$'))
        $lines | Select-Object -Last 2 | ForEach-Object { $_.Value }
    }); SignatureSummary = @($results | Where-Object Name -eq SignatureInspect | ForEach-Object {
        [regex]::Matches($_.Stdout, '(?m)^verdict=.*$') | ForEach-Object { $_.Value }
    }); Limitations = @('Configuration is an IDE build label, not a verified compiler flag.',
        'Resource samples are observations, not a long-term leak proof.',
        'WoW64 checks cover a Win64 client and a controlled x86 process on AMD64, not a Win32 library build.',
        'Complete file-name coverage cannot be inferred from one controlled read or from cache hit counts.',
        'Performance hard faults are workload-dependent; zero live faults do not prove decoder coverage.',
        'Threat-Intelligence enable status does not establish event reception or threat detection.',
        'Signature self-test checks inspectability and metadata; cached revocation may leave trust indeterminate.') }
$report | ConvertTo-Json -Depth 7 | Set-Content -LiteralPath (Join-Path $runFolder 'summary.json') -Encoding UTF8
Write-Host "Summary: passed=$($report.Passed) failed=$($report.Failed) recovery=$recovery"
Write-Host "Report: $runFolder\summary.json"
if ($report.Failed -gt 0 -or $recovery -eq 'FAIL') { exit 1 }
exit 0
