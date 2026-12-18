# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Selahattin Erkoc
param(
    [ValidateRange(30,3600)][int]$Cycles = 120,
    [ValidateRange(1,8)][int]$Restarts = 3,
    [ValidateRange(3,120)][int]$RestartSpacingSeconds = 8,
    [ValidateRange(5,60)][int]$SessionTimeoutSeconds = 15,
    [ValidateRange(1,30)][int]$SampleIntervalSeconds = 2,
    [string]$ReportDirectory
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$exe = Join-Path $root 'bin\64\LiveMonitoring.exe'
$logman = Join-Path $env:SystemRoot 'System32\logman.exe'
$reportDir = Join-Path $root 'test-output'
if ($ReportDirectory) {
    $reportDir = [IO.Path]::GetFullPath($ReportDirectory)
    $rootPrefix = [IO.Path]::GetFullPath($root).TrimEnd('\') + '\'
    if (-not $reportDir.StartsWith($rootPrefix, [StringComparison]::OrdinalIgnoreCase)) {
        throw 'Recovery reports must remain inside the project directory.'
    }
}
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$report = Join-Path $reportDir "NativeStack-ETW-Recovery-$stamp.md"
$stdoutPath = Join-Path $reportDir "NativeStack-ETW-Recovery-$stamp.stdout.log"
$stderrPath = Join-Path $reportDir "NativeStack-ETW-Recovery-$stamp.stderr.log"
$events = [System.Collections.Generic.List[object]]::new()
$samples = [System.Collections.Generic.List[object]]::new()
$errors = [System.Collections.Generic.List[string]]::new()
$process = $null
$stdoutTask = $null
$stderrTask = $null
$stdoutStream = $null
$stderrStream = $null
$session = ''
$timedOut = $false
$exitCode = $null
$startTime = Get-Date

function Invoke-SessionCommand {
    param([string]$Action, [string]$SessionName)
    $info = [System.Diagnostics.ProcessStartInfo]::new()
    $info.FileName = $logman
    $info.Arguments = "$Action `"$SessionName`" -ets"
    $info.UseShellExecute = $false
    $info.CreateNoWindow = $true
    $info.RedirectStandardOutput = $true
    $info.RedirectStandardError = $true
    $child = [System.Diagnostics.Process]::new()
    $child.StartInfo = $info
    try {
        if (-not $child.Start()) { throw "logman $Action could not start" }
        $outputTask = $child.StandardOutput.ReadToEndAsync()
        $errorTask = $child.StandardError.ReadToEndAsync()
        if (-not $child.WaitForExit(10000)) {
            $child.Kill()
            $child.WaitForExit()
            return [pscustomobject]@{ Code = -1; Text = 'logman timed out' }
        }
        $child.WaitForExit()
        return [pscustomobject]@{ Code = $child.ExitCode; Text = (($outputTask.GetAwaiter().GetResult() + "`n" + $errorTask.GetAwaiter().GetResult()).Trim()) }
    }
    finally {
        $child.Dispose()
    }
}

function Test-OwnSession {
    return ((Invoke-SessionCommand -Action 'query' -SessionName $session).Code -eq 0)
}

function Wait-OwnSession {
    $watch = [System.Diagnostics.Stopwatch]::StartNew()
    while ($watch.Elapsed.TotalSeconds -lt $SessionTimeoutSeconds) {
        if ($process.HasExited) { return $false }
        if (Test-OwnSession) { return $true }
        Start-Sleep -Milliseconds 300
    }
    return $false
}

function Record-ProcessSample {
    if (($null -eq $process) -or $process.HasExited) { return }
    try {
        $process.Refresh()
        $samples.Add([pscustomobject]@{
            Seconds = [math]::Round(((Get-Date) - $startTime).TotalSeconds, 1)
            Handles = $process.HandleCount
            PrivateMB = [math]::Round($process.PrivateMemorySize64 / 1MB, 2)
            WorkingSetMB = [math]::Round($process.WorkingSet64 / 1MB, 2)
        })
    }
    catch {
        $errors.Add('Metric sample failed: ' + $_.Exception.Message)
    }
}

try {
    New-Item -ItemType Directory -Path $reportDir -Force | Out-Null
    if (-not (Test-Path -LiteralPath $exe -PathType Leaf)) { throw "LiveMonitoring.exe missing: $exe" }
    if (-not (Test-Path -LiteralPath $logman -PathType Leaf)) { throw "logman.exe missing: $logman" }
    $identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [System.Security.Principal.WindowsPrincipal]::new($identity)
    if (-not $principal.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'PowerShell is not elevated. Run this script as Administrator.'
    }
    if ($Cycles -lt ($Restarts * ($RestartSpacingSeconds + 2) + 10)) {
        throw 'Cycles are too low for the selected restart count and spacing.'
    }
    $info = [System.Diagnostics.ProcessStartInfo]::new()
    $info.FileName = $exe
    $info.Arguments = "--cycles $Cycles --health"
    $info.WorkingDirectory = Split-Path -Parent $exe
    $info.UseShellExecute = $false
    $info.CreateNoWindow = $true
    $info.RedirectStandardOutput = $true
    $info.RedirectStandardError = $true
    $process = [System.Diagnostics.Process]::new()
    $process.StartInfo = $info
    if (-not $process.Start()) { throw 'Unable to start LiveMonitoring.exe' }
    $stdoutStream = [System.IO.File]::Create($stdoutPath)
    $stderrStream = [System.IO.File]::Create($stderrPath)
    $stdoutTask = $process.StandardOutput.BaseStream.CopyToAsync($stdoutStream)
    $stderrTask = $process.StandardError.BaseStream.CopyToAsync($stderrStream)
    $session = "NativeStackLive_$($process.Id)"
    Write-Host "Started LiveMonitoring PID=$($process.Id); session=$session"
    if (-not (Wait-OwnSession)) { throw 'Own ETW session did not appear before timeout or monitoring process exited.' }
    Record-ProcessSample
    for ($i = 1; $i -le $Restarts; $i++) {
        if ($i -gt 1) { Start-Sleep -Seconds $RestartSpacingSeconds }
        if ($process.HasExited) { throw "LiveMonitoring exited before restart test $i" }
        if (-not (Test-OwnSession)) { throw "Own ETW session missing before restart test $i" }
        Record-ProcessSample
        $result = Invoke-SessionCommand -Action 'stop' -SessionName $session
        $events.Add([pscustomobject]@{ Attempt = $i; Seconds = [math]::Round(((Get-Date) - $startTime).TotalSeconds, 1); StopExitCode = $result.Code; StopOutput = $result.Text; Reappeared = $false })
        Write-Host "[$i/$Restarts] logman stop ${session}: exit=$($result.Code)"
        if ($result.Code -ne 0) { throw "logman stop failed on attempt $i : $($result.Text)" }
        $reappeared = Wait-OwnSession
        $events[$events.Count - 1].Reappeared = $reappeared
        if (-not $reappeared) { throw "ETW session was not recreated after attempt $i" }
        Record-ProcessSample
        Write-Host "[$i/$Restarts] ETW session present again"
    }
    $deadline = $startTime.AddSeconds($Cycles + 45)
    while (-not $process.HasExited -and (Get-Date) -lt $deadline) {
        Record-ProcessSample
        Start-Sleep -Seconds $SampleIntervalSeconds
    }
    if (-not $process.HasExited) {
        $timedOut = $true
        throw "LiveMonitoring exceeded $Cycles seconds plus 45 seconds grace period"
    }
}
catch {
    $errors.Add($_.Exception.Message)
    Write-Host "Recovery test error: $($_.Exception.Message)"
}
finally {
    if ($null -ne $process) {
        try {
            if (-not $process.HasExited) {
                $process.Kill()
                $process.WaitForExit()
            }
            $process.WaitForExit()
            $exitCode = $process.ExitCode
            if ($null -ne $stdoutTask) { $null = $stdoutTask.GetAwaiter().GetResult() }
            if ($null -ne $stderrTask) { $null = $stderrTask.GetAwaiter().GetResult() }
        }
        catch {
            $errors.Add('Process cleanup: ' + $_.Exception.Message)
        }
        try {
            if (($session -ne '') -and (Test-OwnSession)) {
                $cleanup = Invoke-SessionCommand -Action 'stop' -SessionName $session
                $errors.Add("ETW session was still active after LiveMonitoring exited; cleanup exit=$($cleanup.Code)")
            }
        }
        catch {
            $errors.Add('Session cleanup check: ' + $_.Exception.Message)
        }
        $process.Dispose()
    }
    if ($null -ne $stdoutStream) { $stdoutStream.Dispose() }
    if ($null -ne $stderrStream) { $stderrStream.Dispose() }
}

New-Item -ItemType Directory -Path $reportDir -Force | Out-Null
if (-not (Test-Path -LiteralPath $stdoutPath)) { [System.IO.File]::WriteAllText($stdoutPath, '') }
if (-not (Test-Path -LiteralPath $stderrPath)) { [System.IO.File]::WriteAllText($stderrPath, '') }
$recoveryEvents = [System.Collections.Generic.List[object]]::new()
$headLines = [System.Collections.Generic.List[string]]::new()
$tailLines = [System.Collections.Generic.Queue[string]]::new()
$cycleCount = 0
foreach ($line in [System.IO.File]::ReadLines($stdoutPath)) {
    if ($line -match '^Cycle\s+\d+\b') { $cycleCount++ }
    if ($line -match 'ETW recovered:\s*generation=(\d+)\s+restarts=(\d+)') {
        $recoveryEvents.Add([pscustomobject]@{ Generation = [UInt64]::Parse($matches[1]); Restarts = [UInt64]::Parse($matches[2]); Text = $line })
    }
    if ($headLines.Count -lt 100) { $headLines.Add($line) }
    else {
        if ($tailLines.Count -ge 2500) { $null = $tailLines.Dequeue() }
        $tailLines.Enqueue($line)
    }
}
$stderr = [System.IO.File]::ReadAllText($stderrPath)
$successStops = @($events | Where-Object { $_.StopExitCode -eq 0 -and $_.Reappeared }).Count
$generationsIncreasing = $true
$previousGeneration = [UInt64]0
$previousRestarts = [UInt64]0
foreach ($recovery in $recoveryEvents) {
    $generation = $recovery.Generation
    $restartCount = $recovery.Restarts
    if ($generation -le $previousGeneration -or $restartCount -le $previousRestarts) { $generationsIncreasing = $false }
    $previousGeneration = $generation
    $previousRestarts = $restartCount
}
$passed = ($errors.Count -eq 0) -and (-not $timedOut) -and ($exitCode -eq 0) -and ($successStops -eq $Restarts) -and ($recoveryEvents.Count -ge $Restarts) -and $generationsIncreasing -and ($cycleCount -eq $Cycles)
$firstSample = if ($samples.Count -gt 0) { $samples[0] } else { $null }
$lastSample = if ($samples.Count -gt 0) { $samples[$samples.Count - 1] } else { $null }
$lines = [System.Collections.Generic.List[string]]::new()
$lines.Add('# NativeStack ETW recovery - Windows run report')
$lines.Add('')
$lines.Add("- Result: **$(if ($passed) { 'PASS' } else { 'FAIL / UNVERIFIED' })**")
$lines.Add("- Test start: $($startTime.ToString('yyyy-MM-dd HH:mm:ss'))")
$lines.Add("- Command: LiveMonitoring.exe --cycles $Cycles (Administrator)")
$lines.Add("- Test session: $session")
$lines.Add("- Requested session stops: $Restarts")
$lines.Add("- Stopped and reappeared: $successStops")
$lines.Add("- Logged 'ETW recovered' messages: $($recoveryEvents.Count)")
$lines.Add("- Completed monitoring cycles: $cycleCount / $Cycles")
$lines.Add("- Ordered session generations and restart counter: $generationsIncreasing")
$lines.Add("- Process exit code: $exitCode")
$lines.Add("- Timeout: $timedOut")
$lines.Add('')
$lines.Add('## Deliberate session stops')
$lines.Add('')
$lines.Add('| No. | Seconds after start | logman exit code | Session visible again |')
$lines.Add('|---:|---:|---:|---|')
foreach ($item in $events) { $lines.Add("| $($item.Attempt) | $($item.Seconds) | $($item.StopExitCode) | $($item.Reappeared) |") }
$lines.Add('')
$lines.Add('## Process resources')
$lines.Add('')
$lines.Add('| Second | Handles | Private MB | Working set MB |')
$lines.Add('|---:|---:|---:|---:|')
foreach ($sample in $samples) { $lines.Add("| $($sample.Seconds) | $($sample.Handles) | $($sample.PrivateMB) | $($sample.WorkingSetMB) |") }
if ($null -ne $firstSample -and $null -ne $lastSample) {
    $lines.Add('')
    $lines.Add("- Change in handles between first and last sample: $($lastSample.Handles - $firstSample.Handles)")
    $lines.Add("- Change in private memory (MB): $([math]::Round($lastSample.PrivateMB - $firstSample.PrivateMB, 2))")
}
$lines.Add('')
$lines.Add('## Errors')
$lines.Add('')
if ($errors.Count -eq 0) { $lines.Add('No runner errors reported.') }
foreach ($errorText in $errors) { $lines.Add("- $errorText") }
$lines.Add('')
$lines.Add('## ETW recovery messages')
$lines.Add('')
foreach ($recovery in $recoveryEvents) { $lines.Add("- $($recovery.Text)") }
$lines.Add('')
$lines.Add('## LiveMonitoring stdout (excerpt)')
$lines.Add('')
$lines.Add('```text')
$lines.Add([string]::Join([Environment]::NewLine, $headLines))
if ($tailLines.Count -gt 0) {
    $lines.Add('[MIDDLE PART OMITTED; full output is in the matching stdout.log]')
    $lines.Add([string]::Join([Environment]::NewLine, $tailLines.ToArray()))
}
$lines.Add('```')
$lines.Add('')
$lines.Add('## LiveMonitoring stderr')
$lines.Add('')
$lines.Add('```text')
$lines.Add($stderr.TrimEnd())
$lines.Add('```')
$lines.Add('')
$lines.Add('## Interpretation')
$lines.Add('')
$lines.Add('A PASS confirms the controlled session stop and restart within this test window. It is no proof of lossless delivery, long-term freedom from leaks, or behaviour on other Windows versions.')
[System.IO.File]::WriteAllText($report, [string]::Join([Environment]::NewLine, $lines), [System.Text.Encoding]::UTF8)
Write-Host "Report: $report"
Write-Host "Result: $(if ($passed) { 'PASS' } else { 'FAIL / UNVERIFIED' }) | stops=$successStops/$Restarts recoveries=$($recoveryEvents.Count) cycles=$cycleCount/$Cycles exit=$exitCode"
if (-not $passed) { exit 1 }
exit 0
