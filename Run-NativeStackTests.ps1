# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Selahattin Erkoc
[CmdletBinding()]
param(
    [string]$Root = $PSScriptRoot,
    [ValidateSet('32', '64')][string[]]$Platforms = @('64', '32'),
    [ValidateRange(1, 3600)][int]$TimeoutSeconds = 20,
    [ValidateRange(1, 1024)][int]$MaxCaptureMB = 16,
    [ValidateRange(1, 10240)][int]$MaxReportKB = 512,
    [string]$ReportPath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Read-CapturedText {
    param([string]$Path, [System.Text.Encoding]$Encoding, [int]$MaxChars)
    if (-not [System.IO.File]::Exists($Path)) { return '' }
    $value = [System.IO.File]::ReadAllText($Path, $Encoding)
    if ($value.Length -le $MaxChars) { return $value }
    $head = [Math]::Floor($MaxChars / 3)
    $tail = $MaxChars - $head
    return $value.Substring(0, $head) + "`r`n[... Ausgabe gekuerzt; Original: $($value.Length) Zeichen ...]`r`n" + $value.Substring($value.Length - $tail)
}

function Add-OutputSection {
    param([System.Collections.Generic.List[string]]$Lines, [string]$Name, [string]$Content)
    $Lines.Add("**$Name**")
    $Lines.Add('')
    if ([string]::IsNullOrEmpty($Content)) { $Lines.Add('*(no output)*'); $Lines.Add(''); return }
    $fence = '````'
    while ($Content.Contains($fence)) { $fence += '`' }
    $Lines.Add($fence + 'text')
    $Lines.Add($Content.TrimEnd("`r", "`n"))
    $Lines.Add($fence)
    $Lines.Add('')
}

$Root = [System.IO.Path]::GetFullPath($Root)
if (-not [System.IO.Directory]::Exists($Root)) { throw "Project folder does not exist: $Root" }
if ([string]::IsNullOrWhiteSpace($ReportPath)) { $ReportPath = Join-Path $Root ('test-output\NativeStack-TestReport-' + (Get-Date -Format 'yyyyMMdd-HHmmss') + '.md') }
elseif (-not [System.IO.Path]::IsPathRooted($ReportPath)) { $ReportPath = Join-Path $Root $ReportPath }
$ReportPath = [System.IO.Path]::GetFullPath($ReportPath)
$reportFolder = Split-Path -Path $ReportPath -Parent
[System.IO.Directory]::CreateDirectory($reportFolder) | Out-Null

$executables = [System.Collections.Generic.List[object]]::new()
$missingDirectories = [System.Collections.Generic.List[string]]::new()
foreach ($platform in $Platforms) {
    $directory = Join-Path $Root ('bin\' + $platform)
    if (-not (Test-Path -LiteralPath $directory -PathType Container)) { $missingDirectories.Add('bin\' + $platform); continue }
    foreach ($exe in @(Get-ChildItem -LiteralPath $directory -Filter '*.exe' -File -Recurse | Sort-Object FullName)) {
        $relative = $exe.FullName.Substring($Root.Length).TrimStart([char[]]@('\', '/')).Replace('\', '/')
        $executables.Add([pscustomobject]@{ File = $exe; Relative = $relative; Platform = $platform })
    }
}

try { $outputEncoding = [Console]::OutputEncoding } catch { $outputEncoding = [System.Text.Encoding]::Default }
$utf8 = [System.Text.UTF8Encoding]::new($false)
$isAdmin = ([Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$runStarted = Get-Date
$temporary = Join-Path ([System.IO.Path]::GetTempPath()) ('NativeStack-Runner-' + [Guid]::NewGuid().ToString('N'))
[System.IO.Directory]::CreateDirectory($temporary) | Out-Null
$results = [System.Collections.Generic.List[object]]::new()

try {
    for ($i = 0; $i -lt $executables.Count; $i++) {
        $item = $executables[$i]
        $stdoutPath = Join-Path $temporary ('{0:D3}.stdout.txt' -f ($i + 1))
        $stderrPath = Join-Path $temporary ('{0:D3}.stderr.txt' -f ($i + 1))
        $process = $null
        $stdoutStream = $null
        $stderrStream = $null
        $stdoutTask = $null
        $stderrTask = $null
        $started = $false
        $startError = ''
        $captureError = ''
        $status = 'OK'
        $exitCode = '-'
        $timer = [System.Diagnostics.Stopwatch]::StartNew()
        Write-Host ('[{0}/{1}] {2}' -f ($i + 1), $executables.Count, $item.Relative)
        try {
            $startInfo = [System.Diagnostics.ProcessStartInfo]::new()
            $startInfo.FileName = $item.File.FullName
            $startInfo.WorkingDirectory = $item.File.DirectoryName
            $startInfo.UseShellExecute = $false
            $startInfo.CreateNoWindow = $true
            $startInfo.RedirectStandardInput = $true
            $startInfo.RedirectStandardOutput = $true
            $startInfo.RedirectStandardError = $true
            $process = [System.Diagnostics.Process]::new()
            $process.StartInfo = $startInfo
            if (-not $process.Start()) { throw 'Prozessstart lieferte False.' }
            $started = $true
            $process.StandardInput.Close()
            $stdoutStream = [System.IO.File]::Open($stdoutPath, [System.IO.FileMode]::Create, [System.IO.FileAccess]::Write, [System.IO.FileShare]::ReadWrite)
            $stderrStream = [System.IO.File]::Open($stderrPath, [System.IO.FileMode]::Create, [System.IO.FileAccess]::Write, [System.IO.FileShare]::ReadWrite)
            $stdoutTask = $process.StandardOutput.BaseStream.CopyToAsync($stdoutStream)
            $stderrTask = $process.StandardError.BaseStream.CopyToAsync($stderrStream)
            while (-not $process.WaitForExit(250)) {
                $bytes = 0L
                if ([System.IO.File]::Exists($stdoutPath)) { $bytes += ([System.IO.FileInfo]::new($stdoutPath)).Length }
                if ([System.IO.File]::Exists($stderrPath)) { $bytes += ([System.IO.FileInfo]::new($stderrPath)).Length }
                if ($bytes -ge ([long]$MaxCaptureMB * 1MB)) { $status = 'OUTPUT_LIMIT'; break }
                if ($timer.Elapsed.TotalSeconds -ge $TimeoutSeconds) { $status = 'TIMEOUT'; break }
            }
            if ($status -ne 'OK' -and -not $process.HasExited) {
                try { & (Join-Path $env:SystemRoot 'System32\taskkill.exe') /PID $process.Id /T /F *> $null } catch { }
                if (-not $process.WaitForExit(3000)) { try { $process.Kill() } catch { } }
                if (-not $process.WaitForExit(3000)) { $status = 'KILL_FAILED' }
            }
            if ($process.HasExited) { $exitCode = [int]$process.ExitCode }
            elseif ($status -eq 'OK') { $status = 'PROCESS_STILL_RUNNING' }
            if ($status -eq 'OK' -and $exitCode -ne 0) { $status = 'EXIT_ERROR' }
        } catch {
            $status = $(if ($started) { 'RUNNER_ERROR' } else { 'START_ERROR' })
            $startError = $_.Exception.ToString()
            if ($started -and $null -ne $process -and -not $process.HasExited) {
                try { & (Join-Path $env:SystemRoot 'System32\taskkill.exe') /PID $process.Id /T /F *> $null } catch { }
                if (-not $process.WaitForExit(3000)) { try { $process.Kill() } catch { } }
                $process.WaitForExit(3000) | Out-Null
            }
            if ($started -and $null -ne $process -and $process.HasExited) { $exitCode = [int]$process.ExitCode }
        } finally {
            foreach ($copy in @(@('stdout', $stdoutTask), @('stderr', $stderrTask))) {
                if ($null -eq $copy[1]) { continue }
                try {
                    if (-not $copy[1].Wait(3000)) { $captureError += ($copy[0] + ': write did not complete. ') }
                } catch { $captureError += ($copy[0] + ': ' + $_.Exception.Message + ' ') }
            }
            if ($null -ne $stdoutStream) { $stdoutStream.Dispose() }
            if ($null -ne $stderrStream) { $stderrStream.Dispose() }
            if ($null -ne $process) { $process.Dispose() }
            $timer.Stop()
        }
        if ($status -eq 'OK' -and $captureError) { $status = 'CAPTURE_ERROR' }
        $stdout = Read-CapturedText -Path $stdoutPath -Encoding $outputEncoding -MaxChars ($MaxReportKB * 1024)
        $stderr = Read-CapturedText -Path $stderrPath -Encoding $outputEncoding -MaxChars ($MaxReportKB * 1024)
        if ($status -eq 'OK' -and (($stdout + "`n" + $stderr) -match '(?im)^\s*(FAIL(?:ED)?\s*:|ERROR\s*:)')) { $status = 'FAIL_OUTPUT' }
        $results.Add([pscustomobject]@{ File = $item.Relative; Platform = $item.Platform; Status = $status; ExitCode = $exitCode; Duration = [Math]::Round($timer.Elapsed.TotalSeconds, 2); Stdout = $stdout; Stderr = $stderr; StartError = $startError; CaptureError = $captureError })
        Write-Host ('  {0} | Exit code: {1} | {2:N2} s' -f $status, $exitCode, $timer.Elapsed.TotalSeconds)
    }
} finally {
    Remove-Item -LiteralPath $temporary -Recurse -Force -ErrorAction SilentlyContinue
}

$okCount = @($results | Where-Object { $_.Status -eq 'OK' }).Count
$failedCount = $results.Count - $okCount
$lines = [System.Collections.Generic.List[string]]::new()
$lines.Add('# NativeStack - execution and test report')
$lines.Add('')
$lines.Add('| Property | Value |')
$lines.Add('|---|---|')
$lines.Add('| Start | ' + $runStarted.ToString('yyyy-MM-dd HH:mm:ss zzz') + ' |')
$lines.Add('| End | ' + (Get-Date).ToString('yyyy-MM-dd HH:mm:ss zzz') + ' |')
$lines.Add('| Windows | ' + [Environment]::OSVersion.VersionString.Replace('|', '\|') + ' |')
$lines.Add('| PowerShell | ' + $PSVersionTable.PSVersion.ToString() + ' |')
$lines.Add('| Administrator rights | ' + $(if ($isAdmin) { 'Yes' } else { 'No' }) + ' |')
$lines.Add('| Platforms | ' + ($Platforms -join ', ') + ' |')
$lines.Add('| Time limit per EXE | ' + $TimeoutSeconds + ' seconds |')
$lines.Add('| Output limit per EXE | ' + $MaxCaptureMB + ' MiB |')
$lines.Add('| Text encoding of the EXE output | ' + $outputEncoding.WebName + ' |')
$lines.Add('| EXE files found | ' + $executables.Count + ' |')
$lines.Add('| Succeeded | ' + $okCount + ' |')
$lines.Add('| Failed or unusual | ' + $failedCount + ' |')
$lines.Add('')
$lines.Add('An exit code of 0 does not prove functional correctness. The output can contain sensitive process and system data; review it before sharing.')
$lines.Add('')
if ($missingDirectories.Count -gt 0) {
    $lines.Add('**Missing bin folders:** ' + ($missingDirectories -join ', '))
    $lines.Add('')
}
$lines.Add('## Overview')
$lines.Add('')
$lines.Add('| No. | Program | Result | Exit code | Duration (s) |')
$lines.Add('|---:|---|---|---:|---:|')
for ($i = 0; $i -lt $results.Count; $i++) {
    $r = $results[$i]
    $lines.Add('| ' + ($i + 1) + ' | `' + $r.File + '` | ' + $r.Status + ' | ' + $r.ExitCode + ' | ' + $r.Duration.ToString('0.00', [Globalization.CultureInfo]::InvariantCulture) + ' |')
}
if ($results.Count -eq 0) { $lines.Add('| - | No EXE found | - | - | - |') }
$lines.Add('')
$lines.Add('## Details')
$lines.Add('')
for ($i = 0; $i -lt $results.Count; $i++) {
    $r = $results[$i]
    $lines.Add('### ' + ($i + 1) + '. `' + $r.File + '`')
    $lines.Add('')
    $lines.Add('**Status:** ' + $r.Status + ' | **Exit code:** ' + $r.ExitCode + ' | **Run time:** ' + $r.Duration.ToString('0.00', [Globalization.CultureInfo]::InvariantCulture) + ' s')
    $lines.Add('')
    if ($r.StartError) { $lines.Add('**Process/runner error:** ' + $r.StartError); $lines.Add('') }
    if ($r.CaptureError) { $lines.Add('**Output capture:** ' + $r.CaptureError); $lines.Add('') }
    Add-OutputSection -Lines $lines -Name 'stdout' -Content $r.Stdout
    Add-OutputSection -Lines $lines -Name 'stderr' -Content $r.Stderr
}
[System.IO.File]::WriteAllText($ReportPath, ($lines -join "`r`n") + "`r`n", $utf8)
Write-Host ''
Write-Host "Report: $ReportPath"
Write-Host "Succeeded: $okCount | Failed or unusual: $failedCount | Total: $($results.Count)"
if ($results.Count -eq 0) { exit 2 }
if ($failedCount -gt 0) { exit 1 }
