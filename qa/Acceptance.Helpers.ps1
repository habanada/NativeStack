# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Selahattin Erkoc
Set-StrictMode -Version Latest

function ConvertTo-AcceptanceCommandLine {
    param([string[]]$Values)
    $quoted = foreach ($value in $Values) {
        if ($null -eq $value -or $value.IndexOf([char]0) -ge 0) { throw 'Invalid process argument' }
        if ($value.Length -gt 0 -and $value -notmatch '[\s"]') { $value; continue }
        $escaped = [regex]::Replace($value, '(\\*)"', '${1}${1}\"')
        $escaped = [regex]::Replace($escaped, '(\\+)$', '${1}${1}')
        '"' + $escaped + '"'
    }
    return $quoted -join ' '
}

function Read-AcceptanceOutput {
    param([string]$Path)
    $stream = [IO.FileStream]::new($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::ReadWrite)
    $reader = [IO.StreamReader]::new($stream, [Text.Encoding]::UTF8, $true)
    try { return $reader.ReadToEnd() }
    finally { $reader.Dispose() }
}

function Get-AcceptanceMachine {
    param([IO.Stream]$Stream)
    $reader = [IO.BinaryReader]::new($Stream, [Text.Encoding]::ASCII, $true)
    try {
        if ($Stream.Length -lt 64 -or $reader.ReadUInt16() -ne 0x5A4D) { throw 'Invalid DOS header' }
        $Stream.Position = 60
        $offset = $reader.ReadUInt32()
        if ($offset -lt 64 -or $offset -gt $Stream.Length - 6) { throw 'Invalid PE offset' }
        $Stream.Position = $offset
        if ($reader.ReadUInt32() -ne 0x4550) { throw 'Invalid PE signature' }
        return $reader.ReadUInt16()
    } finally { $reader.Dispose() }
}

function Get-AcceptanceCounters {
    param([string]$Line)
    $values = @{}
    foreach ($match in [regex]::Matches($Line, '\b([A-Za-z][A-Za-z0-9_]*)=(\d+)\b')) {
        $values[$match.Groups[1].Value] = [UInt64]::Parse($match.Groups[2].Value)
    }
    return $values
}

function Test-ResourceAcceptance {
    param([string]$Text)
    $summaries = @([regex]::Matches($Text, '(?m)^observed=.*$'))
    if ($summaries.Count -eq 0) { return 'Missing resource summary' }
    $stats = Get-AcceptanceCounters $summaries[-1].Value
    foreach ($key in @('observed', 'pending', 'consumerPending', 'observationDrops', 'consumerDrops',
        'ETWLost', 'realTimeBuffersLost', 'invalidEvents', 'handlerFailures', 'schemaFailures',
        'propertyFailures', 'slowHandlers', 'fileIoFastPath', 'processFastPath', 'selfReadBytes', 'processTraceError')) {
        if (-not $stats.ContainsKey($key)) { return "Missing resource counter: $key" }
    }
    foreach ($key in @('pending', 'consumerPending', 'observationDrops', 'consumerDrops', 'ETWLost',
        'realTimeBuffersLost', 'invalidEvents', 'handlerFailures', 'schemaFailures', 'propertyFailures', 'slowHandlers', 'processTraceError')) {
        if ($stats[$key] -ne 0) { return "Nonzero resource counter: $key=$($stats[$key])" }
    }
    foreach ($key in @('observed', 'fileIoFastPath', 'processFastPath', 'selfReadBytes')) {
        if ($stats[$key] -eq 0) { return "Unexercised resource path: $key" }
    }
    return ''
}

function Test-FileNameAcceptance {
    param([string]$Text)
    $summaries = @([regex]::Matches($Text, '(?m)^observed=.*$'))
    if ($summaries.Count -eq 0) { return 'Missing file-name coverage summary' }
    $stats = Get-AcceptanceCounters $summaries[-1].Value
    if ($Text -notmatch '(?m)^sessionStopped=TRUE finalSessionStatistics=TRUE\s*$') {
        return 'Final stopped-session statistics missing'
    }
    foreach ($key in @('fileLifecycleFastPath', 'selfReadObserved', 'selfReadNamed')) {
        if (-not $stats.ContainsKey($key) -or $stats[$key] -eq 0) { return "File-name path not exercised: $key" }
    }
    return ''
}

function Test-PerformanceAcceptance {
    param([string]$Text)
    $summaries = @([regex]::Matches($Text, '(?m)^performance decoded=.*$'))
    if ($summaries.Count -eq 0) { return 'Missing performance summary' }
    $stats = Get-AcceptanceCounters $summaries[-1].Value
    foreach ($key in @('decoded', 'ownCpuSamples', 'ownVirtualAlloc', 'ownVirtualFree', 'workCycles')) {
        if (-not $stats.ContainsKey($key) -or $stats[$key] -eq 0) { return "Unexercised performance path: $key" }
    }
    foreach ($key in @('invalidPayloads', 'consumerDrops', 'observationDrops', 'pending', 'consumerPending',
        'ETWLost', 'realTimeBuffersLost', 'invalidEvents', 'handlerFailures', 'processTraceError', 'decodeCalls')) {
        if (-not $stats.ContainsKey($key) -or $stats[$key] -ne 0) { return "Invalid performance counter: $key" }
    }
    foreach ($line in @('memory state=Enabled error=0', 'profile state=Enabled error=0',
        'profilePrivilegeError=0', 'profilePrivilegeRestored=TRUE', 'sessionStopped=TRUE finalSessionStatistics=TRUE')) {
        if ($Text -notmatch ('(?m)^' + [regex]::Escape($line) + '\s*$')) { return "Missing performance state: $line" }
    }
    $probe = @([regex]::Matches($Text, '(?m)^threatIntelligence state=(\w+) error=(\d+) events=(\d+)\s*$'))
    if ($probe.Count -eq 0) {
        return 'Missing or failed optional Threat-Intelligence probe'
    }
    $state = $probe[-1].Groups[1].Value
    $nativeError = [uint32]$probe[-1].Groups[2].Value
    if (-not (($state -eq 'Enabled' -and $nativeError -eq 0) -or
        ($state -eq 'AccessDenied' -and $nativeError -in @(5, 1314)) -or
        ($state -eq 'Unsupported' -and $nativeError -in @(50, 120, 1168, 4200)))) {
        return 'Inconsistent or failed optional Threat-Intelligence status'
    }
    return ''
}

function Test-SignatureAcceptance {
    param([string]$Text)
    $summaries = @([regex]::Matches($Text, '(?m)^verdict=.*$'))
    if ($summaries.Count -lt 3) { return 'Missing signature inspection summaries' }
    foreach ($summary in $summaries) {
        if ($summary.Value -notmatch '\brevocation=CachedOnly\b' -or
            $summary.Value -notmatch '\bcomplete=TRUE\b' -or
            $summary.Value -notmatch '\bstableFile=TRUE\b' -or
            $summary.Value -notmatch '\berror=0\b') { return 'Incomplete local signature inspection' }
    }
    if ($summaries[0].Value -notmatch '\bpresence=Present\b' -or
        $summaries[1].Value -notmatch '\bpresence=Present\b') { return 'Windows signature presence missing' }
    if ($Text -notmatch '(?m)^    certificateSha256=[0-9A-F]{64}\s*$') { return 'Signer fingerprint missing' }
    if ($Text -match 'stateClosed=FALSE|selectionError=[1-9]|closeStatus=0x(?!00000000)[0-9A-F]+') {
        return 'Signature state cleanup or selection failed'
    }
    return ''
}

function Test-ReplayAcceptance {
    param([string]$Text, [switch]$RequireLiveCapture)
    if ($Text -notmatch '(?m)^replay complete=TRUE .*\bliveSessionsStarted=0\s*$') { return 'Complete offline replay evidence missing' }
    $line = [regex]::Match($Text, '(?m)^replay complete=TRUE .*$').Value
    $values = Get-AcceptanceCounters $line
    foreach ($key in @('records', 'dns', 'observations', 'processSnapshots', 'health', 'temporalMatches')) {
        if (-not $values.ContainsKey($key) -or $values[$key] -le 0) { return "Replay counter missing or zero: $key" }
    }
    if (-not $values.ContainsKey('captureDropped') -or $values.captureDropped -ne 0 -or
        $line -notmatch '\bhasLoss=FALSE\b') { return 'Replay reports missing or nonzero capture loss' }
    if ($RequireLiveCapture -and (-not $values.ContainsKey('rawEvents') -or -not $values.ContainsKey('decodedProperties') -or
        $values.rawEvents -le 0 -or $values.decodedProperties -le 0)) {
        return 'Raw events or recorded DNS properties missing'
    }
    if ($Text -notmatch '(?m)^correlationMode=TemporalOnly causalityProven=FALSE\s*$') { return 'Replay correlation scope missing' }
    return ''
}

function Test-DnsAcceptance {
    param([string]$Text)
    if ($Text -notmatch '(?m)^dnsProvider enabled=TRUE error=0\s*$') { return 'DNS provider enable missing or failed' }
    $lines = @([regex]::Matches($Text, '(?m)^dns decoded=.*$'))
    if ($lines.Count -eq 0) { return 'DNS summary missing' }
    $values = Get-AcceptanceCounters $lines[-1].Value
    foreach ($key in @('decoded', 'ownCompleted', 'ownAddresses', 'queryCalls', 'udpSends', 'ownNetwork', 'temporalMatches')) {
        if (-not $values.ContainsKey($key) -or $values[$key] -le 0) { return "Controlled DNS counter missing or zero: $key" }
    }
    foreach ($key in @('queryError', 'queryFailures', 'malformed', 'unsupported', 'consumerDrops', 'observationDrops',
        'pending', 'consumerPending', 'ETWLost', 'realTimeBuffersLost', 'invalidEvents', 'handlerFailures',
        'schemaFailures', 'propertyFailures', 'processTraceError')) {
        if (-not $values.ContainsKey($key) -or $values[$key] -ne 0) { return "DNS failure or missing counter: $key" }
    }
    if ($Text -notmatch '(?m)^correlationMode=TemporalOnly causalityProven=FALSE sessionStopped=TRUE finalSessionStatistics=TRUE\s*$') {
        return 'DNS correlation scope or final stopped-session evidence missing'
    }
    return ''
}

function Test-WmiAcceptance {
    param([string]$Text, [int]$ChildId)
    if ($ChildId -le 0) { return 'No controlled WMI child process' }
    foreach ($kind in @(0, 1)) {
        if ($Text -notmatch "(?m)^kind=$kind PID=$ChildId\s") { return "Missing controlled WMI kind=$kind" }
    }
    return ''
}

function Test-MonitoringAcceptance {
    param([string]$Text, [int]$ExpectedCycles)
    if ([regex]::Matches($Text, '(?m)^Cycle \d+\b').Count -ne $ExpectedCycles) { return 'Incomplete monitoring cycles' }
    $health = @([regex]::Matches($Text, '(?m)^  Health .*$'))
    if ($health.Count -ne $ExpectedCycles) { return 'Incomplete monitoring health samples' }
    foreach ($sample in $health) {
        $values = Get-AcceptanceCounters $sample.Value
        foreach ($key in @('etw_lost', 'etw_buffers_lost', 'trace_queue_dropped', 'observation_dropped',
            'dispatch_queue_dropped', 'subscriber_queue_dropped', 'tdh_schema_failures', 'tdh_property_failures')) {
            if (-not $values.ContainsKey($key)) { return "Missing health counter: $key" }
            if ($values[$key] -ne 0) { return "Nonzero health counter: $key=$($values[$key])" }
        }
    }
    return ''
}
