# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Selahattin Erkoc
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'Acceptance.Helpers.ps1')
function Assert-True([bool]$Value, [string]$Message) { if (-not $Value) { throw $Message } }
$replayValid = "replay complete=TRUE records=5 rawEvents=2 decodedProperties=1 processSnapshots=1 dns=1 observations=1 health=1 captureDropped=0 hasLoss=FALSE temporalMatches=1 liveSessionsStarted=0`ncorrelationMode=TemporalOnly causalityProven=FALSE"
Assert-True ((Test-ReplayAcceptance $replayValid -RequireLiveCapture) -eq '') 'Valid replay rejected'
Assert-True ((Test-ReplayAcceptance ($replayValid.Replace('captureDropped=0', 'captureDropped=1'))) -ne '') 'Recording loss accepted'
Assert-True ((Test-ReplayAcceptance ($replayValid.Replace('hasLoss=FALSE', 'hasLoss=TRUE'))) -ne '') 'Transport loss hidden by replay'
Assert-True ((Test-ReplayAcceptance ($replayValid.Replace('rawEvents=2', 'rawEvents=0')) -RequireLiveCapture) -ne '') 'Live raw events missing'
Assert-True ((Test-ReplayAcceptance ($replayValid.Replace('causalityProven=FALSE', 'causalityProven=TRUE'))) -ne '') 'Replay causality claim accepted'
Assert-True ((ConvertTo-AcceptanceCommandLine @('simple', 'a b', '')) -eq 'simple "a b" ""') 'Argument quoting'
$dnsValid = "dnsProvider enabled=TRUE error=0`ndns decoded=3 ownCompleted=1 ownAddresses=1 queryCalls=1 queryError=0 queryFailures=0 udpSends=1 ownNetwork=2 temporalMatches=1 malformed=0 unsupported=0 consumerDrops=0 observationDrops=0 pending=0 consumerPending=0 ETWLost=0 realTimeBuffersLost=0 invalidEvents=0 handlerFailures=0 schemaFailures=0 propertyFailures=0 processTraceError=0`ncorrelationMode=TemporalOnly causalityProven=FALSE sessionStopped=TRUE finalSessionStatistics=TRUE"
Assert-True ((Test-DnsAcceptance $dnsValid) -eq '') 'Valid DNS sample rejected'
foreach ($field in @('queryFailures', 'malformed', 'consumerDrops', 'ETWLost', 'propertyFailures', 'consumerPending')) {
    Assert-True ((Test-DnsAcceptance ($dnsValid.Replace("$field=0", "$field=1"))) -ne '') "Nonzero DNS $field accepted"
}
Assert-True ((Test-DnsAcceptance ($dnsValid.Replace('temporalMatches=1', 'temporalMatches=0'))) -ne '') 'Unexercised correlation accepted'
Assert-True ((Test-DnsAcceptance ($dnsValid.Replace('causalityProven=FALSE', 'causalityProven=TRUE'))) -ne '') 'Causality claim accepted'
Assert-True ((Test-DnsAcceptance ($dnsValid.Replace('finalSessionStatistics=TRUE', 'finalSessionStatistics=FALSE'))) -ne '') 'Missing DNS trace-end evidence accepted'
$valid = 'observed=2 pending=0 consumerPending=0 observationDrops=0 consumerDrops=0 ETWLost=0 realTimeBuffersLost=0 invalidEvents=0 handlerFailures=0 schemaFailures=0 propertyFailures=0 slowHandlers=0 fileIoFastPath=1 processFastPath=2 selfReadBytes=65536 nameCacheMisses=1 processTraceError=0'
Assert-True ((Test-ResourceAcceptance $valid) -eq '') 'Valid resource sample rejected'
foreach ($field in @('consumerDrops', 'propertyFailures', 'slowHandlers', 'pending', 'consumerPending', 'processTraceError')) {
    Assert-True ((Test-ResourceAcceptance ($valid.Replace("$field=0", "$field=1"))) -ne '') "Nonzero $field accepted"
}
Assert-True ((Test-ResourceAcceptance ($valid.Replace('processFastPath=2', 'processFastPath=0'))) -ne '') 'Unexercised process path accepted'
Assert-True ((Test-ResourceAcceptance 'observed=0') -ne '') 'Missing counters accepted'
$namedRead = $valid + " fileLifecycleFastPath=2 selfReadObserved=1 selfReadNamed=1`nsessionStopped=TRUE finalSessionStatistics=TRUE"
Assert-True ((Test-FileNameAcceptance $namedRead) -eq '') 'Controlled named read rejected'
Assert-True ((Test-FileNameAcceptance ($namedRead.Replace('selfReadNamed=1', 'selfReadNamed=0'))) -ne '') 'Unnamed controlled read accepted'
Assert-True ((Test-FileNameAcceptance ($namedRead.Replace('finalSessionStatistics=TRUE', 'finalSessionStatistics=FALSE'))) -ne '') 'Missing final loss statistics accepted'
Assert-True ((Test-ResourceAcceptance ($valid + "`n" + $valid.Replace('consumerDrops=0', 'consumerDrops=1'))) -ne '') 'Final loss counter ignored'
Assert-True ((Test-WmiAcceptance "kind=0 PID=42 name=fixture`nkind=1 PID=42 name=fixture" 42) -eq '') 'Matched lifetime rejected'
Assert-True ((Test-WmiAcceptance "kind=0 PID=42 name=fixture`nkind=1 PID=43 name=fixture" 42) -ne '') 'Other process satisfied WMI stop'
Assert-True ((Test-WmiAcceptance 'kind=0 PID=420 name=fixture' 42) -ne '') 'PID prefix collision accepted'
$health = '  Health etw_lost=0 etw_buffers_lost=0 trace_queue_dropped=0 observation_dropped=0 dispatch_queue_dropped=0 subscriber_queue_dropped=0 tdh_schema_failures=0 tdh_property_failures=0'
Assert-True ((Test-MonitoringAcceptance ("Cycle 1 processes=1`n" + $health) 1) -eq '') 'Valid monitoring rejected'
Assert-True ((Test-MonitoringAcceptance ("Cycle 1 processes=1`n" + $health) 2) -ne '') 'Incomplete monitoring accepted'
Assert-True ((Test-MonitoringAcceptance ("Cycle 1 processes=1`n" + $health.Replace('etw_lost=0', 'etw_lost=3')) 1) -ne '') 'Monitoring loss accepted'
$bytes = [byte[]]::new(256)
$bytes[0] = 0x4D; $bytes[1] = 0x5A; $bytes[60] = 128
$bytes[128] = 0x50; $bytes[129] = 0x45; $bytes[132] = 0x64; $bytes[133] = 0x86
$stream = [IO.MemoryStream]::new($bytes)
try { Assert-True ((Get-AcceptanceMachine $stream) -eq 0x8664) 'AMD64 PE rejected' }
finally { $stream.Dispose() }
$bytes[60] = 255
$stream = [IO.MemoryStream]::new($bytes)
try {
    $rejected = $false
    try { $null = Get-AcceptanceMachine $stream } catch { $rejected = $true }
    Assert-True $rejected 'Out-of-bounds PE offset accepted'
} finally { $stream.Dispose() }
$performance = @'
memory state=Enabled error=0
profile state=Enabled error=0
profilePrivilegeError=0
performance decoded=100 invalidPayloads=0 ownCpuSamples=1 ownVirtualAlloc=1 ownVirtualFree=1 workCycles=1 consumerDrops=0 observationDrops=0 pending=0 consumerPending=0 ETWLost=0 realTimeBuffersLost=0 invalidEvents=0 handlerFailures=0 processTraceError=0 decodeCalls=0
threatIntelligence state=AccessDenied error=5 events=0
sessionStopped=TRUE finalSessionStatistics=TRUE
profilePrivilegeRestored=TRUE
'@
Assert-True ((Test-PerformanceAcceptance $performance) -eq '') 'Valid performance denied-provider result rejected'
Assert-True ((Test-PerformanceAcceptance ($performance.Replace('consumerDrops=0', 'consumerDrops=1'))) -ne '') 'Performance loss accepted'
Assert-True ((Test-PerformanceAcceptance ($performance.Replace('ownCpuSamples=1', 'ownCpuSamples=0'))) -ne '') 'Unexercised sampling accepted'
Assert-True ((Test-PerformanceAcceptance ($performance.Replace('AccessDenied error=5', 'AccessDenied error=0'))) -ne '') 'Contradictory provider status accepted'
Assert-True ((Test-PerformanceAcceptance ($performance.Replace('profilePrivilegeRestored=TRUE', 'profilePrivilegeRestored=FALSE'))) -ne '') 'Privilege restore missing accepted'
$signatureLine = 'verdict=Trusted presence=Present revocation=CachedOnly complete=TRUE stableFile=TRUE error=0 stage= catalogAlgorithms=0'
$signatures = $signatureLine + "`n" + $signatureLine + "`n" + $signatureLine.Replace('Trusted presence=Present', 'Unsigned presence=Absent') + "`n    certificateSha256=" + ('A' * 64)
Assert-True ((Test-SignatureAcceptance $signatures) -eq '') 'Valid signature inspection rejected'
Assert-True ((Test-SignatureAcceptance ($signatures.Replace('complete=TRUE', 'complete=FALSE'))) -ne '') 'Incomplete signature accepted'
Assert-True ((Test-SignatureAcceptance ($signatures + "`nstateClosed=FALSE")) -ne '') 'Unclosed trust state accepted'
Assert-True ((Test-SignatureAcceptance ($signatures.Replace('presence=Present', 'presence=Absent'))) -ne '') 'Missing system signature accepted'
Assert-True ((Test-SignatureAcceptance ($signatures.Replace('verdict=Trusted', 'verdict=Indeterminate'))) -eq '') 'Offline uncertainty confused with inspection failure'
Write-Output 'PASS: signature/performance states, loss gates, final summaries, WMI lifetime, monitoring and bounded PE checks'
