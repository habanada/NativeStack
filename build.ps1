# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Selahattin Erkoc
param([switch]$RunTests, [switch]$RunIntegration, [switch]$RunKernelIntegration)

$ErrorActionPreference = 'Stop'
$Root = $PSScriptRoot
$Output = Join-Path $Root 'bin\64'
$DcuRoot = Join-Path $Root 'dcu\64'
$SearchPaths = "$(Join-Path $Root 'NativeProcesses\src');$(Join-Path $Root 'NativeTrace\src')"
New-Item -ItemType Directory -Force -Path $Output | Out-Null
if (-not (Get-Command dcc64 -ErrorAction SilentlyContinue)) { throw 'Delphi Win64 compiler dcc64 is not available in PATH' }

function Build($RelativePath) {
  $Source = Join-Path $Root $RelativePath
  Write-Host "Building $RelativePath"
  $Name = [System.IO.Path]::GetFileNameWithoutExtension($Source)
  $DcuOutput = Join-Path $DcuRoot (Join-Path $Name 'CLI')
  New-Item -ItemType Directory -Force -Path $DcuOutput | Out-Null
  & dcc64 '-B' "-E$Output" "-N$DcuOutput" "-U$SearchPaths" $Source
  if ($LASTEXITCODE -ne 0) { throw "Build failed: $RelativePath" }
}

$Tests = @('RecordingTests', 'DnsEventTests', 'JobLimitTests', 'HandleDetailTests', 'SignatureTests', 'PerformanceEventTests', 'ProcessDetailTests', 'ResourceEventTests', 'WmiProcessTests', 'ProcessEnumerationTests', 'ProcessHandleTests', 'MemoryQueryTests', 'TraceAbiTests', 'TraceQueueTests', 'ProcessStateTests', 'ProcessEventTests', 'ProcessHistoryTests', 'SystemSnapshotTests', 'MonitoringMetricsTests', 'MonitoringHealthTests', 'MonitoringIoTests', 'MonitoringCoordinatorTests', 'KernelActivityTests', 'ObservationTests', 'SchemaCacheTests', 'ObservationHistoryTests', 'ThreadRegistryTests', 'SubscriptionTests', 'ExtendedDataTests', 'ThreadCoordinatorTests', 'ThreadMetricTests', 'ImageRegistryTests', 'ImageCoordinatorTests', 'SubscriptionFilterTests', 'PipelineFanoutTests', 'ThreadMetricCoordinatorTests', 'SnapshotBarrierTests', 'HandleSnapshotTests', 'ObjectQueryTests', 'TokenMitigationTests', 'ImageSnapshotSourceTests', 'NetworkSnapshotTests', 'PssSnapshotTests', 'DiagnosticsStackTests')
foreach ($Name in $Tests) { Build "tests\$Name.dpr" }
Build 'samples\RecordReplay\RecordReplay.dpr'
Build 'samples\DnsTrace\DnsTrace.dpr'
Build 'samples\JobInspect\JobInspect.dpr'
Build 'samples\HandleQueryWorker\HandleQueryWorker.dpr'
Build 'samples\HandleInspect\HandleInspect.dpr'
Build 'samples\SignatureInspect\SignatureInspect.dpr'
Build 'samples\PerformanceTrace\PerformanceTrace.dpr'
Build 'samples\ResourceTrace\ResourceTrace.dpr'
Build 'samples\WmiInspect\WmiInspect.dpr'
Build 'samples\ProcessList\ProcessList.dpr'
Build 'samples\ProcessInspect\ProcessInspect.dpr'
Build 'samples\MemoryInspect\MemoryInspect.dpr'
Build 'samples\TraceSession\TraceSession.dpr'
Build 'samples\SelfTrace\SelfTrace.dpr'
Build 'samples\ProcessReconcile\ProcessReconcile.dpr'
Build 'samples\LiveProcessTrace\LiveProcessTrace.dpr'
Build 'samples\MonitoringDemo\MonitoringDemo.dpr'
Build 'samples\LiveMonitoring\LiveMonitoring.dpr'
Build 'samples\ActivitySubscriptions\ActivitySubscriptions.dpr'
Build 'samples\SecurityInspect\SecurityInspect.dpr'
Build 'samples\ModuleInspect\ModuleInspect.dpr'
Build 'samples\NetworkInspect\NetworkInspect.dpr'
Build 'samples\PssInspect\PssInspect.dpr'
Build 'samples\StackInspect\StackInspect.dpr'

if ($RunTests) {
  foreach ($Name in $Tests) {
    Write-Host "Running $Name"
    & (Join-Path $Output "$Name.exe")
    if ($LASTEXITCODE -ne 0) { throw "Test failed: $Name" }
  }
}
if ($RunIntegration) {
  & (Join-Path $Output 'StackInspect.exe')
  if ($LASTEXITCODE -ne 0) { throw 'StackInspect integration test failed' }
  & (Join-Path $Output 'PssInspect.exe')
  if ($LASTEXITCODE -ne 0) { throw 'PssInspect integration test failed' }
  & (Join-Path $Output 'NetworkInspect.exe')
  if ($LASTEXITCODE -ne 0) { throw 'NetworkInspect integration test failed' }
  & (Join-Path $Output 'ModuleInspect.exe')
  if ($LASTEXITCODE -ne 0) { throw 'ModuleInspect integration test failed' }
  & (Join-Path $Output 'SecurityInspect.exe')
  if ($LASTEXITCODE -ne 0) { throw 'SecurityInspect integration test failed' }
  & (Join-Path $Output 'ProcessList.exe')
  if ($LASTEXITCODE -ne 0) { throw 'ProcessList integration test failed' }
  & (Join-Path $Output 'ProcessInspect.exe')
  if ($LASTEXITCODE -ne 0) { throw 'ProcessInspect integration test failed' }
  & (Join-Path $Output 'MemoryInspect.exe')
  if ($LASTEXITCODE -ne 0) { throw 'MemoryInspect integration test failed' }
  & (Join-Path $Output 'SelfTrace.exe')
  if ($LASTEXITCODE -ne 0) { throw 'SelfTrace integration test failed' }
  & (Join-Path $Output 'MonitoringDemo.exe')
  if ($LASTEXITCODE -ne 0) { throw 'MonitoringDemo integration test failed' }
  & (Join-Path $Output 'ActivitySubscriptions.exe')
  if ($LASTEXITCODE -ne 0) { throw 'ActivitySubscriptions integration test failed' }
  & (Join-Path $Output 'ProcessReconcile.exe')
  if ($LASTEXITCODE -ne 0) { throw 'ProcessReconcile integration test failed' }
}

if ($RunKernelIntegration) {
  & (Join-Path $Output 'LiveMonitoring.exe')
  if ($LASTEXITCODE -ne 0) { throw 'LiveMonitoring integration test failed' }
  & (Join-Path $Output 'LiveProcessTrace.exe')
  if ($LASTEXITCODE -ne 0) { throw 'LiveProcessTrace integration test failed' }
}
