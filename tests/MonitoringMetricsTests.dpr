// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program MonitoringMetricsTests;

{$APPTYPE CONSOLE}

uses
  NativeProcesses.NtApi.Buffer in '..\NativeProcesses\src\NativeProcesses.NtApi.Buffer.pas',
  NativeProcesses.NtApi.Provider in '..\NativeProcesses\src\NativeProcesses.NtApi.Provider.pas',
  NativeProcesses.NtApi.Types in '..\NativeProcesses\src\NativeProcesses.NtApi.Types.pas',
  NativeProcesses.Processes in '..\NativeProcesses\src\NativeProcesses.Processes.pas',
  System.SysUtils, NativeProcesses.Snapshots in '..\NativeProcesses\src\NativeProcesses.Snapshots.pas', NativeProcesses.Monitoring.Metrics in '..\NativeProcesses\src\NativeProcesses.Monitoring.Metrics.pas';

procedure Require(AOk: Boolean; const AMessage: string);
begin
  if not AOk then raise Exception.Create(AMessage);
end;

procedure Check;
var
  Sampler: TNativeProcessMetricSampler;
  Sample: TNativeProcessSnapshotInfo;
  Metric: TNativeProcessMetric;
begin
  Sampler := TNativeProcessMetricSampler.Create(2);
  try
    Sample := Default(TNativeProcessSnapshotInfo);
    Sample.ProcessInfo.ProcessId := 4242;
    Sample.ProcessInfo.CreateTime := 100;
    Sample.UserTime := 10000000;
    Sample.ReadBytes := 100;
    Metric := Sampler.Update(Sample, 1000);
    Require(not Metric.CpuValid and not Metric.IoRatesValid, 'First sample cannot have rates');
    Sample.UserTime := 15000000;
    Sample.ReadBytes := 600;
    Sample.ReadOperations := 5;
    Metric := Sampler.Update(Sample, 2000);
    Require(Metric.CpuValid and (Abs(Metric.CpuPercent - 25.0) < 0.0001), 'Normalized CPU percent');
    Require(Metric.IoRatesValid and (Abs(Metric.ReadBytesPerSecond - 500.0) < 0.0001), 'I/O delta rate');
    Sample.ProcessInfo.CreateTime := 200;
    Metric := Sampler.Update(Sample, 3000);
    Require(not Metric.CpuValid, 'PID reuse retained old CPU sample');
    Sample.ReadBytes := 1;
    Metric := Sampler.Update(Sample, 4000);
    Require(not Metric.IoRatesValid, 'Counter reset misclassified as throughput');
  finally
    Sampler.Free;
  end;
end;

begin
  try
    Check;
    Writeln('PASS: generation-safe CPU, I/O rates, reset behavior');
  except
    on E: Exception do begin Writeln(ErrOutput, 'FAIL: ', E.Message); ExitCode := 1; end;
  end;
end.
