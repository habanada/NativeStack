// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program ThreadMetricTests;

{$APPTYPE CONSOLE}

uses
  NativeProcesses.NtApi.Buffer in '..\NativeProcesses\src\NativeProcesses.NtApi.Buffer.pas',
  NativeProcesses.NtApi.Provider in '..\NativeProcesses\src\NativeProcesses.NtApi.Provider.pas',
  NativeProcesses.NtApi.Types in '..\NativeProcesses\src\NativeProcesses.NtApi.Types.pas',
  NativeProcesses.Processes in '..\NativeProcesses\src\NativeProcesses.Processes.pas',
  System.SysUtils, NativeProcesses.Snapshots in '..\NativeProcesses\src\NativeProcesses.Snapshots.pas', NativeProcesses.Monitoring.ThreadMetrics in '..\NativeProcesses\src\NativeProcesses.Monitoring.ThreadMetrics.pas';

procedure Require(AValue: Boolean; const AMessage: string);
begin
  if not AValue then raise Exception.Create(AMessage);
end;

procedure Check;
var
  Sampler: TNativeThreadMetricSampler;
  Info: TNativeThreadInfo;
  Metric: TNativeThreadMetric;
begin
  Sampler := TNativeThreadMetricSampler.Create(2);
  try
    Info := Default(TNativeThreadInfo);
    Info.Identity.ProcessId := 44;
    Info.Identity.CreateTime := 100;
    Info.ThreadId := 21;
    Info.CreateTime := 110;
    Info.UserTime := 1000000;
    Info.ContextSwitches := 10;
    Metric := Sampler.Update(Info, 1000);
    Require(not Metric.CpuValid and not Metric.ContextSwitchesValid, 'Initial rates must be invalid');
    Info.UserTime := 6000000;
    Info.ContextSwitches := 210;
    Metric := Sampler.Update(Info, 2000);
    Require(Metric.CpuValid and (Abs(Metric.CpuPercent - 25.0) < 0.0001), 'CPU normalization');
    Require(Metric.ContextSwitchesValid and (Abs(Metric.ContextSwitchesPerSecond - 200.0) < 0.0001), 'Context switch rate');
    Info.UserTime := 6500000;
    Metric := Sampler.Update(Info, 1500);
    Require(not Metric.CpuValid, 'Out-of-order timestamp must not produce a rate');
    Info.UserTime := 11000000;
    Info.ContextSwitches := 310;
    Metric := Sampler.Update(Info, 3000);
    Require(Metric.CpuValid and (Abs(Metric.CpuPercent - 25.0) < 0.0001), 'Out-of-order sample corrupted baseline');
    Info.CreateTime := 500;
    Metric := Sampler.Update(Info, 4000);
    Require(not Metric.CpuValid, 'Reused TID inherited CPU baseline');
    Info.ContextSwitches := 1;
    Metric := Sampler.Update(Info, 5000);
    Require(not Metric.ContextSwitchesValid, 'Reset counter reported as positive rate');
    Require(Sampler.Count = 2, 'Thread generations must remain separate');
    Sampler.RetireProcess(Info.Identity);
    Require(Sampler.Count = 0, 'RetireProcess left cached thread generations');
  finally
    Sampler.Free;
  end;
end;

begin
  try
    Check;
    Writeln('PASS: thread metrics, TID reuse, clock ordering, counter reset');
  except
    on E: Exception do begin Writeln(ErrOutput, 'FAIL: ', E.Message); ExitCode := 1; end;
  end;
end.
