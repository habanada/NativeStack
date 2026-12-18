// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program MonitoringCoordinatorTests;

{$APPTYPE CONSOLE}

uses
  NativeProcesses.Monitoring.Images in '..\NativeProcesses\src\NativeProcesses.Monitoring.Images.pas',
  NativeProcesses.Monitoring.Io in '..\NativeProcesses\src\NativeProcesses.Monitoring.Io.pas',
  NativeProcesses.Monitoring.Metrics in '..\NativeProcesses\src\NativeProcesses.Monitoring.Metrics.pas',
  NativeProcesses.Monitoring.Observations in '..\NativeProcesses\src\NativeProcesses.Monitoring.Observations.pas',
  NativeProcesses.Monitoring.State in '..\NativeProcesses\src\NativeProcesses.Monitoring.State.pas',
  NativeProcesses.Monitoring.ThreadMetrics in '..\NativeProcesses\src\NativeProcesses.Monitoring.ThreadMetrics.pas',
  NativeProcesses.Monitoring.Threads in '..\NativeProcesses\src\NativeProcesses.Monitoring.Threads.pas',
  NativeProcesses.NtApi.Buffer in '..\NativeProcesses\src\NativeProcesses.NtApi.Buffer.pas',
  NativeProcesses.NtApi.Provider in '..\NativeProcesses\src\NativeProcesses.NtApi.Provider.pas',
  NativeProcesses.NtApi.Types in '..\NativeProcesses\src\NativeProcesses.NtApi.Types.pas',
  System.SysUtils, NativeProcesses.Processes in '..\NativeProcesses\src\NativeProcesses.Processes.pas', NativeProcesses.Snapshots in '..\NativeProcesses\src\NativeProcesses.Snapshots.pas',
  NativeProcesses.Monitoring.Coordinator in '..\NativeProcesses\src\NativeProcesses.Monitoring.Coordinator.pas', NativeProcesses.Monitoring.Health in '..\NativeProcesses\src\NativeProcesses.Monitoring.Health.pas';

type
  TMockSource = class(TInterfacedObject, INativeProcessSnapshotSource)
  public
    Tick: UInt64;
    CreateTime: Int64;
    CpuTime: Int64;
    function Capture: TNativeSystemSnapshot;
  end;

function TMockSource.Capture: TNativeSystemSnapshot;
begin
  Result := Default(TNativeSystemSnapshot);
  Result.CapturedTickMs := Tick;
  SetLength(Result.Processes, 1);
  Result.Processes[0].ProcessInfo.ProcessId := 10;
  Result.Processes[0].ProcessInfo.CreateTime := CreateTime;
  Result.Processes[0].UserTime := CpuTime;
  Result.Processes[0].ReadBytes := 100;
end;

procedure Require(AOk: Boolean; const AMessage: string);
begin
  if not AOk then raise Exception.Create(AMessage);
end;

procedure Check;
var
  Source: TMockSource;
  C: TNativeProcessCoordinator;
  Batch: TNativeMonitorBatch;
  Stats: TNativeTraceHealthSnapshot;
begin
  Source := TMockSource.Create;
  Source.Tick := 1000;
  Source.CreateTime := 100;
  Source.CpuTime := 1000000;
  C := TNativeProcessCoordinator.Create(Source, 2);
  try
    Batch := C.Reconcile;
    Require((Length(Batch.Changes) = 1) and (Length(Batch.Metrics) = 1), 'First reconciliation');
    Require(not Batch.Metrics[0].CpuValid, 'First sample rate incorrectly valid');
    Source.Tick := 2000;
    Source.CpuTime := 6000000;
    Batch := C.Reconcile;
    Require(Batch.Metrics[0].CpuValid, 'Second sample rate missing');
    Stats := Default(TNativeTraceHealthSnapshot);
    Stats.QueueDropped := 2;
    Require(C.ObserveTraceHealth(Stats) and C.NeedsRecovery, 'Lost events not marked');
    Source.Tick := 3000;
    Batch := C.Reconcile;
    Require(not C.NeedsRecovery, 'Successful snapshot did not clear recovery');
    Source.CreateTime := 200;
    Batch := C.Reconcile;
    Require((Length(Batch.Changes) = 1) and (not Batch.Metrics[0].CpuValid), 'PID reuse retained old metrics');
  finally
    C.Free;
  end;
end;

begin
  try
    Check;
    Writeln('PASS: snapshot, metric continuity, ETW recovery and PID reuse');
  except
    on E: Exception do begin Writeln(ErrOutput, 'FAIL: ', E.Message); ExitCode := 1; end;
  end;
end.
