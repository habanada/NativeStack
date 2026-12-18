// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program ThreadMetricCoordinatorTests;

{$APPTYPE CONSOLE}

uses
  NativeProcesses.Monitoring.Health in '..\NativeProcesses\src\NativeProcesses.Monitoring.Health.pas',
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
  NativeProcesses.Processes in '..\NativeProcesses\src\NativeProcesses.Processes.pas',
  System.SysUtils, NativeProcesses.Snapshots in '..\NativeProcesses\src\NativeProcesses.Snapshots.pas', NativeProcesses.Monitoring.Coordinator in '..\NativeProcesses\src\NativeProcesses.Monitoring.Coordinator.pas';

type
  TThreadSnapshotSource = class(TInterfacedObject, INativeProcessSnapshotSource)
  public
    Timestamp: UInt64;
    ThreadCreateTime: Int64;
    ThreadUserTime: Int64;
    function Capture: TNativeSystemSnapshot;
  end;

function TThreadSnapshotSource.Capture: TNativeSystemSnapshot;
begin
  Result := Default(TNativeSystemSnapshot);
  Result.CapturedTickMs := Timestamp;
  SetLength(Result.Processes, 1);
  Result.Processes[0].ProcessInfo.ProcessId := 42;
  Result.Processes[0].ProcessInfo.CreateTime := 100;
  SetLength(Result.Threads, 1);
  Result.Threads[0].Identity.ProcessId := 42;
  Result.Threads[0].Identity.CreateTime := 100;
  Result.Threads[0].ThreadId := 7;
  Result.Threads[0].CreateTime := ThreadCreateTime;
  Result.Threads[0].UserTime := ThreadUserTime;
end;

procedure Require(AValue: Boolean; const AMessage: string);
begin
  if not AValue then raise Exception.Create(AMessage);
end;

procedure Check;
var
  SourceObject: TThreadSnapshotSource;
  Source: INativeProcessSnapshotSource;
  Coordinator: TNativeProcessCoordinator;
  Batch: TNativeMonitorBatch;
begin
  SourceObject := TThreadSnapshotSource.Create;
  Source := SourceObject;
  Coordinator := TNativeProcessCoordinator.Create(Source, 2);
  try
    SourceObject.Timestamp := 1000;
    SourceObject.ThreadCreateTime := 101;
    SourceObject.ThreadUserTime := 1000000;
    Batch := Coordinator.Reconcile;
    Require((Length(Batch.ThreadMetrics) = 1) and not Batch.ThreadMetrics[0].CpuValid, 'Initial coordinator metric invalid');
    SourceObject.Timestamp := 2000;
    SourceObject.ThreadUserTime := 6000000;
    Batch := Coordinator.Reconcile;
    Require(Batch.ThreadMetrics[0].CpuValid and (Abs(Batch.ThreadMetrics[0].CpuPercent - 25.0) < 0.0001), 'Coordinator CPU rate');
    SourceObject.Timestamp := 3000;
    SourceObject.ThreadCreateTime := 300;
    Batch := Coordinator.Reconcile;
    Require((Length(Batch.ThreadChanges) = 1) and not Batch.ThreadMetrics[0].CpuValid, 'Thread replacement reused cached metric');
  finally
    Coordinator.Free;
  end;
end;

begin
  try
    Check;
    Writeln('PASS: coordinator integrates generation-safe thread rates');
  except
    on E: Exception do begin Writeln(ErrOutput, 'FAIL: ', E.Message); ExitCode := 1; end;
  end;
end.
