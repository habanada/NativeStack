// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program SnapshotBarrierTests;

{$APPTYPE CONSOLE}

uses
  NativeProcesses.Monitoring.Health in '..\NativeProcesses\src\NativeProcesses.Monitoring.Health.pas',
  NativeProcesses.Monitoring.Images in '..\NativeProcesses\src\NativeProcesses.Monitoring.Images.pas',
  NativeProcesses.Monitoring.Io in '..\NativeProcesses\src\NativeProcesses.Monitoring.Io.pas',
  NativeProcesses.Monitoring.Metrics in '..\NativeProcesses\src\NativeProcesses.Monitoring.Metrics.pas',
  NativeProcesses.Monitoring.ThreadMetrics in '..\NativeProcesses\src\NativeProcesses.Monitoring.ThreadMetrics.pas',
  NativeProcesses.NtApi.Buffer in '..\NativeProcesses\src\NativeProcesses.NtApi.Buffer.pas',
  NativeProcesses.NtApi.Provider in '..\NativeProcesses\src\NativeProcesses.NtApi.Provider.pas',
  NativeProcesses.NtApi.Types in '..\NativeProcesses\src\NativeProcesses.NtApi.Types.pas',
  System.SysUtils, NativeProcesses.Snapshots in '..\NativeProcesses\src\NativeProcesses.Snapshots.pas', NativeProcesses.Monitoring.Coordinator in '..\NativeProcesses\src\NativeProcesses.Monitoring.Coordinator.pas',
  NativeProcesses.Monitoring.Observations in '..\NativeProcesses\src\NativeProcesses.Monitoring.Observations.pas', NativeProcesses.Monitoring.Threads in '..\NativeProcesses\src\NativeProcesses.Monitoring.Threads.pas',
  NativeProcesses.Monitoring.State in '..\NativeProcesses\src\NativeProcesses.Monitoring.State.pas', NativeProcesses.Processes in '..\NativeProcesses\src\NativeProcesses.Processes.pas';

type
  TRacingSource = class(TInterfacedObject, INativeProcessSnapshotSource)
  public
    Coordinator: TNativeProcessCoordinator;
    FireThreadHint: Boolean;
    ThreadPresent: Boolean;
    TickMs: UInt64;
    function Capture: TNativeSystemSnapshot;
  end;

function TRacingSource.Capture: TNativeSystemSnapshot;
var
  Hint: TNativeProcessObservation;
begin
  if FireThreadHint then
  begin
    FireThreadHint := False;
    Hint := Default(TNativeProcessObservation);
    Hint.Identity.ProcessId := 42;
    Hint.Identity.CreateTime := 100;
    Hint.ThreadId := 7;
    Hint.Kind := TNativeObservationKind.ThreadStop;
    if not Coordinator.NoteThreadObservation(Hint) then raise Exception.Create('Concurrent hint was rejected');
  end;
  Result := Default(TNativeSystemSnapshot);
  Result.CapturedTickMs := TickMs;
  SetLength(Result.Processes, 1);
  Result.Processes[0].ProcessInfo.ProcessId := 42;
  Result.Processes[0].ProcessInfo.CreateTime := 100;
  if not ThreadPresent then Exit;
  SetLength(Result.Threads, 1);
  Result.Threads[0].Identity.ProcessId := 42;
  Result.Threads[0].Identity.CreateTime := 100;
  Result.Threads[0].ThreadId := 7;
  Result.Threads[0].CreateTime := 110;
end;

procedure Require(AValue: Boolean; const AMessage: string);
begin
  if not AValue then raise Exception.Create(AMessage);
end;

procedure Check;
var
  SourceObject: TRacingSource;
  Source: INativeProcessSnapshotSource;
  Coordinator: TNativeProcessCoordinator;
  Batch: TNativeMonitorBatch;
begin
  SourceObject := TRacingSource.Create;
  Source := SourceObject;
  Coordinator := TNativeProcessCoordinator.Create(Source, 2);
  try
    SourceObject.Coordinator := Coordinator;
    SourceObject.ThreadPresent := True;
    SourceObject.TickMs := 1000;
    Batch := Coordinator.Reconcile;
    Require(Length(Batch.ThreadChanges) = 1, 'Initial thread not registered');
    SourceObject.ThreadPresent := False;
    SourceObject.FireThreadHint := True;
    SourceObject.TickMs := 2000;
    Batch := Coordinator.Reconcile;
    Require(Length(Batch.ThreadChanges) = 0, 'New hint should prevent stale thread removal');
    Require(Coordinator.Threads.Stats.ActiveThreads = 1, 'Thread removed across capture barrier');
    SourceObject.TickMs := 3000;
    Batch := Coordinator.Reconcile;
    Require((Length(Batch.ThreadChanges) = 1) and (Batch.ThreadChanges[0].Kind = TNativeThreadChangeKind.Exited), 'Next clean snapshot failed to retire thread');
  finally
    Coordinator.Free;
  end;
end;

begin
  try
    Check;
    Writeln('PASS: event during capture survives snapshot barrier without callback deadlock');
  except
    on E: Exception do begin Writeln(ErrOutput, 'FAIL: ', E.Message); ExitCode := 1; end;
  end;
end.
