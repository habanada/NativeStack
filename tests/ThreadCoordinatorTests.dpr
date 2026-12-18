// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program ThreadCoordinatorTests;

{$APPTYPE CONSOLE}

uses
  NativeProcesses.Monitoring.Health in '..\NativeProcesses\src\NativeProcesses.Monitoring.Health.pas',
  NativeProcesses.Monitoring.Images in '..\NativeProcesses\src\NativeProcesses.Monitoring.Images.pas',
  NativeProcesses.Monitoring.Io in '..\NativeProcesses\src\NativeProcesses.Monitoring.Io.pas',
  NativeProcesses.Monitoring.Metrics in '..\NativeProcesses\src\NativeProcesses.Monitoring.Metrics.pas',
  NativeProcesses.Monitoring.State in '..\NativeProcesses\src\NativeProcesses.Monitoring.State.pas',
  NativeProcesses.Monitoring.ThreadMetrics in '..\NativeProcesses\src\NativeProcesses.Monitoring.ThreadMetrics.pas',
  NativeProcesses.NtApi.Buffer in '..\NativeProcesses\src\NativeProcesses.NtApi.Buffer.pas',
  NativeProcesses.NtApi.Provider in '..\NativeProcesses\src\NativeProcesses.NtApi.Provider.pas',
  NativeProcesses.NtApi.Types in '..\NativeProcesses\src\NativeProcesses.NtApi.Types.pas',
  System.SysUtils, NativeProcesses.Processes in '..\NativeProcesses\src\NativeProcesses.Processes.pas', NativeProcesses.Snapshots in '..\NativeProcesses\src\NativeProcesses.Snapshots.pas',
  NativeProcesses.Monitoring.Coordinator in '..\NativeProcesses\src\NativeProcesses.Monitoring.Coordinator.pas', NativeProcesses.Monitoring.Threads in '..\NativeProcesses\src\NativeProcesses.Monitoring.Threads.pas',
  NativeProcesses.Monitoring.Observations in '..\NativeProcesses\src\NativeProcesses.Monitoring.Observations.pas';

type
  TThreadMockSource = class(TInterfacedObject, INativeProcessSnapshotSource)
  public
    ProcessCreate: Int64;
    ThreadCreate: Int64;
    ThreadPresent: Boolean;
    function Capture: TNativeSystemSnapshot;
  end;

function TThreadMockSource.Capture: TNativeSystemSnapshot;
begin
  Result := Default(TNativeSystemSnapshot);
  Result.CapturedTickMs := 1000;
  SetLength(Result.Processes, 1);
  Result.Processes[0].ProcessInfo.ProcessId := 42;
  Result.Processes[0].ProcessInfo.CreateTime := ProcessCreate;
  if not ThreadPresent then Exit;
  SetLength(Result.Threads, 1);
  Result.Threads[0].Identity.ProcessId := 42;
  Result.Threads[0].Identity.CreateTime := ProcessCreate;
  Result.Threads[0].ThreadId := 7;
  Result.Threads[0].CreateTime := ThreadCreate;
end;

procedure Require(AValue: Boolean; const AMessage: string);
begin
  if not AValue then raise Exception.Create(AMessage);
end;

procedure Check;
var
  Source: TThreadMockSource;
  Coordinator: TNativeProcessCoordinator;
  Batch: TNativeMonitorBatch;
  Hint: TNativeProcessObservation;
begin
  Source := TThreadMockSource.Create;
  Source.ProcessCreate := 100;
  Source.ThreadCreate := 101;
  Source.ThreadPresent := True;
  Coordinator := TNativeProcessCoordinator.Create(Source, 2);
  try
    Batch := Coordinator.Reconcile;
    Require((Length(Batch.ThreadChanges) = 1) and
      (Batch.ThreadChanges[0].Kind = TNativeThreadChangeKind.Discovered), 'No initial thread');
    Hint := Default(TNativeProcessObservation);
    Hint.Identity.ProcessId := 42;
    Hint.Identity.CreateTime := 100;
    Hint.ThreadId := 7;
    Hint.Kind := TNativeObservationKind.ThreadStop;
    Require(Coordinator.NoteThreadObservation(Hint), 'Thread observation rejected');
    Require(Coordinator.NeedsRecovery, 'ETW hint did not mark reconciliation');
    Batch := Coordinator.Reconcile;
    Require(Length(Batch.ThreadChanges) = 0, 'Hint deleted confirmed thread');
    Source.ThreadCreate := 202;
    Batch := Coordinator.Reconcile;
    Require((Length(Batch.ThreadChanges) = 1) and
      (Batch.ThreadChanges[0].Kind = TNativeThreadChangeKind.Replaced), 'TID reuse was not detected');
    Source.ThreadPresent := False;
    Batch := Coordinator.Reconcile;
    Require((Length(Batch.ThreadChanges) = 1) and
      (Batch.ThreadChanges[0].Kind = TNativeThreadChangeKind.Exited), 'Missing thread termination');
    Source.ThreadPresent := True;
    Source.ProcessCreate := 300;
    Source.ThreadCreate := 303;
    Batch := Coordinator.Reconcile;
    Require((Length(Batch.ThreadChanges) = 1) and
      (Batch.ThreadChanges[0].Current.Identity.CreateTime = 300), 'Process generation not isolated');
  finally
    Coordinator.Free;
  end;
end;

begin
  try
    Check;
    Writeln('PASS: coordinated thread lifecycle, ETW hint, TID reuse');
  except
    on E: Exception do begin Writeln(ErrOutput, 'FAIL: ', E.Message); ExitCode := 1; end;
  end;
end.
