// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program ImageRegistryTests;

{$APPTYPE CONSOLE}

uses
  NativeProcesses.NtApi.Buffer in '..\NativeProcesses\src\NativeProcesses.NtApi.Buffer.pas',
  NativeProcesses.NtApi.Provider in '..\NativeProcesses\src\NativeProcesses.NtApi.Provider.pas',
  NativeProcesses.NtApi.Types in '..\NativeProcesses\src\NativeProcesses.NtApi.Types.pas',
  System.SysUtils, NativeProcesses.Processes in '..\NativeProcesses\src\NativeProcesses.Processes.pas', NativeProcesses.Monitoring.Images in '..\NativeProcesses\src\NativeProcesses.Monitoring.Images.pas',
  NativeProcesses.Monitoring.Observations in '..\NativeProcesses\src\NativeProcesses.Monitoring.Observations.pas';

procedure Require(AValue: Boolean; const AMessage: string);
begin
  if not AValue then raise Exception.Create(AMessage);
end;

procedure Check;
var
  Registry: TNativeImageRegistry;
  Observation: TNativeProcessObservation;
  Change: TNativeImageChange;
  Image: TNativeImageInfo;
  Identity: TNativeProcessIdentity;
  Barrier: UInt64;
  Changes: TArray<TNativeImageChange>;
  Snapshot, ConfirmedImages: TArray<TNativeImageInfo>;
begin
  Registry := TNativeImageRegistry.Create;
  try
    Observation := Default(TNativeProcessObservation);
    Observation.Kind := TNativeObservationKind.ImageLoad;
    Observation.Identity.ProcessId := 42;
    Observation.Identity.CreateTime := 100;
    Observation.Address := $100000;
    Observation.Size := 4096;
    Observation.Timestamp := 10;
    Observation.Description := 'sample.dll';
    Require(Registry.NoteObservation(Observation, Change), 'Load hint rejected');
    Identity := Observation.Identity;
    Snapshot := Registry.Snapshot(Identity);
    Require((Length(Snapshot) = 1) and (Snapshot[0].Confidence = TNativeImageConfidence.Observed), 'Observed image incorrectly confirmed');
    Image := Snapshot[0];
    SetLength(ConfirmedImages, 1);
    ConfirmedImages[0] := Image;
    Barrier := Registry.BeginSnapshot;
    Changes := Registry.ReconcileAt(Identity, ConfirmedImages, Barrier);
    Require((Length(Changes) = 1) and (Changes[0].Kind = TNativeImageChangeKind.Confirmed), 'Snapshot did not confirm module');
    Observation.Kind := TNativeObservationKind.ImageUnload;
    Observation.Timestamp := 20;
    Barrier := Registry.BeginSnapshot;
    Require(Registry.NoteObservation(Observation, Change), 'Unload hint rejected');
    Changes := Registry.ReconcileAt(Identity, nil, Barrier);
    Require(Length(Changes) = 0, 'Concurrent unload event was overwritten by stale snapshot');
    Snapshot := Registry.Snapshot(Identity);
    Require((Length(Snapshot) = 1) and (Snapshot[0].Confidence = TNativeImageConfidence.UnloadPending), 'Pending unload was lost');
    Changes := Registry.Reconcile(Identity, nil);
    Require((Length(Changes) = 1) and (Changes[0].Kind = TNativeImageChangeKind.Removed), 'Fresh complete snapshot failed to remove image');
    Observation.Kind := TNativeObservationKind.ImageLoad;
    Observation.Identity.CreateTime := 200;
    Observation.Timestamp := 30;
    Require(Registry.NoteObservation(Observation, Change), 'Reused PID load rejected');
    Registry.RetireProcess(Identity);
    Identity.CreateTime := 200;
    Require(Length(Registry.Snapshot(Identity)) = 1, 'Retirement removed other process generation');
  finally
    Registry.Free;
  end;
end;

begin
  try
    Check;
    Writeln('PASS: image hints, confirmation, snapshot barrier and PID reuse');
  except
    on E: Exception do begin Writeln(ErrOutput, 'FAIL: ', E.Message); ExitCode := 1; end;
  end;
end.
