// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program ImageCoordinatorTests;

{$APPTYPE CONSOLE}

uses
  NativeProcesses.Monitoring.Health in '..\NativeProcesses\src\NativeProcesses.Monitoring.Health.pas',
  NativeProcesses.Monitoring.Io in '..\NativeProcesses\src\NativeProcesses.Monitoring.Io.pas',
  NativeProcesses.Monitoring.Metrics in '..\NativeProcesses\src\NativeProcesses.Monitoring.Metrics.pas',
  NativeProcesses.Monitoring.ThreadMetrics in '..\NativeProcesses\src\NativeProcesses.Monitoring.ThreadMetrics.pas',
  NativeProcesses.Monitoring.Threads in '..\NativeProcesses\src\NativeProcesses.Monitoring.Threads.pas',
  NativeProcesses.NtApi.Buffer in '..\NativeProcesses\src\NativeProcesses.NtApi.Buffer.pas',
  NativeProcesses.NtApi.Provider in '..\NativeProcesses\src\NativeProcesses.NtApi.Provider.pas',
  NativeProcesses.NtApi.Types in '..\NativeProcesses\src\NativeProcesses.NtApi.Types.pas',
  System.SysUtils, NativeProcesses.Processes in '..\NativeProcesses\src\NativeProcesses.Processes.pas', NativeProcesses.Snapshots in '..\NativeProcesses\src\NativeProcesses.Snapshots.pas',
  NativeProcesses.Monitoring.Coordinator in '..\NativeProcesses\src\NativeProcesses.Monitoring.Coordinator.pas', NativeProcesses.Monitoring.State in '..\NativeProcesses\src\NativeProcesses.Monitoring.State.pas',
  NativeProcesses.Monitoring.Images in '..\NativeProcesses\src\NativeProcesses.Monitoring.Images.pas', NativeProcesses.Monitoring.Observations in '..\NativeProcesses\src\NativeProcesses.Monitoring.Observations.pas';

type
  TEmptyProcessSnapshot = class(TInterfacedObject, INativeProcessSnapshotSource)
  public
    function Capture: TNativeSystemSnapshot;
  end;

  TImageSource = class(TInterfacedObject, INativeImageSnapshotSource)
  public
    Successful: Boolean;
    Present: Boolean;
    StopCoordinator: TNativeProcessCoordinator;
    StopOnCapture: Boolean;
    function TryCaptureProcess(const AIdentity: TNativeProcessIdentity; out AImages: TArray<TNativeImageInfo>): Boolean;
  end;

function TEmptyProcessSnapshot.Capture: TNativeSystemSnapshot;
begin
  Result := Default(TNativeSystemSnapshot);
end;

function TImageSource.TryCaptureProcess(const AIdentity: TNativeProcessIdentity; out AImages: TArray<TNativeImageInfo>): Boolean;
var
  Change: TNativeProcessChange;
begin
  if StopOnCapture then StopCoordinator.StopProcess(AIdentity.ProcessId, AIdentity.CreateTime, Change);
  AImages := nil;
  Result := Successful;
  if not Result or not Present then Exit;
  SetLength(AImages, 1);
  AImages[0].Identity := AIdentity;
  AImages[0].BaseAddress := $100000;
  AImages[0].ImageSize := 4096;
  AImages[0].ImageName := 'test.dll';
end;

procedure Require(AValue: Boolean; const AMessage: string);
begin
  if not AValue then raise Exception.Create(AMessage);
end;

procedure Check;
var
  Source: INativeProcessSnapshotSource;
  ModuleSource: TImageSource;
  ModuleInterface: INativeImageSnapshotSource;
  Coordinator: TNativeProcessCoordinator;
  Info: TNativeProcessInfo;
  Change: TNativeProcessChange;
  Observation: TNativeProcessObservation;
  Changes: TArray<TNativeImageChange>;
  Identity: TNativeProcessIdentity;
begin
  Source := TEmptyProcessSnapshot.Create;
  Coordinator := TNativeProcessCoordinator.Create(Source, 2);
  try
    Info := Default(TNativeProcessInfo);
    Info.ProcessId := 42;
    Info.CreateTime := 100;
    Require(Coordinator.StartProcess(Info, Change), 'Process start rejected');
    Identity.ProcessId := 42;
    Identity.CreateTime := 100;
    Observation := Default(TNativeProcessObservation);
    Observation.Identity := Identity;
    Observation.Kind := TNativeObservationKind.ImageLoad;
    Observation.Address := $100000;
    Require(Coordinator.NoteImageObservation(Observation), 'Load hint rejected');
    ModuleSource := TImageSource.Create;
    ModuleInterface := ModuleSource;
    ModuleSource.Successful := False;
    Changes := Coordinator.ReconcileImages(Identity, ModuleInterface);
    Require(Length(Changes) = 0, 'Failed capture emitted changes');
    Require(Length(Coordinator.Images.Snapshot(Identity)) = 1, 'Failed capture erased observed images');
    ModuleSource.Successful := True;
    ModuleSource.Present := True;
    Changes := Coordinator.ReconcileImages(Identity, ModuleInterface);
    Require((Length(Changes) = 1) and (Changes[0].Kind = TNativeImageChangeKind.Confirmed), 'Complete snapshot did not confirm image');
    ModuleSource.Present := False;
    Changes := Coordinator.ReconcileImages(Identity, ModuleInterface);
    Require((Length(Changes) = 1) and (Changes[0].Kind = TNativeImageChangeKind.Removed), 'Empty complete snapshot did not remove image');
    Require(Coordinator.StartProcess(Info, Change) = False, 'Duplicate process start unexpectedly changed state');
    ModuleSource.Present := True;
    ModuleSource.StopCoordinator := Coordinator;
    ModuleSource.StopOnCapture := True;
    Changes := Coordinator.ReconcileImages(Identity, ModuleInterface);
    Require(Length(Changes) = 0, 'Capture for a retired process was applied');
    Require(Length(Coordinator.Images.Snapshot(Identity)) = 0, 'Retired process regained images after capture');
  finally
    Coordinator.Free;
  end;
end;

begin
  try
    Check;
    Writeln('PASS: image source failure preserves state; complete snapshots reconcile');
  except
    on E: Exception do begin Writeln(ErrOutput, 'FAIL: ', E.Message); ExitCode := 1; end;
  end;
end.
