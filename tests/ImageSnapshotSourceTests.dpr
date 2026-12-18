// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program ImageSnapshotSourceTests;

{$APPTYPE CONSOLE}

uses
  NativeProcesses.Monitoring.Observations in '..\NativeProcesses\src\NativeProcesses.Monitoring.Observations.pas',
  NativeProcesses.NtApi.Buffer in '..\NativeProcesses\src\NativeProcesses.NtApi.Buffer.pas',
  NativeProcesses.NtApi.Provider in '..\NativeProcesses\src\NativeProcesses.NtApi.Provider.pas',
  NativeProcesses.NtApi.Types in '..\NativeProcesses\src\NativeProcesses.NtApi.Types.pas',
  System.SysUtils, Winapi.Windows, NativeProcesses.Processes in '..\NativeProcesses\src\NativeProcesses.Processes.pas',
  NativeProcesses.Monitoring.Images in '..\NativeProcesses\src\NativeProcesses.Monitoring.Images.pas', NativeProcesses.Monitoring.ImageSnapshots in '..\NativeProcesses\src\NativeProcesses.Monitoring.ImageSnapshots.pas';

type
  TModuleBackendAccess = class(TWin32ModuleSnapshotBackend)
  public
    class function Normalize(const AModules: TArray<TNativeImageInfo>;
      out AUnique: TArray<TNativeImageInfo>): Boolean; static;
  end;

  TMockModuleBackend = class(TInterfacedObject, INativeModuleSnapshotBackend)
  public
    OpenCount: Integer;
    CloseCount: Integer;
    CaptureCount: Integer;
    GetTimeCount: Integer;
    OpenSucceeds: Boolean;
    CaptureSucceeds: Boolean;
    TimeSucceeds: Boolean;
    WrongBefore: Boolean;
    WrongAfter: Boolean;
    Duplicate: Boolean;
    ZeroSize: Boolean;
    ZeroBase: Boolean;
    OverflowAddress: Boolean;
    MissingPath: Boolean;
    InvalidHandle: Boolean;
    HasModule: Boolean;
    RaiseOnCapture: Boolean;
    function OpenProcessForQuery(APid: Cardinal): THandle;
    function TryGetCreateTime(AHandle: THandle; out ACreateTime: Int64): Boolean;
    function TryCaptureModules(APid: Cardinal; out AModules: TArray<TNativeImageInfo>): Boolean;
    procedure CloseProcessQuery(AHandle: THandle);
  end;

procedure Require(AValue: Boolean; const AMessage: string);
begin
  if not AValue then raise Exception.Create(AMessage);
end;

class function TModuleBackendAccess.Normalize(const AModules: TArray<TNativeImageInfo>;
  out AUnique: TArray<TNativeImageInfo>): Boolean;
begin
  Result := TryNormalizeModules(AModules, AUnique);
end;

procedure CheckToolhelpDuplicates;
var
  Rows, Unique: TArray<TNativeImageInfo>;
  Mode: Integer;
begin
  SetLength(Rows, 3);
  Rows[0] := Default(TNativeImageInfo);
  Rows[0].BaseAddress := $100000;
  Rows[0].ImageSize := 8192;
  Rows[0].ImageName := 'fixture.exe';
  Rows[1] := Rows[0];
  Rows[2] := Rows[0];
  Rows[2].BaseAddress := $200000;
  Rows[2].ImageName := 'fixture.dll';
  Require(TModuleBackendAccess.Normalize(Rows, Unique) and (Length(Unique) = 2) and
    (Unique[0].ImageName = 'fixture.exe') and (Unique[1].ImageName = 'fixture.dll'),
    'Identical Toolhelp duplicate not normalized in first-seen order');
  for Mode := 0 to 3 do
  begin
    Rows[1] := Rows[0];
    case Mode of
      0: Rows[1].ImageName := 'conflict.exe';
      1: Inc(Rows[1].ImageSize);
      2: Rows[1].Identity.ProcessId := 42;
      3: Rows[1].Identity.CreateTime := 100;
    end;
    SetLength(Unique, 1);
    Require(not TModuleBackendAccess.Normalize(Rows, Unique) and (Length(Unique) = 0),
      'Conflicting Toolhelp duplicate accepted or partial output exposed');
  end;
  Rows[1] := Rows[0];
  Rows[2].ImageName := '';
  Require(not TModuleBackendAccess.Normalize(Rows, Unique) and (Length(Unique) = 0), 'Invalid Toolhelp row accepted');
  Require(TModuleBackendAccess.Normalize([], Unique) and (Length(Unique) = 0), 'Empty normalization rejected');
end;

function TMockModuleBackend.OpenProcessForQuery(APid: Cardinal): THandle;
begin
  Inc(OpenCount);
  Require(APid = 123, 'Unexpected process ID');
  if InvalidHandle then Result := INVALID_HANDLE_VALUE
  else if OpenSucceeds then Result := THandle(42) else Result := 0;
end;

function TMockModuleBackend.TryGetCreateTime(AHandle: THandle; out ACreateTime: Int64): Boolean;
begin
  Require(AHandle = THandle(42), 'Unexpected process handle');
  Inc(GetTimeCount);
  ACreateTime := 1000;
  if (GetTimeCount = 1) and WrongBefore then Inc(ACreateTime);
  if (GetTimeCount = 2) and WrongAfter then Inc(ACreateTime);
  Result := TimeSucceeds;
end;

function TMockModuleBackend.TryCaptureModules(APid: Cardinal; out AModules: TArray<TNativeImageInfo>): Boolean;
begin
  Inc(CaptureCount);
  Require(APid = 123, 'Unexpected module process ID');
  if RaiseOnCapture then raise Exception.Create('Simulated capture exception');
  AModules := nil;
  if HasModule then
  begin
    SetLength(AModules, 1);
    AModules[0].BaseAddress := $100000;
    AModules[0].ImageSize := 8192;
    AModules[0].ImageName := 'sample.dll';
    if ZeroSize then AModules[0].ImageSize := 0;
    if ZeroBase then AModules[0].BaseAddress := 0;
    if OverflowAddress then AModules[0].BaseAddress := High(UInt64) - 100;
    if MissingPath then AModules[0].ImageName := '';
    if Duplicate then
    begin
      SetLength(AModules, 2);
      AModules[1] := AModules[0];
    end;
  end;
  Result := CaptureSucceeds;
end;

procedure TMockModuleBackend.CloseProcessQuery(AHandle: THandle);
begin
  Require(AHandle = THandle(42), 'Unexpected close handle');
  Inc(CloseCount);
end;

procedure Check(AOpen, ACapture, ATime, ABefore, AAfter, AHasModule, ADuplicate, AZeroSize, AExpected: Boolean; AExpectedCapture: Integer);
var
  Backend: TMockModuleBackend;
  Api: INativeModuleSnapshotBackend;
  Source: INativeImageSnapshotSource;
  Identity: TNativeProcessIdentity;
  Images: TArray<TNativeImageInfo>;
  Success: Boolean;
begin
  Backend := TMockModuleBackend.Create;
  Api := Backend;
  Backend.OpenSucceeds := AOpen;
  Backend.CaptureSucceeds := ACapture;
  Backend.TimeSucceeds := ATime;
  Backend.WrongBefore := ABefore;
  Backend.WrongAfter := AAfter;
  Backend.HasModule := AHasModule;
  Backend.Duplicate := ADuplicate;
  Backend.ZeroSize := AZeroSize;
  Source := TNativeToolhelpImageSnapshotSource.Create(Api);
  Identity.ProcessId := 123;
  Identity.CreateTime := 1000;
  SetLength(Images, 1);
  Success := Source.TryCaptureProcess(Identity, Images);
  Require(Success = AExpected, 'Unexpected capture result');
  Require(Backend.CaptureCount = AExpectedCapture, 'Unexpected capture call count');
  Require(Backend.CloseCount = Ord(AOpen), 'Query handle not closed exactly once');
  if not AExpected then Require(Length(Images) = 0, 'Failed capture returned partial data')
  else if AHasModule then
    Require((Length(Images) = 1) and (Images[0].Identity.ProcessId = 123) and
      (Images[0].Identity.CreateTime = 1000) and (Images[0].ImageName = 'sample.dll'), 'Module generation mismatch')
  else Require(Length(Images) = 0, 'Successful empty snapshot contains modules');
end;

procedure CheckInvalidEntries;
var
  Backend: TMockModuleBackend;
  Api: INativeModuleSnapshotBackend;
  Source: INativeImageSnapshotSource;
  Identity: TNativeProcessIdentity;
  Images: TArray<TNativeImageInfo>;
  Mode: Integer;
begin
  Identity.ProcessId := 123;
  Identity.CreateTime := 1000;
  for Mode := 1 to 4 do
  begin
    Backend := TMockModuleBackend.Create;
    Api := Backend;
    Backend.OpenSucceeds := True;
    Backend.CaptureSucceeds := True;
    Backend.TimeSucceeds := True;
    Backend.HasModule := True;
    Backend.ZeroBase := Mode = 1;
    Backend.OverflowAddress := Mode = 2;
    Backend.MissingPath := Mode = 3;
    Backend.InvalidHandle := Mode = 4;
    Source := TNativeToolhelpImageSnapshotSource.Create(Api);
    SetLength(Images, 1);
    Require(not Source.TryCaptureProcess(Identity, Images), 'Invalid snapshot accepted');
    Require(Length(Images) = 0, 'Invalid snapshot returned data');
    Require(Backend.CloseCount = Ord(Mode <> 4), 'Invalid handle was closed or valid handle leaked');
    if Mode = 4 then Require(Backend.CaptureCount = 0, 'Invalid handle reached capture');
    Source := nil;
    Api := nil;
  end;
end;

procedure CheckCaptureException;
var
  Backend: TMockModuleBackend;
  Api: INativeModuleSnapshotBackend;
  Source: INativeImageSnapshotSource;
  Identity: TNativeProcessIdentity;
  Images: TArray<TNativeImageInfo>;
  Raised: Boolean;
begin
  Backend := TMockModuleBackend.Create;
  Api := Backend;
  Backend.OpenSucceeds := True;
  Backend.TimeSucceeds := True;
  Backend.RaiseOnCapture := True;
  Source := TNativeToolhelpImageSnapshotSource.Create(Api);
  Identity.ProcessId := 123;
  Identity.CreateTime := 1000;
  Raised := False;
  try
    Source.TryCaptureProcess(Identity, Images);
  except
    on E: Exception do Raised := True;
  end;
  Require(Raised, 'Backend exception was suppressed');
  Require(Backend.CloseCount = 1, 'Exception leaked process query handle');
  Require(Length(Images) = 0, 'Exception leaked partial results');
end;

procedure CheckInvalidIdentity;
var
  Backend: TMockModuleBackend;
  Api: INativeModuleSnapshotBackend;
  Source: INativeImageSnapshotSource;
  Identity: TNativeProcessIdentity;
  Images: TArray<TNativeImageInfo>;
begin
  Backend := TMockModuleBackend.Create;
  Api := Backend;
  Source := TNativeToolhelpImageSnapshotSource.Create(Api);
  Identity := Default(TNativeProcessIdentity);
  Require(not Source.TryCaptureProcess(Identity, Images), 'Missing process identity accepted');
  Identity.ProcessId := 123;
  Require(not Source.TryCaptureProcess(Identity, Images), 'Missing process generation accepted');
  Require(Backend.OpenCount = 0, 'Invalid identity opened a process');
end;

begin
  try
    Check(True, True, True, False, False, True, False, False, True, 1);
    Check(True, True, True, False, False, False, False, False, True, 1);
    Check(False, True, True, False, False, True, False, False, False, 0);
    Check(True, True, True, True, False, True, False, False, False, 0);
    Check(True, True, True, False, True, True, False, False, False, 1);
    Check(True, False, True, False, False, True, False, False, False, 1);
    Check(True, True, False, False, False, True, False, False, False, 0);
    Check(True, True, True, False, False, True, True, False, False, 1);
    Check(True, True, True, False, False, True, False, True, False, 1);
    CheckInvalidIdentity;
    CheckInvalidEntries;
    CheckCaptureException;
    CheckToolhelpDuplicates;
    Writeln('PASS: module identity, strict source duplicates, identical Toolhelp normalization, conflicts and handles');
  except
    on E: Exception do begin Writeln(ErrOutput, 'FAIL: ', E.Message); ExitCode := 1; end;
  end;
end.
