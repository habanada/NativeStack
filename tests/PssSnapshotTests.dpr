// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program PssSnapshotTests;

{$APPTYPE CONSOLE}

uses
  Winapi.Windows, System.SysUtils, NativeProcesses.Pss in '..\NativeProcesses\src\NativeProcesses.Pss.pas';

type
  TMockPssMode = (pmSuccess, pmEmpty, pmDenied, pmCountOverflow, pmInvalidRegion, pmWalkFailed, pmChangedIdentity, pmFreeFailed, pmNameInvalid);

  TMockPssBackend = class(TInterfacedObject, INativePssBackend)
  private
    FMode: TMockPssMode;
    FIndex: Integer;
    FTimeCalls: Integer;
    FMarkerFreed: Integer;
    FSnapshotFreed: Integer;
    FClosed: Integer;
    FName: string;
  public
    constructor Create(AMode: TMockPssMode);
    function OpenTarget(AProcessId: Cardinal; out AProcess: THandle): Cardinal;
    function ReadCreateTime(AProcess: THandle; out ACreateTime: UInt64): Cardinal;
    function Capture(AProcess: THandle; out ASnapshot: THandle): Cardinal;
    function ReadRegionCount(ASnapshot: THandle; out ACount: Cardinal): Cardinal;
    function CreateMarker(out AMarker: THandle): Cardinal;
    function Walk(ASnapshot, AMarker: THandle; out AEntry: TNativePssVaEntry): Cardinal;
    function FreeMarker(AMarker: THandle): Cardinal;
    function FreeSnapshot(ASnapshot: THandle): Cardinal;
    procedure CloseTarget(AProcess: THandle);
    property MarkerFreed: Integer read FMarkerFreed;
    property SnapshotFreed: Integer read FSnapshotFreed;
    property Closed: Integer read FClosed;
  end;

procedure Check(AValue: Boolean; const AMessage: string);
begin
  if not AValue then raise Exception.Create(AMessage);
end;

constructor TMockPssBackend.Create(AMode: TMockPssMode);
begin
  inherited Create;
  FMode := AMode;
  FName := '\Device\HarddiskVolume3\sample.dll';
end;

function TMockPssBackend.OpenTarget(AProcessId: Cardinal; out AProcess: THandle): Cardinal;
begin
  AProcess := 0;
  if FMode = pmDenied then Exit(ERROR_ACCESS_DENIED);
  if AProcessId = 0 then Exit(ERROR_INVALID_PARAMETER);
  AProcess := 10;
  Result := ERROR_SUCCESS;
end;

function TMockPssBackend.ReadCreateTime(AProcess: THandle; out ACreateTime: UInt64): Cardinal;
begin
  Inc(FTimeCalls);
  ACreateTime := 1234567;
  if (FMode = pmChangedIdentity) and (FTimeCalls = 2) then Inc(ACreateTime);
  Result := ERROR_SUCCESS;
end;

function TMockPssBackend.Capture(AProcess: THandle; out ASnapshot: THandle): Cardinal;
begin
  ASnapshot := 20;
  Result := ERROR_SUCCESS;
end;

function TMockPssBackend.ReadRegionCount(ASnapshot: THandle; out ACount: Cardinal): Cardinal;
begin
  ACount := 2;
  if FMode = pmEmpty then ACount := 0;
  if FMode = pmCountOverflow then ACount := 262145;
  Result := ERROR_SUCCESS;
end;

function TMockPssBackend.CreateMarker(out AMarker: THandle): Cardinal;
begin
  AMarker := 30;
  Result := ERROR_SUCCESS;
end;

function TMockPssBackend.Walk(ASnapshot, AMarker: THandle; out AEntry: TNativePssVaEntry): Cardinal;
begin
  AEntry := Default(TNativePssVaEntry);
  if (FMode = pmWalkFailed) and (FIndex = 1) then Exit(ERROR_ACCESS_DENIED);
  if (FMode = pmEmpty) or (FIndex >= 2) then Exit(ERROR_NO_MORE_ITEMS);
  AEntry.BaseAddress := Pointer(NativeUInt($10000) + NativeUInt(FIndex * $1000));
  AEntry.AllocationBase := Pointer(NativeUInt($10000));
  AEntry.RegionSize := $1000;
  AEntry.State := MEM_COMMIT;
  AEntry.Protect := PAGE_READONLY;
  AEntry.MemoryType := MEM_IMAGE;
  AEntry.MappedFileName := PWideChar(FName);
  AEntry.MappedFileNameLength := Length(FName) * SizeOf(WideChar);
  if (FMode = pmInvalidRegion) and (FIndex = 1) then AEntry.RegionSize := High(NativeUInt);
  if (FMode = pmNameInvalid) and (FIndex = 1) then Inc(AEntry.MappedFileNameLength);
  Inc(FIndex);
  Result := ERROR_SUCCESS;
end;

function TMockPssBackend.FreeMarker(AMarker: THandle): Cardinal;
begin
  Inc(FMarkerFreed);
  Result := ERROR_SUCCESS;
end;

function TMockPssBackend.FreeSnapshot(ASnapshot: THandle): Cardinal;
begin
  Inc(FSnapshotFreed);
  if FMode = pmFreeFailed then Exit(ERROR_INVALID_HANDLE);
  Result := ERROR_SUCCESS;
end;

procedure TMockPssBackend.CloseTarget(AProcess: THandle);
begin
  Inc(FClosed);
end;

procedure TestSuccess(AMode: TMockPssMode; AExpectedCount: Integer);
var
  LMock: TMockPssBackend;
  LSource: INativePssBackend;
  LInspector: TNativePssInspector;
  LSnapshot: TNativePssSnapshot;
  LFailure: TNativePssFailure;
begin
  LMock := TMockPssBackend.Create(AMode);
  LSource := LMock;
  LInspector := TNativePssInspector.Create(LSource);
  try
    Check(LInspector.TryCapture(42, LSnapshot, LFailure), 'Snapshot expected to succeed');
    Check(Length(LSnapshot.Regions) = AExpectedCount, 'Incorrect region count');
    Check((LSnapshot.CreateTime = 1234567) and (LSnapshot.ProcessId = 42), 'Incorrect process identity');
    if AExpectedCount <> 0 then
    begin
      Check((LSnapshot.Regions[0].BaseAddress = $10000) and (LSnapshot.Regions[0].RegionSize = $1000), 'Incorrect region address');
      Check(LSnapshot.Regions[0].MappedFileName = '\Device\HarddiskVolume3\sample.dll', 'Mapped path not copied');
    end;
    Check((LFailure.Stage = npsNone) and (LFailure.ErrorCode = 0), 'Success retains error');
    Check((LMock.MarkerFreed = 1) and (LMock.SnapshotFreed = 1) and (LMock.Closed = 1), 'Handle cleanup incomplete');
  finally
    LInspector.Free;
  end;
end;

procedure TestFailure(AMode: TMockPssMode; AStage: TNativePssStage; ACode: Cardinal; AMarker, ASnapshot, AClosed: Integer);
var
  LMock: TMockPssBackend;
  LSource: INativePssBackend;
  LInspector: TNativePssInspector;
  LSnapshot: TNativePssSnapshot;
  LFailure: TNativePssFailure;
begin
  LMock := TMockPssBackend.Create(AMode);
  LSource := LMock;
  LInspector := TNativePssInspector.Create(LSource);
  try
    Check(not LInspector.TryCapture(42, LSnapshot, LFailure), 'Expected PSS failure');
    Check((LFailure.Stage = AStage) and (LFailure.ErrorCode = ACode), 'Incorrect failure attribution');
    Check(Length(LSnapshot.Regions) = 0, 'A failure must return no partial regions');
    Check((LMock.MarkerFreed = AMarker) and (LMock.SnapshotFreed = ASnapshot) and (LMock.Closed = AClosed), 'Resource cleanup mismatch');
  finally
    LInspector.Free;
  end;
end;

begin
  try
    Check(SizeOf(TNativePssVaEntry) = 80, 'Win64 PSS_VA_SPACE_ENTRY ABI mismatch');
    TestSuccess(pmSuccess, 2);
    TestSuccess(pmEmpty, 0);
    TestFailure(pmDenied, npsOpenProcess, ERROR_ACCESS_DENIED, 0, 0, 0);
    TestFailure(pmCountOverflow, npsRegionCount, ERROR_BAD_LENGTH, 0, 1, 1);
    TestFailure(pmInvalidRegion, npsValidation, ERROR_INVALID_DATA, 1, 1, 1);
    TestFailure(pmWalkFailed, npsWalk, ERROR_ACCESS_DENIED, 1, 1, 1);
    TestFailure(pmChangedIdentity, npsIdentityAfter, ERROR_INVALID_DATA, 1, 1, 1);
    TestFailure(pmFreeFailed, npsSnapshotFree, ERROR_INVALID_HANDLE, 1, 1, 1);
    TestFailure(pmNameInvalid, npsValidation, ERROR_INVALID_DATA, 1, 1, 1);
    Writeln('PASS: PSS VA layout, empty snapshot, bounds, identity, errors, cleanup, all-or-nothing');
  except
    on E: Exception do begin Writeln(ErrOutput, 'FAIL: ', E.Message); ExitCode := 1; end;
  end;
end.
