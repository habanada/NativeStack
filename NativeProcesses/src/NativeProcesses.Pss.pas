// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeProcesses.Pss;

interface

uses
  Winapi.Windows, System.SysUtils;

{$ALIGN 8}

type
  TNativePssRegion = record
    BaseAddress: NativeUInt;
    AllocationBase: NativeUInt;
    RegionSize: UInt64;
    AllocationProtect: Cardinal;
    State: Cardinal;
    Protect: Cardinal;
    MemoryType: Cardinal;
    MappedFileName: string;
  end;

  TNativePssSnapshot = record
    ProcessId: Cardinal;
    CreateTime: UInt64;
    Regions: TArray<TNativePssRegion>;
  end;

  TNativePssStage = (npsNone, npsOpenProcess, npsIdentityBefore, npsCapture, npsRegionCount, npsMarkerCreate, npsWalk, npsValidation, npsIdentityAfter, npsMarkerFree, npsSnapshotFree);

  TNativePssFailure = record
    Stage: TNativePssStage;
    ErrorCode: Cardinal;
  end;

  TNativePssVaEntry = record
    BaseAddress: Pointer;
    AllocationBase: Pointer;
    AllocationProtect: Cardinal;
    RegionSize: NativeUInt;
    State: Cardinal;
    Protect: Cardinal;
    MemoryType: Cardinal;
    TimeDateStamp: Cardinal;
    SizeOfImage: Cardinal;
    ImageBase: Pointer;
    CheckSum: Cardinal;
    MappedFileNameLength: Word;
    MappedFileName: PWideChar;
  end;

  INativePssBackend = interface
    ['{F317E962-A2D5-4953-B3BA-5507C54D65E2}']
    function OpenTarget(AProcessId: Cardinal; out AProcess: THandle): Cardinal;
    function ReadCreateTime(AProcess: THandle; out ACreateTime: UInt64): Cardinal;
    function Capture(AProcess: THandle; out ASnapshot: THandle): Cardinal;
    function ReadRegionCount(ASnapshot: THandle; out ACount: Cardinal): Cardinal;
    function CreateMarker(out AMarker: THandle): Cardinal;
    function Walk(ASnapshot, AMarker: THandle; out AEntry: TNativePssVaEntry): Cardinal;
    function FreeMarker(AMarker: THandle): Cardinal;
    function FreeSnapshot(ASnapshot: THandle): Cardinal;
    procedure CloseTarget(AProcess: THandle);
  end;

  TNativePssWindowsBackend = class(TInterfacedObject, INativePssBackend)
  private type
    TPssCaptureProc = function(AProcess: THandle; AFlags, AContext: Cardinal; out ASnapshot: THandle): Cardinal; stdcall;
    TPssQueryProc = function(ASnapshot: THandle; AClass: Cardinal; ABuffer: Pointer; ALength: Cardinal): Cardinal; stdcall;
    TPssWalkCreateProc = function(AAllocator: Pointer; out AMarker: THandle): Cardinal; stdcall;
    TPssWalkProc = function(ASnapshot: THandle; AClass: Cardinal; AMarker: THandle; ABuffer: Pointer; ALength: Cardinal): Cardinal; stdcall;
    TPssWalkFreeProc = function(AMarker: THandle): Cardinal; stdcall;
    TPssFreeProc = function(AProcess, ASnapshot: THandle): Cardinal; stdcall;
  private
    FCapture: TPssCaptureProc;
    FQuery: TPssQueryProc;
    FWalkCreate: TPssWalkCreateProc;
    FWalk: TPssWalkProc;
    FWalkFree: TPssWalkFreeProc;
    FSnapshotFree: TPssFreeProc;
  public
    constructor Create;
    function OpenTarget(AProcessId: Cardinal; out AProcess: THandle): Cardinal;
    function ReadCreateTime(AProcess: THandle; out ACreateTime: UInt64): Cardinal;
    function Capture(AProcess: THandle; out ASnapshot: THandle): Cardinal;
    function ReadRegionCount(ASnapshot: THandle; out ACount: Cardinal): Cardinal;
    function CreateMarker(out AMarker: THandle): Cardinal;
    function Walk(ASnapshot, AMarker: THandle; out AEntry: TNativePssVaEntry): Cardinal;
    function FreeMarker(AMarker: THandle): Cardinal;
    function FreeSnapshot(ASnapshot: THandle): Cardinal;
    procedure CloseTarget(AProcess: THandle);
  end;

  TNativePssInspector = class
  private
    FBackend: INativePssBackend;
    class function CopyRegion(const AEntry: TNativePssVaEntry; out ARegion: TNativePssRegion): Boolean; static;
  public
    constructor Create(const ABackend: INativePssBackend);
    function TryCapture(AProcessId: Cardinal; out ASnapshot: TNativePssSnapshot; out AFailure: TNativePssFailure): Boolean;
  end;

implementation

const
  PssCaptureVaSpace = $00000800;
  PssQueryVaSpace = 3;
  PssWalkVaSpace = 1;
  MaxPssRegions = 262144;
  MaxPssMappedNameBytes = 32768;

constructor TNativePssWindowsBackend.Create;
var
  LKernel: HMODULE;
begin
  inherited Create;
  LKernel := GetModuleHandle('kernel32.dll');
  if LKernel = 0 then Exit;
  FCapture := TPssCaptureProc(GetProcAddress(LKernel, 'PssCaptureSnapshot'));
  FQuery := TPssQueryProc(GetProcAddress(LKernel, 'PssQuerySnapshot'));
  FWalkCreate := TPssWalkCreateProc(GetProcAddress(LKernel, 'PssWalkMarkerCreate'));
  FWalk := TPssWalkProc(GetProcAddress(LKernel, 'PssWalkSnapshot'));
  FWalkFree := TPssWalkFreeProc(GetProcAddress(LKernel, 'PssWalkMarkerFree'));
  FSnapshotFree := TPssFreeProc(GetProcAddress(LKernel, 'PssFreeSnapshot'));
end;

function TNativePssWindowsBackend.OpenTarget(AProcessId: Cardinal; out AProcess: THandle): Cardinal;
begin
  AProcess := 0;
  if AProcessId = 0 then Exit(ERROR_INVALID_PARAMETER);
  AProcess := Winapi.Windows.OpenProcess(PROCESS_QUERY_INFORMATION or PROCESS_VM_READ, False, AProcessId);
  if AProcess = 0 then Exit(GetLastError);
  Result := ERROR_SUCCESS;
end;

function TNativePssWindowsBackend.ReadCreateTime(AProcess: THandle; out ACreateTime: UInt64): Cardinal;
var
  LCreate, LExit, LKernel, LUser: TFileTime;
begin
  ACreateTime := 0;
  if not GetProcessTimes(AProcess, LCreate, LExit, LKernel, LUser) then Exit(GetLastError);
  ACreateTime := (UInt64(LCreate.dwHighDateTime) shl 32) or LCreate.dwLowDateTime;
  Result := ERROR_SUCCESS;
end;

function TNativePssWindowsBackend.Capture(AProcess: THandle; out ASnapshot: THandle): Cardinal;
begin
  ASnapshot := 0;
  if not Assigned(FCapture) then Exit(ERROR_CALL_NOT_IMPLEMENTED);
  Result := FCapture(AProcess, PssCaptureVaSpace, 0, ASnapshot);
end;

function TNativePssWindowsBackend.ReadRegionCount(ASnapshot: THandle; out ACount: Cardinal): Cardinal;
begin
  ACount := 0;
  if not Assigned(FQuery) then Exit(ERROR_CALL_NOT_IMPLEMENTED);
  Result := FQuery(ASnapshot, PssQueryVaSpace, @ACount, SizeOf(ACount));
end;

function TNativePssWindowsBackend.CreateMarker(out AMarker: THandle): Cardinal;
begin
  AMarker := 0;
  if not Assigned(FWalkCreate) then Exit(ERROR_CALL_NOT_IMPLEMENTED);
  Result := FWalkCreate(nil, AMarker);
end;

function TNativePssWindowsBackend.Walk(ASnapshot, AMarker: THandle; out AEntry: TNativePssVaEntry): Cardinal;
begin
  AEntry := Default(TNativePssVaEntry);
  if not Assigned(FWalk) then Exit(ERROR_CALL_NOT_IMPLEMENTED);
  Result := FWalk(ASnapshot, PssWalkVaSpace, AMarker, @AEntry, SizeOf(AEntry));
end;

function TNativePssWindowsBackend.FreeMarker(AMarker: THandle): Cardinal;
begin
  if not Assigned(FWalkFree) then Exit(ERROR_CALL_NOT_IMPLEMENTED);
  Result := FWalkFree(AMarker);
end;

function TNativePssWindowsBackend.FreeSnapshot(ASnapshot: THandle): Cardinal;
begin
  if not Assigned(FSnapshotFree) then Exit(ERROR_CALL_NOT_IMPLEMENTED);
  Result := FSnapshotFree(GetCurrentProcess, ASnapshot);
end;

procedure TNativePssWindowsBackend.CloseTarget(AProcess: THandle);
begin
  if AProcess <> 0 then CloseHandle(AProcess);
end;

constructor TNativePssInspector.Create(const ABackend: INativePssBackend);
begin
  inherited Create;
  if ABackend = nil then raise EArgumentNilException.Create('ABackend');
  FBackend := ABackend;
end;

class function TNativePssInspector.CopyRegion(const AEntry: TNativePssVaEntry; out ARegion: TNativePssRegion): Boolean;
var
  LBase, LSize: NativeUInt;
begin
  ARegion := Default(TNativePssRegion);
  LBase := NativeUInt(AEntry.BaseAddress);
  LSize := AEntry.RegionSize;
  if (LSize = 0) or (LBase > High(NativeUInt) - LSize) or
    (AEntry.MappedFileNameLength > MaxPssMappedNameBytes) or
    ((AEntry.MappedFileNameLength and 1) <> 0) or
    ((AEntry.MappedFileNameLength <> 0) and (AEntry.MappedFileName = nil)) then Exit(False);
  ARegion.BaseAddress := LBase;
  ARegion.AllocationBase := NativeUInt(AEntry.AllocationBase);
  ARegion.RegionSize := LSize;
  ARegion.AllocationProtect := AEntry.AllocationProtect;
  ARegion.State := AEntry.State;
  ARegion.Protect := AEntry.Protect;
  ARegion.MemoryType := AEntry.MemoryType;
  if AEntry.MappedFileNameLength <> 0 then
    SetString(ARegion.MappedFileName, AEntry.MappedFileName, AEntry.MappedFileNameLength div SizeOf(WideChar));
  Result := True;
end;

function TNativePssInspector.TryCapture(AProcessId: Cardinal; out ASnapshot: TNativePssSnapshot; out AFailure: TNativePssFailure): Boolean;
var
  LProcess, LSnapshot, LMarker: THandle;
  LBefore, LAfter: UInt64;
  LCount, LCode: Cardinal;
  I: Integer;
  LEntries: TArray<TNativePssRegion>;
  LEntry: TNativePssVaEntry;
  LSuccessful: Boolean;
begin
  Result := False;
  ASnapshot := Default(TNativePssSnapshot);
  AFailure := Default(TNativePssFailure);
  AFailure.Stage := npsOpenProcess;
  AFailure.ErrorCode := FBackend.OpenTarget(AProcessId, LProcess);
  if AFailure.ErrorCode <> ERROR_SUCCESS then Exit(False);
  if LProcess = 0 then
  begin
    AFailure.ErrorCode := ERROR_INVALID_HANDLE;
    Exit(False);
  end;
  LSnapshot := 0;
  LMarker := 0;
  LSuccessful := False;
  try
    AFailure.Stage := npsIdentityBefore;
    AFailure.ErrorCode := FBackend.ReadCreateTime(LProcess, LBefore);
    if AFailure.ErrorCode <> ERROR_SUCCESS then Exit(False);
    if LBefore = 0 then
    begin
      AFailure.ErrorCode := ERROR_INVALID_DATA;
      Exit(False);
    end;
    AFailure.Stage := npsCapture;
    AFailure.ErrorCode := FBackend.Capture(LProcess, LSnapshot);
    if AFailure.ErrorCode <> ERROR_SUCCESS then Exit(False);
    if LSnapshot = 0 then
    begin
      AFailure.ErrorCode := ERROR_INVALID_HANDLE;
      Exit(False);
    end;
    AFailure.Stage := npsRegionCount;
    AFailure.ErrorCode := FBackend.ReadRegionCount(LSnapshot, LCount);
    if AFailure.ErrorCode <> ERROR_SUCCESS then Exit(False);
    if LCount > MaxPssRegions then
    begin
      AFailure.ErrorCode := ERROR_BAD_LENGTH;
      Exit(False);
    end;
    AFailure.Stage := npsMarkerCreate;
    AFailure.ErrorCode := FBackend.CreateMarker(LMarker);
    if AFailure.ErrorCode <> ERROR_SUCCESS then Exit(False);
    if LMarker = 0 then
    begin
      AFailure.ErrorCode := ERROR_INVALID_HANDLE;
      Exit(False);
    end;
    SetLength(LEntries, LCount);
    for I := 0 to Integer(LCount) - 1 do
    begin
      AFailure.Stage := npsWalk;
      AFailure.ErrorCode := FBackend.Walk(LSnapshot, LMarker, LEntry);
      if AFailure.ErrorCode <> ERROR_SUCCESS then Exit(False);
      if not CopyRegion(LEntry, LEntries[I]) then
      begin
        AFailure.Stage := npsValidation;
        AFailure.ErrorCode := ERROR_INVALID_DATA;
        Exit(False);
      end;
    end;
    AFailure.Stage := npsWalk;
    AFailure.ErrorCode := FBackend.Walk(LSnapshot, LMarker, LEntry);
    if AFailure.ErrorCode <> ERROR_NO_MORE_ITEMS then
    begin
      if AFailure.ErrorCode = ERROR_SUCCESS then AFailure.ErrorCode := ERROR_INVALID_DATA;
      Exit(False);
    end;
    AFailure.Stage := npsIdentityAfter;
    AFailure.ErrorCode := FBackend.ReadCreateTime(LProcess, LAfter);
    if AFailure.ErrorCode <> ERROR_SUCCESS then Exit(False);
    if LAfter <> LBefore then
    begin
      AFailure.ErrorCode := ERROR_INVALID_DATA;
      Exit(False);
    end;
    LSuccessful := True;
  finally
    if LMarker <> 0 then
    begin
      LCode := FBackend.FreeMarker(LMarker);
      if (LCode <> ERROR_SUCCESS) and LSuccessful then
      begin
        LSuccessful := False;
        AFailure.Stage := npsMarkerFree;
        AFailure.ErrorCode := LCode;
      end;
    end;
    if LSnapshot <> 0 then
    begin
      LCode := FBackend.FreeSnapshot(LSnapshot);
      if (LCode <> ERROR_SUCCESS) and LSuccessful then
      begin
        LSuccessful := False;
        AFailure.Stage := npsSnapshotFree;
        AFailure.ErrorCode := LCode;
      end;
    end;
    FBackend.CloseTarget(LProcess);
  end;
  if not LSuccessful then Exit(False);
  ASnapshot.ProcessId := AProcessId;
  ASnapshot.CreateTime := LBefore;
  ASnapshot.Regions := LEntries;
  AFailure := Default(TNativePssFailure);
  Result := True;
end;

end.
