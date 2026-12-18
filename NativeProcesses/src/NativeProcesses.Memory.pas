// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeProcesses.Memory;

interface

uses
  Winapi.Windows, System.SysUtils, NativeProcesses.NtApi.Memory;

type
  TNativeMemoryRegion = record
    BaseAddress: NativeUInt;
    AllocationBase: NativeUInt;
    AllocationProtect: Cardinal;
    RegionSize: NativeUInt;
    State: Cardinal;
    Protect: Cardinal;
    MemoryType: Cardinal;
  end;

  ENativeMemoryQuery = class(Exception);

  TNativeMemoryInspector = class
  private
    FBackend: INtMemoryQuery;
  public
    constructor Create(const ABackend: INtMemoryQuery);
    function QueryRegion(AHandle: THandle; AAddress: NativeUInt): TNativeMemoryRegion;
    function ReadBytes(AHandle: THandle; AAddress: NativeUInt; ACount: NativeUInt): TBytes;
  end;

implementation

uses
  NativeProcesses.NtApi.Types;

constructor TNativeMemoryInspector.Create(const ABackend: INtMemoryQuery);
begin
  inherited Create;
  if ABackend = nil then raise EArgumentNilException.Create('ABackend');
  FBackend := ABackend;
end;

function TNativeMemoryInspector.QueryRegion(AHandle: THandle; AAddress: NativeUInt): TNativeMemoryRegion;
var
  LInfo: TNtMemoryBasicInformation;
  LLength: NativeUInt;
  LStatus: TNtStatus;
begin
  LInfo := Default(TNtMemoryBasicInformation);
  LStatus := FBackend.QueryVirtualMemory(AHandle, Pointer(AAddress), NtMemoryBasicInformation, @LInfo, SizeOf(LInfo), LLength);
  if not NtSucceeded(LStatus) then
    raise ENativeMemoryQuery.CreateFmt('NtQueryVirtualMemory failed: NTSTATUS 0x%.8x', [Cardinal(LStatus)]);
  if (LLength <> 0) and (LLength < SizeOf(LInfo)) then
    raise ENativeMemoryQuery.Create('NtQueryVirtualMemory returned truncated region data');
  Result.BaseAddress := NativeUInt(LInfo.BaseAddress);
  Result.AllocationBase := NativeUInt(LInfo.AllocationBase);
  Result.AllocationProtect := LInfo.AllocationProtect;
  Result.RegionSize := LInfo.RegionSize;
  Result.State := LInfo.State;
  Result.Protect := LInfo.Protect;
  Result.MemoryType := LInfo.MemoryType;
end;

function TNativeMemoryInspector.ReadBytes(AHandle: THandle; AAddress: NativeUInt; ACount: NativeUInt): TBytes;
const
  MaxReadSize = 16 * 1024 * 1024;
var
  LRead: NativeUInt;
  LStatus: TNtStatus;
begin
  if ACount > MaxReadSize then raise EArgumentOutOfRangeException.Create('ACount exceeds 16 MiB');
  SetLength(Result, ACount);
  if ACount = 0 then Exit;
  LStatus := FBackend.ReadVirtualMemory(AHandle, Pointer(AAddress), @Result[0], ACount, LRead);
  if not NtSucceeded(LStatus) then
    raise ENativeMemoryQuery.CreateFmt('NtReadVirtualMemory failed: NTSTATUS 0x%.8x', [Cardinal(LStatus)]);
  if LRead > ACount then raise ENativeMemoryQuery.Create('NtReadVirtualMemory returned an invalid read count');
  SetLength(Result, LRead);
end;

end.
