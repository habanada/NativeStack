// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeProcesses.NtApi.NtdllMemory;

interface

uses
  Winapi.Windows, System.SysUtils, NativeProcesses.NtApi.Types, NativeProcesses.NtApi.Memory;

type
  TNtdllMemoryQuery = class(TInterfacedObject, INtMemoryQuery)
  private type
    TNtQueryVirtualMemoryProc = function(AHandle: THandle; AAddress: Pointer; AInfoClass: Cardinal; ABuffer: Pointer; ABufferLength: NativeUInt; AReturnLength: PNativeUInt): TNtStatus; stdcall;
    TNtReadVirtualMemoryProc = function(AHandle: THandle; AAddress: Pointer; ABuffer: Pointer; AByteCount: NativeUInt; ABytesRead: PNativeUInt): TNtStatus; stdcall;
  private
    FQuery: TNtQueryVirtualMemoryProc;
    FRead: TNtReadVirtualMemoryProc;
  public
    constructor Create;
    function QueryVirtualMemory(AHandle: THandle; AAddress: Pointer; AInfoClass: Cardinal; ABuffer: Pointer; ABufferLength: NativeUInt; out AReturnLength: NativeUInt): TNtStatus;
    function ReadVirtualMemory(AHandle: THandle; AAddress: Pointer; ABuffer: Pointer; AByteCount: NativeUInt; out ABytesRead: NativeUInt): TNtStatus;
    function GetBackendName: string;
  end;

implementation

constructor TNtdllMemoryQuery.Create;
var
  LModule: HMODULE;
begin
  inherited Create;
  LModule := GetModuleHandle('ntdll.dll');
  if LModule = 0 then raise EOSError.Create('ntdll.dll is not loaded');
  FQuery := TNtQueryVirtualMemoryProc(GetProcAddress(LModule, 'NtQueryVirtualMemory'));
  FRead := TNtReadVirtualMemoryProc(GetProcAddress(LModule, 'NtReadVirtualMemory'));
  if not Assigned(FQuery) or not Assigned(FRead) then
    raise EOSError.Create('Required memory NTAPI exports are unavailable');
end;

function TNtdllMemoryQuery.QueryVirtualMemory(AHandle: THandle; AAddress: Pointer; AInfoClass: Cardinal; ABuffer: Pointer; ABufferLength: NativeUInt; out AReturnLength: NativeUInt): TNtStatus;
begin
  AReturnLength := 0;
  Result := FQuery(AHandle, AAddress, AInfoClass, ABuffer, ABufferLength, @AReturnLength);
end;

function TNtdllMemoryQuery.ReadVirtualMemory(AHandle: THandle; AAddress: Pointer; ABuffer: Pointer; AByteCount: NativeUInt; out ABytesRead: NativeUInt): TNtStatus;
begin
  ABytesRead := 0;
  Result := FRead(AHandle, AAddress, ABuffer, AByteCount, @ABytesRead);
end;

function TNtdllMemoryQuery.GetBackendName: string;
begin
  Result := 'ntdll';
end;

end.
