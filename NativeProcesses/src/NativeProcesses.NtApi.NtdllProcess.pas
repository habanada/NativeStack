// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeProcesses.NtApi.NtdllProcess;

interface

uses
  Winapi.Windows, System.SysUtils, NativeProcesses.NtApi.Types, NativeProcesses.NtApi.Process;

type
  TNtdllProcessQuery = class(TInterfacedObject, INtProcessQuery)
  private type
    TNtOpenProcessProc = function(out AHandle: THandle; AAccess: Cardinal; AAttributes: Pointer; AClientId: Pointer): TNtStatus; stdcall;
    TNtQueryInformationProcessProc = function(AHandle: THandle; AInfoClass: Cardinal; ABuffer: Pointer; ALength: Cardinal; AReturnLength: PCardinal): TNtStatus; stdcall;
    TNtCloseProc = function(AHandle: THandle): TNtStatus; stdcall;
  private
    FOpen: TNtOpenProcessProc;
    FQuery: TNtQueryInformationProcessProc;
    FClose: TNtCloseProc;
  public
    constructor Create;
    function OpenProcess(AProcessId: NativeUInt; ADesiredAccess: Cardinal; out AHandle: THandle): TNtStatus;
    function QueryInformation(AHandle: THandle; AInfoClass: Cardinal; ABuffer: Pointer; ABufferLength: Cardinal; out AReturnLength: Cardinal): TNtStatus;
    function CloseProcess(AHandle: THandle): TNtStatus;
    function GetBackendName: string;
  end;

implementation

constructor TNtdllProcessQuery.Create;
var
  LModule: HMODULE;
begin
  inherited Create;
  LModule := GetModuleHandle('ntdll.dll');
  if LModule = 0 then raise EOSError.Create('ntdll.dll is not loaded');
  FOpen := TNtOpenProcessProc(GetProcAddress(LModule, 'NtOpenProcess'));
  FQuery := TNtQueryInformationProcessProc(GetProcAddress(LModule, 'NtQueryInformationProcess'));
  FClose := TNtCloseProc(GetProcAddress(LModule, 'NtClose'));
  if not Assigned(FOpen) or not Assigned(FQuery) or not Assigned(FClose) then
    raise EOSError.Create('Required process NTAPI exports are unavailable');
end;

function TNtdllProcessQuery.OpenProcess(AProcessId: NativeUInt; ADesiredAccess: Cardinal; out AHandle: THandle): TNtStatus;
var
  LAttributes: TNtObjectAttributes;
  LClient: TNtClientId;
begin
  AHandle := 0;
  LAttributes := Default(TNtObjectAttributes);
  LAttributes.Length := SizeOf(LAttributes);
  LClient := Default(TNtClientId);
  LClient.UniqueProcess := THandle(AProcessId);
  Result := FOpen(AHandle, ADesiredAccess, @LAttributes, @LClient);
end;

function TNtdllProcessQuery.QueryInformation(AHandle: THandle; AInfoClass: Cardinal; ABuffer: Pointer; ABufferLength: Cardinal; out AReturnLength: Cardinal): TNtStatus;
begin
  AReturnLength := 0;
  Result := FQuery(AHandle, AInfoClass, ABuffer, ABufferLength, @AReturnLength);
end;

function TNtdllProcessQuery.CloseProcess(AHandle: THandle): TNtStatus;
begin
  Result := FClose(AHandle);
end;

function TNtdllProcessQuery.GetBackendName: string;
begin
  Result := 'ntdll';
end;

end.
