// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeProcesses.NtApi.Ntdll;

interface

uses
  Winapi.Windows, System.SysUtils, NativeProcesses.NtApi.Types, NativeProcesses.NtApi.Provider;

type
  TNtdllSystemInformation = class(TInterfacedObject, INtSystemInformation)
  private type
    TQuerySystemInformationProc = function(AInfoClass: Cardinal; ABuffer: Pointer; ABufferLength: Cardinal; AReturnLength: PCardinal): TNtStatus; stdcall;
  private
    FQuerySystemInformation: TQuerySystemInformationProc;
  public
    constructor Create;
    function QuerySystemInformation(const AInfoClass: Cardinal; ABuffer: Pointer; const ABufferLength: Cardinal; out AReturnLength: Cardinal): TNtStatus;
    function GetBackendName: string;
  end;

implementation

constructor TNtdllSystemInformation.Create;
var
  LModule: HMODULE;
begin
  inherited Create;
  LModule := GetModuleHandle('ntdll.dll');
  if LModule = 0 then raise EOSError.Create('ntdll.dll was not loaded');
  FQuerySystemInformation := TQuerySystemInformationProc(GetProcAddress(LModule, 'NtQuerySystemInformation'));
  if not Assigned(FQuerySystemInformation) then raise EOSError.Create('NtQuerySystemInformation is not available');
end;

function TNtdllSystemInformation.QuerySystemInformation(const AInfoClass: Cardinal; ABuffer: Pointer; const ABufferLength: Cardinal; out AReturnLength: Cardinal): TNtStatus;
begin
  AReturnLength := 0;
  Result := FQuerySystemInformation(AInfoClass, ABuffer, ABufferLength, @AReturnLength);
end;

function TNtdllSystemInformation.GetBackendName: string;
begin
  Result := 'ntdll';
end;

end.
