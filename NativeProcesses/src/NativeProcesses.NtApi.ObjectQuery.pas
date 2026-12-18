// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeProcesses.NtApi.ObjectQuery;

interface

uses
  Winapi.Windows, System.SysUtils, NativeProcesses.NtApi.Types;

type
  INtObjectQuery = interface
    ['{EE25BC3A-FE18-4BA3-A279-12214A109151}']
    function QueryObject(AHandle: THandle; AInfoClass: Cardinal; ABuffer: Pointer; ALength: Cardinal; out AReturnLength: Cardinal): TNtStatus;
    function GetBackendName: string;
    property BackendName: string read GetBackendName;
  end;

  TNtdllObjectQuery = class(TInterfacedObject, INtObjectQuery)
  private type
    TNtQueryObjectProc = function(AHandle: THandle; AInfoClass: Cardinal; ABuffer: Pointer; ALength: Cardinal; AReturnLength: PCardinal): TNtStatus; stdcall;
  private
    FQuery: TNtQueryObjectProc;
  public
    constructor Create;
    function QueryObject(AHandle: THandle; AInfoClass: Cardinal; ABuffer: Pointer; ALength: Cardinal; out AReturnLength: Cardinal): TNtStatus;
    function GetBackendName: string;
  end;

implementation

constructor TNtdllObjectQuery.Create;
var
  LModule: HMODULE;
begin
  inherited Create;
  LModule := GetModuleHandle('ntdll.dll');
  if LModule = 0 then raise EOSError.Create('ntdll.dll not loaded');
  FQuery := TNtQueryObjectProc(GetProcAddress(LModule, 'NtQueryObject'));
  if not Assigned(FQuery) then raise EOSError.Create('NtQueryObject not available');
end;

function TNtdllObjectQuery.QueryObject(AHandle: THandle; AInfoClass: Cardinal; ABuffer: Pointer; ALength: Cardinal; out AReturnLength: Cardinal): TNtStatus;
begin
  AReturnLength := 0;
  Result := FQuery(AHandle, AInfoClass, ABuffer, ALength, @AReturnLength);
end;

function TNtdllObjectQuery.GetBackendName: string;
begin
  Result := 'ntdll';
end;

end.
