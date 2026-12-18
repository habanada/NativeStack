// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program ProcessHandleTests;

{$APPTYPE CONSOLE}

uses
  Winapi.Windows, System.SysUtils, NativeProcesses.NtApi.Types in '..\NativeProcesses\src\NativeProcesses.NtApi.Types.pas',
  NativeProcesses.NtApi.Process in '..\NativeProcesses\src\NativeProcesses.NtApi.Process.pas', NativeProcesses.ProcessInspection in '..\NativeProcesses\src\NativeProcesses.ProcessInspection.pas';

type
  TMockProcessQuery = class(TInterfacedObject, INtProcessQuery)
  public
    CloseCount: Integer;
    function OpenProcess(AProcessId: NativeUInt; ADesiredAccess: Cardinal; out AHandle: THandle): TNtStatus;
    function QueryInformation(AHandle: THandle; AInfoClass: Cardinal; ABuffer: Pointer; ABufferLength: Cardinal; out AReturnLength: Cardinal): TNtStatus;
    function CloseProcess(AHandle: THandle): TNtStatus;
    function GetBackendName: string;
  end;

function TMockProcessQuery.OpenProcess(AProcessId: NativeUInt; ADesiredAccess: Cardinal; out AHandle: THandle): TNtStatus;
begin
  if AProcessId <> 4242 then raise Exception.Create('Unexpected process identifier');
  AHandle := 12345;
  Result := NtStatusSuccess;
end;

function TMockProcessQuery.QueryInformation(AHandle: THandle; AInfoClass: Cardinal; ABuffer: Pointer; ABufferLength: Cardinal; out AReturnLength: Cardinal): TNtStatus;
var
  LInfo: PNtProcessBasicInformation;
begin
  if (AHandle <> 12345) or (AInfoClass <> NtProcessBasicInformation) or (ABufferLength < SizeOf(TNtProcessBasicInformation)) then
    raise Exception.Create('Unexpected query');
  LInfo := ABuffer;
  LInfo^ := Default(TNtProcessBasicInformation);
  LInfo^.UniqueProcessId := 4242;
  LInfo^.InheritedFromUniqueProcessId := 111;
  AReturnLength := SizeOf(TNtProcessBasicInformation);
  Result := NtStatusSuccess;
end;

function TMockProcessQuery.CloseProcess(AHandle: THandle): TNtStatus;
begin
  if AHandle <> 12345 then raise Exception.Create('Unexpected close');
  Inc(CloseCount);
  Result := NtStatusSuccess;
end;

function TMockProcessQuery.GetBackendName: string;
begin
  Result := 'mock';
end;

procedure Run;
var
  LMock: TMockProcessQuery;
  LBackend: INtProcessQuery;
  LInspector: TNativeProcessInspector;
  LProcess: TNativeProcessHandle;
  LInfo: TNtProcessBasicInformation;
begin
  LMock := TMockProcessQuery.Create;
  LBackend := LMock;
  LInspector := TNativeProcessInspector.Create(LBackend);
  try
    LProcess := LInspector.Open(4242);
    try
      LInfo := LProcess.QueryBasicInformation;
      if (LInfo.UniqueProcessId <> 4242) or (LInfo.InheritedFromUniqueProcessId <> 111) then
        raise Exception.Create('Basic information mismatch');
    finally
      LProcess.Free;
    end;
    if LMock.CloseCount <> 1 then raise Exception.Create('Owned NT handle not released exactly once');
  finally
    LInspector.Free;
  end;
end;

begin
  try
    Run;
    Writeln('PASS: mock NT process query and owned handle lifetime');
  except
    on E: Exception do
    begin
      Writeln(ErrOutput, 'FAIL: ', E.Message);
      ExitCode := 1;
    end;
  end;
end.
