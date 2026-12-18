// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program ObjectQueryTests;

{$APPTYPE CONSOLE}

uses
  Winapi.Windows, System.SysUtils, NativeProcesses.NtApi.Types in '..\NativeProcesses\src\NativeProcesses.NtApi.Types.pas',
  NativeProcesses.NtApi.ObjectQuery in '..\NativeProcesses\src\NativeProcesses.NtApi.ObjectQuery.pas', NativeProcesses.Objects in '..\NativeProcesses\src\NativeProcesses.Objects.pas';

type
  TMockObjectBackend = class(TInterfacedObject, INtObjectQuery)
  public
    CorruptPointer: Boolean;
    function QueryObject(AHandle: THandle; AInfoClass: Cardinal; ABuffer: Pointer; ALength: Cardinal; out AReturnLength: Cardinal): TNtStatus;
    function GetBackendName: string;
  end;

function TMockObjectBackend.QueryObject(AHandle: THandle; AInfoClass: Cardinal; ABuffer: Pointer; ALength: Cardinal; out AReturnLength: Cardinal): TNtStatus;
var
  LName: string;
  LUnicode: TNtUnicodeString;
  LBasic: TNativeObjectBasicInfo;
begin
  if AHandle <> 123 then raise Exception.Create('Unexpected object handle');
  if AInfoClass = 0 then
  begin
    AReturnLength := SizeOf(LBasic);
    if ALength <> AReturnLength then Exit(NtStatusInfoLengthMismatch);
    LBasic := Default(TNativeObjectBasicInfo);
    LBasic.GrantedAccess := $12019F;
    Move(LBasic, ABuffer^, SizeOf(LBasic));
  end
  else if AInfoClass = 2 then
  begin
    LName := 'Process';
    AReturnLength := 128;
    if ALength < AReturnLength then Exit(NtStatusInfoLengthMismatch);
    FillChar(ABuffer^, ALength, 0);
    LUnicode := Default(TNtUnicodeString);
    LUnicode.Length := Length(LName) * 2;
    LUnicode.MaximumLength := LUnicode.Length + 2;
    if CorruptPointer then LUnicode.Buffer := PWideChar(NativeUInt(ABuffer) + ALength + 32)
    else LUnicode.Buffer := PWideChar(NativeUInt(ABuffer) + 32);
    Move(LUnicode, ABuffer^, SizeOf(LUnicode));
    Move(PWideChar(LName)^, PWideChar(NativeUInt(ABuffer) + 32)^, LUnicode.Length);
  end
  else raise Exception.Create('Unexpected object info class');
  Result := NtStatusSuccess;
end;

function TMockObjectBackend.GetBackendName: string;
begin
  Result := 'mock';
end;

procedure Run;
var
  Mock: TMockObjectBackend;
  Backend: INtObjectQuery;
  Inspector: TNativeObjectInspector;
  Basic: TNativeObjectBasicInfo;
begin
  Mock := TMockObjectBackend.Create;
  Backend := Mock;
  Inspector := TNativeObjectInspector.Create(Backend);
  try
    if Inspector.QueryTypeName(123) <> 'Process' then raise Exception.Create('Object type name mismatch');
    Basic := Inspector.QueryBasicInfo(123);
    if Basic.GrantedAccess <> $12019F then raise Exception.Create('Object access flags mismatch');
    Mock.CorruptPointer := True;
    try
      Inspector.QueryTypeName(123);
      raise Exception.Create('Invalid pointer accepted');
    except
      on E: EArgumentException do ;
    end;
  finally
    Inspector.Free;
  end;
end;

begin
  try
    Run;
    Writeln('PASS: injectable NtQueryObject and bounded string decoding');
  except
    on E: Exception do
    begin
      Writeln(ErrOutput, 'FAIL: ', E.Message);
      ExitCode := 1;
    end;
  end;
end.
