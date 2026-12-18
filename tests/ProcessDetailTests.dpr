// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program ProcessDetailTests;

{$APPTYPE CONSOLE}

uses
  Winapi.Windows, System.SysUtils, NativeProcesses.Processes,
  NativeProcesses.NtApi.Types, NativeProcesses.NtApi.Process,
  NativeProcesses.ProcessDetails;

type
  TMock = class(TInterfacedObject, INtProcessQuery, INativeProcessArchitectureQuery)
  public
    Mode, Closes, TimeQueries, TextQueries: Integer;
    function OpenProcess(APid: NativeUInt; AAccess: Cardinal; out AHandle: THandle): TNtStatus;
    function QueryInformation(AHandle: THandle; AClass: Cardinal; ABuffer: Pointer; ALength: Cardinal; out AReturned: Cardinal): TNtStatus;
    function CloseProcess(AHandle: THandle): TNtStatus;
    function GetBackendName: string;
    function Query(AHandle: THandle; out AProcessMachine, ANativeMachine: Word): Cardinal;
  end;

procedure Require(AValue: Boolean; const AMessage: string);
begin
  if not AValue then raise Exception.Create(AMessage);
end;

function TMock.OpenProcess(APid: NativeUInt; AAccess: Cardinal; out AHandle: THandle): TNtStatus;
begin
  Require((APid = 42) and (AAccess = $1000), 'Unexpected process access');
  TimeQueries := 0;
  TextQueries := 0;
  AHandle := 123;
  Result := 0;
  if Mode = 8 then begin AHandle := 0; Result := TNtStatus($C0000022); end;
end;

function TMock.QueryInformation(AHandle: THandle; AClass: Cardinal; ABuffer: Pointer; ALength: Cardinal; out AReturned: Cardinal): TNtStatus;
var
  Text: TNtUnicodeString;
  Value: string;
  Times: array[0..3] of Int64;
  Basic: TNtProcessBasicInformation;
begin
  Require(AHandle = 123, 'Wrong handle');
  AReturned := ALength;
  Result := 0;
  case AClass of
    0:
      begin
        Basic := Default(TNtProcessBasicInformation);
        Basic.UniqueProcessId := 42;
        if Mode = 9 then Basic.UniqueProcessId := 43;
        Move(Basic, ABuffer^, SizeOf(Basic));
      end;
    4:
      begin
        Inc(TimeQueries);
        FillChar(Times, SizeOf(Times), 0);
        Times[0] := 100;
        if (Mode = 1) or ((Mode = 2) and (TimeQueries = 2)) then Times[0] := 200;
        Move(Times, ABuffer^, SizeOf(Times));
      end;
    27, 60:
      begin
        Inc(TextQueries);
        if (Mode = 10) and (AClass = 60) then raise Exception.Create('Injected query exception');
        if (Mode = 11) and (AClass = 60) then
        begin
          AReturned := High(Cardinal);
          Exit(NtStatusInfoLengthMismatch);
        end;
        if (Mode = 3) and (AClass = 60) then Exit(TNtStatus($C0000022));
        if (Mode = 4) and (AClass = 60) then Exit(TNtStatus($C0000003));
        if AClass = 27 then Value := '\Device\HarddiskVolume1\test.exe'
        else Value := 'test.exe "Gr' + WideChar($00FC) + 'n"';
        AReturned := SizeOf(Text) + Length(Value) * 2;
        if (Mode = 7) and (ALength < 2048) then
        begin
          AReturned := 2048;
          Exit(NtStatusInfoLengthMismatch);
        end;
        Text := Default(TNtUnicodeString);
        Text.Length := Length(Value) * 2;
        Text.MaximumLength := Text.Length;
        Text.Buffer := PWideChar(NativeUInt(ABuffer) + SizeOf(Text));
        Move(PWideChar(Value)^, Text.Buffer^, Text.Length);
        if Mode = 5 then Text.Buffer := PWideChar(1);
        if Mode = 6 then Inc(Text.Length);
        Move(Text, ABuffer^, SizeOf(Text));
      end;
    29: PCardinal(ABuffer)^ := 1;
    61: PByte(ABuffer)^ := $31;
  else raise Exception.Create('Unexpected class');
  end;
end;

function TMock.CloseProcess(AHandle: THandle): TNtStatus;
begin
  Require(AHandle = 123, 'Wrong close');
  Inc(Closes);
  Result := 0;
end;

function TMock.GetBackendName: string;
begin
  Result := 'mock';
end;

function TMock.Query(AHandle: THandle; out AProcessMachine, ANativeMachine: Word): Cardinal;
begin
  AProcessMachine := $14C;
  ANativeMachine := $8664;
  Result := 0;
end;

procedure Run;
var
  Mock: TMock;
  Backend: INtProcessQuery;
  Architecture: INativeProcessArchitectureQuery;
  Inspector: TNativeProcessDetailInspector;
  Identity: TNativeProcessIdentity;
  Snapshot: TNativeProcessDetailSnapshot;
  Status: TNativeDetailStatus;
  I, Before: Integer;
  Captured: Boolean;
begin
  Mock := TMock.Create;
  Backend := Mock;
  Architecture := Mock;
  Inspector := TNativeProcessDetailInspector.Create(Backend, Architecture);
  try
    Identity.ProcessId := 42;
    Identity.CreateTime := 100;
    for I := 0 to 9 do
    begin
      Mock.Mode := I;
      Before := Mock.Closes;
      Captured := Inspector.TryCapture(Identity, Snapshot, Status);
      Require(Mock.Closes - Before = Ord(I <> 8), 'Handle ownership');
      if I in [1, 2, 8, 9] then
      begin
        Require(not Captured, 'Wrong identity/access accepted');
        Require((Snapshot.Identity.ProcessId = 0) and (Snapshot.ImagePath.Value = ''), 'Partial snapshot escaped');
        Continue;
      end;
      Require(Captured, 'Capture failed');
      Require(Snapshot.Critical and (Snapshot.ProtectionLevel = $31), 'Scalar details');
      Require(Snapshot.Architecture.ProcessMachine = $14C, 'Architecture');
      case I of
        3: Require(Snapshot.CommandLine.Status.State = TNativeDetailState.AccessDenied, 'Denied field');
        4: Require(Snapshot.CommandLine.Status.State = TNativeDetailState.Unsupported, 'Unsupported field');
        5, 6: Require((Snapshot.CommandLine.Value = '') and
          (Snapshot.CommandLine.Status.State = TNativeDetailState.Failed), 'Malformed text accepted');
      else Require(Snapshot.CommandLine.Value = 'test.exe "Gr' + WideChar($00FC) + 'n"', 'Unicode command line');
      end;
      if I = 7 then Require(Mock.TextQueries = 4, 'Resize did not retry');
    end;
    Mock.Mode := 10;
    Before := Mock.Closes;
    try
      Inspector.TryCapture(Identity, Snapshot, Status);
      raise Exception.Create('Missing query exception');
    except
      on E: Exception do Require(E.Message = 'Injected query exception', E.Message);
    end;
    Require((Mock.Closes = Before + 1) and (Snapshot.Identity.ProcessId = 0), 'Exception leaked a handle/result');
    Mock.Mode := 11;
    Require(Inspector.TryCapture(Identity, Snapshot, Status), 'Oversized field affected identity');
    Require((Snapshot.CommandLine.Status.State = TNativeDetailState.Failed) and
      (Snapshot.CommandLine.Value = ''), 'Oversized allocation accepted');
  finally
    Inspector.Free;
  end;
end;

begin
  try
    Run;
    Writeln('PASS: process detail identity, ownership, field errors, bounded buffers and Unicode');
  except
    on E: Exception do begin Writeln(ErrOutput, 'FAIL: ', E.Message); ExitCode := 1; end;
  end;
end.
