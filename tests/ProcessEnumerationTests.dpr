// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program ProcessEnumerationTests;

{$APPTYPE CONSOLE}

uses
  NativeProcesses.NtApi.Buffer in '..\NativeProcesses\src\NativeProcesses.NtApi.Buffer.pas',
  System.SysUtils,
  NativeProcesses.NtApi.Types in '..\NativeProcesses\src\NativeProcesses.NtApi.Types.pas',
  NativeProcesses.NtApi.Provider in '..\NativeProcesses\src\NativeProcesses.NtApi.Provider.pas',
  NativeProcesses.Processes in '..\NativeProcesses\src\NativeProcesses.Processes.pas';

type
  TMockSystemInformation = class(TInterfacedObject, INtSystemInformation)
  private
    FMalformed: Boolean;
  public
    constructor Create(const AMalformed: Boolean);
    function QuerySystemInformation(const AInfoClass: Cardinal; ABuffer: Pointer; const ABufferLength: Cardinal; out AReturnLength: Cardinal): TNtStatus;
    function GetBackendName: string;
  end;

constructor TMockSystemInformation.Create(const AMalformed: Boolean);
begin
  inherited Create;
  FMalformed := AMalformed;
end;

function TMockSystemInformation.GetBackendName: string;
begin
  Result := 'mock';
end;

function TMockSystemInformation.QuerySystemInformation(const AInfoClass: Cardinal; ABuffer: Pointer; const ABufferLength: Cardinal; out AReturnLength: Cardinal): TNtStatus;
var
  LHeader: PSystemProcessInformationHeader;
  LName: string;
  LNameBytes: Cardinal;
begin
  if AInfoClass <> NtSystemProcessInformation then raise Exception.Create('Unexpected system information class');
  LName := 'example.exe';
  LNameBytes := Cardinal(Length(LName) * SizeOf(WideChar));
  AReturnLength := SizeOf(TSystemProcessInformationHeader) + LNameBytes;
  if ABufferLength < AReturnLength then Exit(NtStatusInfoLengthMismatch);
  FillChar(ABuffer^, AReturnLength, 0);
  LHeader := PSystemProcessInformationHeader(ABuffer);
  LHeader^.UniqueProcessId := 4242;
  LHeader^.InheritedFromUniqueProcessId := 40;
  LHeader^.NumberOfThreads := 3;
  LHeader^.CreateTime := 135000000000000000;
  LHeader^.ImageName.Buffer := PWideChar(NativeUInt(ABuffer) + SizeOf(TSystemProcessInformationHeader));
  LHeader^.ImageName.Length := Word(LNameBytes);
  LHeader^.ImageName.MaximumLength := Word(LNameBytes);
  Move(PWideChar(LName)^, LHeader^.ImageName.Buffer^, LNameBytes);
  if FMalformed then LHeader^.NextEntryOffset := 1;
  Result := NtStatusSuccess;
end;

procedure CheckLayout;
var
  LHeader: TSystemProcessInformationHeader;
  LOffset: NativeUInt;
begin
  LOffset := NativeUInt(@LHeader.ImageName) - NativeUInt(@LHeader);
  if LOffset <> 56 then raise Exception.CreateFmt('ImageName ABI offset is %d, expected 56', [LOffset]);
  LOffset := NativeUInt(@LHeader.UniqueProcessId) - NativeUInt(@LHeader);
  if SizeOf(Pointer) = 8 then
  begin
    if LOffset <> 80 then raise Exception.CreateFmt('Win64 PID ABI offset is %d, expected 80', [LOffset]);
  end
  else if LOffset <> 68 then
    raise Exception.CreateFmt('Win32 PID ABI offset is %d, expected 68', [LOffset]);
end;

procedure CheckBufferPointerStability;
var
  LBuffer: TBytes;
  LHeader: PSystemProcessInformationHeader;
  LBase, LAddress: NativeUInt;
  LName: string;
begin
  LBuffer := QueryNativeSystemBuffer(TMockSystemInformation.Create(False), NtSystemProcessInformation, 4096);
  if Length(LBuffer) <> 4096 then raise Exception.Create('Process buffer was resized after native pointer creation');
  LBase := NativeUInt(@LBuffer[0]);
  LHeader := PSystemProcessInformationHeader(LBase);
  LAddress := NativeUInt(LHeader^.ImageName.Buffer);
  if (LHeader^.ImageName.Length > Length(LBuffer)) or (LAddress < LBase) or
    (LAddress - LBase > NativeUInt(Length(LBuffer)) - LHeader^.ImageName.Length) then
    raise Exception.Create('ImageName pointer moved outside native process buffer');
  SetString(LName, LHeader^.ImageName.Buffer, LHeader^.ImageName.Length div SizeOf(WideChar));
  if LName <> 'example.exe' then raise Exception.Create('Process name is corrupt');
end;

procedure CheckHappyPath;
var
  LEnumerator: TNativeProcessEnumerator;
  LItems: TArray<TNativeProcessInfo>;
begin
  LEnumerator := TNativeProcessEnumerator.Create(TMockSystemInformation.Create(False));
  try
    LItems := LEnumerator.Enumerate;
    if Length(LItems) <> 1 then raise Exception.Create('Expected exactly one process');
    if (LItems[0].ProcessId <> 4242) or (LItems[0].ParentProcessId <> 40) or
      (LItems[0].ImageName <> 'example.exe') or (LItems[0].ThreadCount <> 3) or
      (LItems[0].CreateTime <> 135000000000000000) then
      raise Exception.Create('Process fields mismatch');
  finally
    LEnumerator.Free;
  end;
end;

procedure CheckCorruptOffset;
var
  LEnumerator: TNativeProcessEnumerator;
  LRejected: Boolean;
begin
  LEnumerator := TNativeProcessEnumerator.Create(TMockSystemInformation.Create(True));
  try
    LRejected := False;
    try
      LEnumerator.Enumerate;
    except
      on ENativeProcessQuery do LRejected := True;
    end;
    if not LRejected then raise Exception.Create('Invalid offset was accepted');
  finally
    LEnumerator.Free;
  end;
end;

begin
  try
    CheckLayout;
    CheckBufferPointerStability;
    CheckHappyPath;
    CheckCorruptOffset;
    Writeln('PASS: ABI layout, process enumeration, corrupt entry rejection');
  except
    on E: Exception do
    begin
      Writeln(ErrOutput, 'FAIL: ', E.Message);
      ExitCode := 1;
    end;
  end;
end.
