// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeProcesses.Processes;

interface

uses
  System.SysUtils, NativeProcesses.NtApi.Provider;

type
  TNativeProcessIdentity = record
    ProcessId: NativeUInt;
    CreateTime: Int64;
  end;

  TNativeProcessInfo = record
    ProcessId: NativeUInt;
    ParentProcessId: NativeUInt;
    CreateTime: Int64;
    ImageName: string;
    ThreadCount: Cardinal;
    HandleCount: Cardinal;
    SessionId: Cardinal;
  end;

  ENativeProcessQuery = class(Exception);

  TNativeProcessEnumerator = class
  private
    FProvider: INtSystemInformation;
    function ParseBuffer(ABuffer: Pointer; const ALength: Cardinal): TArray<TNativeProcessInfo>;
  public
    constructor Create(const AProvider: INtSystemInformation);
    function Enumerate: TArray<TNativeProcessInfo>;
  end;

implementation

uses
  NativeProcesses.NtApi.Types, NativeProcesses.NtApi.Buffer;

constructor TNativeProcessEnumerator.Create(const AProvider: INtSystemInformation);
begin
  inherited Create;
  if AProvider = nil then raise EArgumentNilException.Create('AProvider');
  FProvider := AProvider;
end;

function TNativeProcessEnumerator.ParseBuffer(ABuffer: Pointer; const ALength: Cardinal): TArray<TNativeProcessInfo>;
var
  LOffset, LCount, LNameLength: Cardinal;
  LHeader: PSystemProcessInformationHeader;
  LInfo: TNativeProcessInfo;
  LBase, LAddress: NativeUInt;
begin
  SetLength(Result, 0);
  LOffset := 0;
  LCount := 0;
  LBase := NativeUInt(ABuffer);
  while True do
  begin
    if (LOffset > ALength) or (ALength - LOffset < SizeOf(TSystemProcessInformationHeader)) then
      raise ENativeProcessQuery.Create('Malformed SYSTEM_PROCESS_INFORMATION entry');
    LHeader := PSystemProcessInformationHeader(LBase + LOffset);
    LInfo := Default(TNativeProcessInfo);
    LInfo.ProcessId := LHeader^.UniqueProcessId;
    LInfo.ParentProcessId := LHeader^.InheritedFromUniqueProcessId;
    LInfo.CreateTime := LHeader^.CreateTime;
    LInfo.ThreadCount := LHeader^.NumberOfThreads;
    LInfo.HandleCount := LHeader^.HandleCount;
    LInfo.SessionId := LHeader^.SessionId;
    LNameLength := LHeader^.ImageName.Length;
    LAddress := NativeUInt(LHeader^.ImageName.Buffer);
    if LNameLength > 0 then
    begin
      if (LNameLength mod 2 <> 0) or (LNameLength > ALength) or (LAddress < LBase) or
        (LAddress - LBase > ALength - LNameLength) then
        raise ENativeProcessQuery.Create('Invalid process image name buffer');
      SetString(LInfo.ImageName, LHeader^.ImageName.Buffer, LNameLength div SizeOf(WideChar));
    end;
    if LCount = Cardinal(Length(Result)) then SetLength(Result, Integer(LCount) + 64);
    Result[LCount] := LInfo;
    Inc(LCount);
    if LHeader^.NextEntryOffset = 0 then Break;
    if (LHeader^.NextEntryOffset < SizeOf(TSystemProcessInformationHeader)) or
      (LHeader^.NextEntryOffset > ALength - LOffset) then
      raise ENativeProcessQuery.Create('Invalid SYSTEM_PROCESS_INFORMATION NextEntryOffset');
    Inc(LOffset, LHeader^.NextEntryOffset);
  end;
  SetLength(Result, LCount);
end;

function TNativeProcessEnumerator.Enumerate: TArray<TNativeProcessInfo>;
var
  Buffer: TBytes;
begin
  Buffer := QueryNativeSystemBuffer(FProvider, NtSystemProcessInformation);
  if Length(Buffer) < SizeOf(TSystemProcessInformationHeader) then
    raise ENativeProcessQuery.Create('Empty or truncated process snapshot');
  Result := ParseBuffer(@Buffer[0], Cardinal(Length(Buffer)));
end;

end.
