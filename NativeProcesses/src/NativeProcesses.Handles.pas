// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeProcesses.Handles;

interface

uses
  System.SysUtils, NativeProcesses.NtApi.Provider;

{$ALIGN 8}

type
  TNativeSystemHandle = record
    ProcessId: NativeUInt;
    HandleValue: NativeUInt;
    GrantedAccess: Cardinal;
    ObjectTypeIndex: Word;
    Attributes: Cardinal;
    CreatorBackTraceIndex: Word;
  end;

  TNativeHandleSnapshot = record
    Handles: TArray<TNativeSystemHandle>;
    CapturedTickMs: UInt64;
  end;

  TNativeHandleEnumerator = class
  private
    FProvider: INtSystemInformation;
  public
    constructor Create(const AProvider: INtSystemInformation);
    function Capture(AProcessId: NativeUInt = 0): TNativeHandleSnapshot;
    class function Parse(const ABuffer: TBytes; AProcessId: NativeUInt = 0): TArray<TNativeSystemHandle>; static;
  end;

implementation

uses
  Winapi.Windows, NativeProcesses.NtApi.Buffer;

const
  NtSystemExtendedHandleInformation = 64;

type
  TSystemHandleEntryEx = record
    ObjectAddress: Pointer;
    UniqueProcessId: NativeUInt;
    HandleValue: NativeUInt;
    GrantedAccess: Cardinal;
    CreatorBackTraceIndex: Word;
    ObjectTypeIndex: Word;
    HandleAttributes: Cardinal;
    Reserved: Cardinal;
  end;
  PSystemHandleEntryEx = ^TSystemHandleEntryEx;

  TSystemHandleHeaderEx = record
    NumberOfHandles: NativeUInt;
    Reserved: NativeUInt;
  end;
  PSystemHandleHeaderEx = ^TSystemHandleHeaderEx;

constructor TNativeHandleEnumerator.Create(const AProvider: INtSystemInformation);
begin
  inherited Create;
  if AProvider = nil then raise EArgumentNilException.Create('AProvider');
  FProvider := AProvider;
end;

function TNativeHandleEnumerator.Capture(AProcessId: NativeUInt): TNativeHandleSnapshot;
var
  Buffer: TBytes;
begin
  Buffer := QueryNativeSystemBuffer(FProvider, NtSystemExtendedHandleInformation, 1048576, 134217728);
  Result.Handles := Parse(Buffer, AProcessId);
  Result.CapturedTickMs := GetTickCount64;
end;

class function TNativeHandleEnumerator.Parse(const ABuffer: TBytes; AProcessId: NativeUInt): TArray<TNativeSystemHandle>;
var
  Header: PSystemHandleHeaderEx;
  Item: PSystemHandleEntryEx;
  TotalBytes, Count, I, Matched, OutputIndex: NativeUInt;
begin
  if SizeOf(Pointer) <> 8 then raise ENotSupportedException.Create('System handle snapshots require Win64');
  if (SizeOf(TSystemHandleHeaderEx) <> 16) or (SizeOf(TSystemHandleEntryEx) <> 40) then
    raise Exception.Create('Unexpected Win64 system handle ABI');
  TotalBytes := NativeUInt(Length(ABuffer));
  if TotalBytes < SizeOf(TSystemHandleHeaderEx) then raise EArgumentException.Create('Truncated handle snapshot header');
  Header := PSystemHandleHeaderEx(@ABuffer[0]);
  Count := Header^.NumberOfHandles;
  if Count > (TotalBytes - SizeOf(TSystemHandleHeaderEx)) div SizeOf(TSystemHandleEntryEx) then
    raise EArgumentException.Create('Handle count exceeds snapshot length');
  Item := PSystemHandleEntryEx(NativeUInt(@ABuffer[0]) + SizeOf(TSystemHandleHeaderEx));
  Matched := 0;
  if Count = 0 then
  begin
    SetLength(Result, 0);
    Exit;
  end;
  for I := 0 to Count - 1 do
  begin
    if (AProcessId = 0) or (Item^.UniqueProcessId = AProcessId) then Inc(Matched);
    Inc(Item);
  end;
  if Matched > NativeUInt(High(Integer)) then raise EArgumentException.Create('Handle count exceeds array limit');
  SetLength(Result, Integer(Matched));
  Item := PSystemHandleEntryEx(NativeUInt(@ABuffer[0]) + SizeOf(TSystemHandleHeaderEx));
  OutputIndex := 0;
  for I := 0 to Count - 1 do
  begin
    if (AProcessId = 0) or (Item^.UniqueProcessId = AProcessId) then
    begin
      Result[OutputIndex].ProcessId := Item^.UniqueProcessId;
      Result[OutputIndex].HandleValue := Item^.HandleValue;
      Result[OutputIndex].GrantedAccess := Item^.GrantedAccess;
      Result[OutputIndex].ObjectTypeIndex := Item^.ObjectTypeIndex;
      Result[OutputIndex].Attributes := Item^.HandleAttributes;
      Result[OutputIndex].CreatorBackTraceIndex := Item^.CreatorBackTraceIndex;
      Inc(OutputIndex);
    end;
    Inc(Item);
  end;
end;

end.
