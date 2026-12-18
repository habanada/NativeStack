// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeTrace.Events;

interface

uses
  Winapi.Windows, System.SysUtils, NativeTrace.Records;

type
  TNativeTraceExtendedItem = record
    Reserved1: Word;
    ExtType: Word;
    Linkage: Word;
    Data: TBytes;
  end;

  TNativeTraceEvent = record
    Header: TTraceEventHeader;
    BufferContext: TTraceBufferContext;
    ProviderId: TGUID;
    ActivityId: TGUID;
    Descriptor: TTraceEventDescriptor;
    ProcessId: Cardinal;
    ThreadId: Cardinal;
    TimeStamp: Int64;
    HeaderFlags: Word;
    ProcessorIndex: Word;
    UserData: TBytes;
    ExtendedData: TArray<TNativeTraceExtendedItem>;
    class function FromRecord(ARecord: PTraceEventRecord; AMaxBytes: Cardinal = 262144): TNativeTraceEvent; static;
  end;

  ENativeTraceEvent = class(Exception);

implementation

class function TNativeTraceEvent.FromRecord(ARecord: PTraceEventRecord; AMaxBytes: Cardinal): TNativeTraceEvent;
var
  I: Integer;
  LSize: Cardinal;
  LTotal: UInt64;
  LSource: PTraceExtendedDataItem;
begin
  if ARecord = nil then raise ENativeTraceEvent.Create('Null ETW event record');
  Result := Default(TNativeTraceEvent);
  Result.Header := ARecord^.EventHeader;
  Result.BufferContext := ARecord^.BufferContext;
  Result.ProviderId := ARecord^.EventHeader.ProviderId;
  Result.ActivityId := ARecord^.EventHeader.ActivityId;
  Result.Descriptor := ARecord^.EventHeader.Descriptor;
  Result.ProcessId := ARecord^.EventHeader.ProcessId;
  Result.ThreadId := ARecord^.EventHeader.ThreadId;
  Result.TimeStamp := ARecord^.EventHeader.TimeStamp;
  Result.HeaderFlags := ARecord^.EventHeader.Flags;
  Result.ProcessorIndex := ARecord^.BufferContext.ProcessorIndex;
  LTotal := ARecord^.UserDataLength;
  if LTotal > AMaxBytes then raise ENativeTraceEvent.Create('ETW payload exceeds configured size limit');
  if (LTotal > 0) and (ARecord^.UserData = nil) then raise ENativeTraceEvent.Create('Invalid ETW payload pointer');
  SetLength(Result.UserData, ARecord^.UserDataLength);
  if LTotal > 0 then Move(ARecord^.UserData^, Result.UserData[0], ARecord^.UserDataLength);
  if (ARecord^.ExtendedDataCount > 0) and (ARecord^.ExtendedData = nil) then
    raise ENativeTraceEvent.Create('Invalid extended-data pointer');
  if ARecord^.ExtendedDataCount > 256 then raise ENativeTraceEvent.Create('Too many ETW extended-data items');
  SetLength(Result.ExtendedData, ARecord^.ExtendedDataCount);
  for I := 0 to ARecord^.ExtendedDataCount - 1 do
  begin
    LSource := PTraceExtendedDataItem(NativeUInt(ARecord^.ExtendedData) + NativeUInt(I) * SizeOf(TTraceExtendedDataItem));
    LSize := LSource^.DataSize;
    Inc(LTotal, LSize);
    if LTotal > AMaxBytes then raise ENativeTraceEvent.Create('ETW extended data exceeds configured size limit');
    if (LSize > 0) and (LSource^.DataPtr = 0) then raise ENativeTraceEvent.Create('Invalid extended-data buffer');
    Result.ExtendedData[I].Reserved1 := LSource^.Reserved1;
    Result.ExtendedData[I].ExtType := LSource^.ExtType;
    Result.ExtendedData[I].Linkage := LSource^.Linkage;
    SetLength(Result.ExtendedData[I].Data, LSize);
    if LSize > 0 then Move(Pointer(NativeUInt(LSource^.DataPtr))^, Result.ExtendedData[I].Data[0], LSize);
  end;
end;

end.
