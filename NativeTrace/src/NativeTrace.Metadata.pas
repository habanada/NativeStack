// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeTrace.Metadata;

interface

uses
  System.SysUtils, NativeTrace.Records, NativeTrace.Events;

type
  TNativeTraceMetadata = record
    Status: Cardinal;
    ProviderName: string;
    EventName: string;
    TaskName: string;
    OpcodeName: string;
    PropertyCount: Cardinal;
  end;

  TNativeTraceMetadataDecoder = class
  public
    function Decode(const AEvent: TNativeTraceEvent): TNativeTraceMetadata;
  end;

implementation

uses
  Winapi.Windows, NativeTrace.RecordView, NativeTrace.Tdh;

function TNativeTraceMetadataDecoder.Decode(const AEvent: TNativeTraceEvent): TNativeTraceMetadata;
const
  MaxMetadataBytes = 4 * 1024 * 1024;
var
  LView: TNativeTraceRecordView;
  LInfo: PNativeTraceEventInfoHeader;
  LBuffer: Pointer;
  LSize, LStatus: Cardinal;
begin
  Result := Default(TNativeTraceMetadata);
  LView := TNativeTraceRecordView.Create(AEvent);
  try
    LSize := 0;
    LStatus := TdhGetEventInformation(LView.RecordPointer, 0, nil, nil, LSize);
    if (LStatus <> ERROR_INSUFFICIENT_BUFFER) or (LSize < SizeOf(TNativeTraceEventInfoHeader)) or (LSize > MaxMetadataBytes) then
  begin
    Result.Status := LStatus;
    Exit;
  end;
  GetMem(LBuffer, LSize);
  try
      LStatus := TdhGetEventInformation(LView.RecordPointer, 0, nil, LBuffer, LSize);
    Result.Status := LStatus;
    if (LStatus <> ERROR_SUCCESS) or (LSize < SizeOf(TNativeTraceEventInfoHeader)) then Exit;
    LInfo := PNativeTraceEventInfoHeader(LBuffer);
    Result.ProviderName := NativeTraceReadName(LBuffer, LSize, LInfo^.ProviderNameOffset);
    Result.EventName := NativeTraceReadName(LBuffer, LSize, LInfo^.EventNameOffset);
    Result.TaskName := NativeTraceReadName(LBuffer, LSize, LInfo^.TaskNameOffset);
    Result.OpcodeName := NativeTraceReadName(LBuffer, LSize, LInfo^.OpcodeNameOffset);
    Result.PropertyCount := LInfo^.PropertyCount;
  finally
    FreeMem(LBuffer);
  end;
  finally
    LView.Free;
  end;
end;

end.
