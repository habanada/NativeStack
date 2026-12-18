// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeTrace.Tdh;

interface

uses
  Winapi.Windows, NativeTrace.Records;

{$ALIGN 8}

type
  TNativeTraceEventInfoHeader = record
    ProviderGuid: TGUID;
    EventGuid: TGUID;
    Descriptor: TTraceEventDescriptor;
    DecodingSource: Cardinal;
    ProviderNameOffset: Cardinal;
    LevelNameOffset: Cardinal;
    ChannelNameOffset: Cardinal;
    KeywordsNameOffset: Cardinal;
    TaskNameOffset: Cardinal;
    OpcodeNameOffset: Cardinal;
    EventMessageOffset: Cardinal;
    ProviderMessageOffset: Cardinal;
    BinaryXmlOffset: Cardinal;
    BinaryXmlSize: Cardinal;
    EventNameOffset: Cardinal;
    EventAttributesOffset: Cardinal;
    PropertyCount: Cardinal;
    TopLevelPropertyCount: Cardinal;
    Flags: Cardinal;
  end;
  PNativeTraceEventInfoHeader = ^TNativeTraceEventInfoHeader;

  TNativeTracePropertyInfo = record
    Flags: Cardinal;
    NameOffset: Cardinal;
    InType: Word;
    OutType: Word;
    MapNameOffset: Cardinal;
    Count: Word;
    DataLength: Word;
    Reserved: Cardinal;
  end;
  PNativeTracePropertyInfo = ^TNativeTracePropertyInfo;

  TNativeTracePropertyDescriptor = record
    PropertyName: UInt64;
    ArrayIndex: Cardinal;
    Reserved: Cardinal;
  end;

function TdhGetEventInformation(ARecord: PTraceEventRecord; AContextCount: Cardinal; AContext, ABuffer: Pointer; var ABufferSize: Cardinal): Cardinal; stdcall; external 'tdh.dll' name 'TdhGetEventInformation';
function TdhGetPropertySize(ARecord: PTraceEventRecord; AContextCount: Cardinal; AContext: Pointer; ADescriptorCount: Cardinal; ADescriptors: Pointer; out ASize: Cardinal): Cardinal; stdcall; external 'tdh.dll' name 'TdhGetPropertySize';
function TdhGetProperty(ARecord: PTraceEventRecord; AContextCount: Cardinal; AContext: Pointer; ADescriptorCount: Cardinal; ADescriptors: Pointer; ASize: Cardinal; ABuffer: Pointer): Cardinal; stdcall; external 'tdh.dll' name 'TdhGetProperty';
function NativeTraceReadName(ABuffer: Pointer; ASize, AOffset: Cardinal): string;

implementation

function NativeTraceReadName(ABuffer: Pointer; ASize, AOffset: Cardinal): string;
var
  P: PWideChar;
  I, Limit: Cardinal;
begin
  Result := '';
  if (AOffset = 0) or (AOffset mod 2 <> 0) or (AOffset >= ASize) then Exit;
  P := PWideChar(NativeUInt(ABuffer) + AOffset);
  Limit := (ASize - AOffset) div SizeOf(WideChar);
  I := 0;
  while (I < Limit) and (P[I] <> #0) do Inc(I);
  if I < Limit then SetString(Result, P, I);
end;

end.
