// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeTrace.Dns;

interface

{$SCOPEDENUMS ON}
{$B-}

uses
  Winapi.Windows, System.SysUtils, NativeTrace.Events, NativeTrace.Properties, NativeTrace.SchemaCache;

const
  NativeTraceDnsClientGuid: TGUID = '{1C95126E-7EEA-49A9-A3FE-A378B03DDB4D}';
  NativeDnsMaxNameChars = 1024;
  NativeDnsMaxResultsChars = 8192;
  NativeDnsMaxAddresses = 32;

type
  TNativeDnsEventKind = (Started, Completed);
  TNativeDnsDecodeState = (Decoded, NotCandidate, Unsupported, Malformed);
  TNativeDnsSignal = record
    Kind: TNativeDnsEventKind;
    EmitterProcessId, ThreadId: Cardinal;
    Timestamp: Int64;
    ActivityId: TGUID;
    QueryName: string;
    QueryType: Word;
    QueryOptions: UInt64;
    HasStatus: Boolean;
    QueryStatus: Cardinal;
    RawResults: string;
    Addresses: TArray<TBytes>;
    AddressesTruncated: Boolean;
  end;
  TNativeTraceDnsDecoder = class
  private
    FDecoder: TNativeTracePropertyDecoder;
    FCache: TNativeTraceSchemaCache;
    FOwnCache: Boolean;
  public
    constructor Create(ACache: TNativeTraceSchemaCache = nil);
    destructor Destroy; override;
    class function IsCandidate(const AEvent: TNativeTraceEvent): Boolean; static;
    class function Parse(const AEvent: TNativeTraceEvent; const AProperties: TNativeTracePropertyResult;
      out ASignal: TNativeDnsSignal): TNativeDnsDecodeState; static;
    function Decode(const AEvent: TNativeTraceEvent; out ASignal: TNativeDnsSignal): TNativeDnsDecodeState;
    function DecodeProperties(const AEvent: TNativeTraceEvent): TNativeTracePropertyResult;
    function Stats: TNativeTraceDecoderStats;
  end;

function NativeDnsTryAddress(const AText: string; out AAddress: TBytes): Boolean;

implementation

function DnsInetPton(AFamily: Integer; AText: PWideChar; ABuffer: Pointer): Integer; stdcall;
  external 'ws2_32.dll' name 'InetPtonW';

function NativeDnsTryAddress(const AText: string; out AAddress: TBytes): Boolean;
var Bytes: array[0..15] of Byte; Size: Integer;
begin
  AAddress := nil;
  if (AText = '') or (Length(AText) > 64) or (Pos(#0, AText) <> 0) then Exit(False);
  Size := 4;
  if DnsInetPton(2, PWideChar(AText), @Bytes[0]) <> 1 then
  begin Size := 16; if DnsInetPton(23, PWideChar(AText), @Bytes[0]) <> 1 then Exit(False); end;
  SetLength(AAddress, Size); Move(Bytes[0], AAddress[0], Size);
  Result := True;
end;

constructor TNativeTraceDnsDecoder.Create(ACache: TNativeTraceSchemaCache);
begin
  inherited Create; FOwnCache := ACache = nil; FCache := ACache;
  if FOwnCache then FCache := TNativeTraceSchemaCache.Create;
  FDecoder := TNativeTracePropertyDecoder.Create(FCache);
end;
destructor TNativeTraceDnsDecoder.Destroy;
begin FDecoder.Free; if FOwnCache then FCache.Free; inherited; end;
function TNativeTraceDnsDecoder.Stats: TNativeTraceDecoderStats;
begin Result := FDecoder.Snapshot; end;

class function TNativeTraceDnsDecoder.IsCandidate(const AEvent: TNativeTraceEvent): Boolean;
begin
  Result := IsEqualGUID(AEvent.ProviderId, NativeTraceDnsClientGuid) and
    ((AEvent.Descriptor.Id = 3006) or (AEvent.Descriptor.Id = 3008));
end;

function UnsignedProperty(const AProperties: TNativeTracePropertyResult; const AName: string;
  out AValue: UInt64): Boolean;
var Prop: TNativeTraceProperty; Size: Integer;
begin
  AValue := 0;
  if not AProperties.Find(AName, Prop) then Exit(False);
  case Prop.InType of
    4: Size := 1;
    6: Size := 2;
    8: Size := 4;
    10: Size := 8;
  else Exit(False);
  end;
  Result := (Length(Prop.Data) = Size) and Prop.TryUnsigned(AValue);
end;

function TextProperty(const AProperties: TNativeTracePropertyResult; const AName: string;
  AMaxChars: Integer; out AValue: string): Boolean;
var Prop: TNativeTraceProperty;
begin
  AValue := '';
  Result := AProperties.Find(AName, Prop) and (Prop.InType = 1) and
    (Length(Prop.Data) <= (AMaxChars + 1) * 2) and Prop.TryText(AValue) and
    (Length(AValue) <= AMaxChars) and (Pos(#0, AValue) = 0);
end;

class function TNativeTraceDnsDecoder.Parse(const AEvent: TNativeTraceEvent;
  const AProperties: TNativeTracePropertyResult; out ASignal: TNativeDnsSignal): TNativeDnsDecodeState;
var Signal: TNativeDnsSignal; Value: UInt64; Ch: Char;
  Start, I, Count, Tokens, J: Integer; Address: TBytes; Token: string; Duplicate: Boolean;
begin
  ASignal := Default(TNativeDnsSignal);
  if not IsCandidate(AEvent) then Exit(TNativeDnsDecodeState.NotCandidate);
  if (AEvent.Descriptor.Version <> 0) or ((AEvent.HeaderFlags and $100) <> 0) then
    Exit(TNativeDnsDecodeState.Unsupported);
  Result := TNativeDnsDecodeState.Malformed;
  if (AProperties.Status <> 0) or (AEvent.TimeStamp <= 0) then Exit;
  Signal := Default(TNativeDnsSignal);
  if not TextProperty(AProperties, 'QueryName', NativeDnsMaxNameChars, Signal.QueryName) or
    (Signal.QueryName = '') then Exit;
  for Ch in Signal.QueryName do if Ord(Ch) < 32 then Exit;
  if not UnsignedProperty(AProperties, 'QueryType', Value) or (Value > High(Word)) then Exit;
  Signal.QueryType := Word(Value);
  if not UnsignedProperty(AProperties, 'QueryOptions', Signal.QueryOptions) then Exit;
  Signal.EmitterProcessId := AEvent.ProcessId; Signal.ThreadId := AEvent.ThreadId;
  Signal.Timestamp := AEvent.TimeStamp; Signal.ActivityId := AEvent.ActivityId;
  if AEvent.Descriptor.Id = 3008 then
  begin
    Signal.Kind := TNativeDnsEventKind.Completed; Signal.HasStatus := True;
    if not UnsignedProperty(AProperties, 'QueryStatus', Value) or (Value > High(Cardinal)) then Exit;
    Signal.QueryStatus := Cardinal(Value);
    if not TextProperty(AProperties, 'QueryResults', NativeDnsMaxResultsChars, Signal.RawResults) then Exit;
    SetLength(Signal.Addresses, NativeDnsMaxAddresses);
    Start := 1; Count := 0; Tokens := 0;
    for I := 1 to Length(Signal.RawResults) + 1 do
      if (I > Length(Signal.RawResults)) or (Signal.RawResults[I] = ';') then
      begin
        Inc(Tokens);
        if Tokens > 512 then begin Signal.AddressesTruncated := True; Break; end;
        Token := Trim(Copy(Signal.RawResults, Start, I - Start)); Start := I + 1;
        if not NativeDnsTryAddress(Token, Address) then Continue;
        Duplicate := False;
        for J := 0 to Count - 1 do
          if (Length(Address) = Length(Signal.Addresses[J])) and
            CompareMem(@Address[0], @Signal.Addresses[J][0], Length(Address)) then Duplicate := True;
        if Duplicate then Continue;
        if Count = NativeDnsMaxAddresses then begin Signal.AddressesTruncated := True; Break; end;
        Signal.Addresses[Count] := Address; Inc(Count);
      end;
    SetLength(Signal.Addresses, Count);
  end;
  ASignal := Signal;
  Result := TNativeDnsDecodeState.Decoded;
end;

function TNativeTraceDnsDecoder.Decode(const AEvent: TNativeTraceEvent;
  out ASignal: TNativeDnsSignal): TNativeDnsDecodeState;
var Properties: TNativeTracePropertyResult;
begin
  ASignal := Default(TNativeDnsSignal);
  if not IsCandidate(AEvent) then Exit(TNativeDnsDecodeState.NotCandidate);
  if (AEvent.Descriptor.Version <> 0) or ((AEvent.HeaderFlags and $100) <> 0) then
    Exit(TNativeDnsDecodeState.Unsupported);
  Properties := DecodeProperties(AEvent);
  Result := Parse(AEvent, Properties, ASignal);
end;

function TNativeTraceDnsDecoder.DecodeProperties(const AEvent: TNativeTraceEvent): TNativeTracePropertyResult;
begin
  Result := Default(TNativeTracePropertyResult);
  if not IsCandidate(AEvent) or (AEvent.Descriptor.Version <> 0) or ((AEvent.HeaderFlags and $100) <> 0) then
  begin Result.Status := ERROR_NOT_SUPPORTED; Exit; end;
  if AEvent.Descriptor.Id = 3006 then
    Result := FDecoder.DecodeSelected(AEvent, ['QueryName', 'QueryType', 'QueryOptions'])
  else Result := FDecoder.DecodeSelected(AEvent, ['QueryName', 'QueryType', 'QueryOptions', 'QueryStatus', 'QueryResults']);
end;

end.
