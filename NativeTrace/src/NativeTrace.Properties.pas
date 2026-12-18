// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeTrace.Properties;

interface

uses
  Winapi.Windows, System.SysUtils, System.SyncObjs, NativeTrace.Events, NativeTrace.SchemaCache;

type
  TNativeTraceProperty = record
    Name: string;
    Status: Cardinal;
    InType: Word;
    OutType: Word;
    Data: TBytes;
    function TryUnsigned(out AValue: UInt64): Boolean;
    function TryText(out AValue: string): Boolean;
  end;

  TNativeTracePropertyResult = record
    Status: Cardinal;
    ProviderName: string;
    EventName: string;
    Properties: TArray<TNativeTraceProperty>;
    function Find(const AName: string; out AProperty: TNativeTraceProperty): Boolean;
    function TryUnsigned(const AName: string; out AValue: UInt64): Boolean;
    function TryText(const AName: string; out AValue: string): Boolean;
  end;

  TNativeTracePropertyFailure = record
    Sequence: UInt64;
    ProviderId: TGUID;
    EventId: Word;
    Version: Byte;
    Opcode: Byte;
    PropertyName: string;
    Operation: string;
    Status: Cardinal;
  end;

  TNativeTraceDecoderStats = record
    DecodeCalls: UInt64;
    SchemaFailures: UInt64;
    PropertyFailures: UInt64;
    LastPropertyFailure: TNativeTracePropertyFailure;
  end;

  TNativeTracePropertyDecoder = class
  private
    FCache: TNativeTraceSchemaCache;
    FDecodeCalls: Int64;
    FSchemaFailures: Int64;
    FPropertyFailures: Int64;
    FErrorLock: TCriticalSection;
    FLastPropertyFailure: TNativeTracePropertyFailure;
    procedure RecordPropertyFailure(const AEvent: TNativeTraceEvent; const AName, AOperation: string; AStatus: Cardinal);
    function DecodeInternal(const AEvent: TNativeTraceEvent; const APropertyNames: array of string;
      ASelectProperties: Boolean): TNativeTracePropertyResult;
  public
    constructor Create(ACache: TNativeTraceSchemaCache = nil);
    destructor Destroy; override;
    function Decode(const AEvent: TNativeTraceEvent): TNativeTracePropertyResult;
    function DecodeSelected(const AEvent: TNativeTraceEvent;
      const APropertyNames: array of string): TNativeTracePropertyResult;
    function Snapshot: TNativeTraceDecoderStats;
  end;

implementation

uses
  NativeTrace.RecordView, NativeTrace.Tdh;

var
  GNextPropertyFailure: Int64;

function TNativeTraceProperty.TryUnsigned(out AValue: UInt64): Boolean;
begin
  AValue := 0;
  Result := (Status = ERROR_SUCCESS) and (InType in [3, 4, 5, 6, 7, 8, 9, 10, 15, 16, 17, 19, 20, 21, 22]);
  if not Result then Exit;
  case Length(Data) of
    1: AValue := Data[0];
    2: Move(Data[0], AValue, 2);
    4: Move(Data[0], AValue, 4);
    8: Move(Data[0], AValue, 8);
  else
    Result := False;
  end;
end;

function TNativeTraceProperty.TryText(out AValue: string): Boolean;
var
  N: Integer;
begin
  AValue := '';
  Result := (Status = ERROR_SUCCESS) and (InType in [1, 2]);
  if not Result then Exit;
  N := Length(Data);
  if InType = 1 then
  begin
    if N mod 2 <> 0 then Exit(False);
    N := N div 2;
    while (N > 0) and (PWideChar(@Data[0])[N - 1] = #0) do Dec(N);
    if N > 0 then SetString(AValue, PWideChar(@Data[0]), N);
  end
  else
  begin
    while (N > 0) and (Data[N - 1] = 0) do Dec(N);
    if N > 0 then
    begin
      AValue := TEncoding.ANSI.GetString(Data, 0, N);
    end;
  end;
end;

function TNativeTracePropertyResult.Find(const AName: string; out AProperty: TNativeTraceProperty): Boolean;
var
  I: Integer;
begin
  for I := 0 to High(Properties) do
    if SameText(Properties[I].Name, AName) then
    begin
      AProperty := Properties[I];
      Exit(True);
    end;
  AProperty := Default(TNativeTraceProperty);
  Result := False;
end;

function TNativeTracePropertyResult.TryUnsigned(const AName: string; out AValue: UInt64): Boolean;
var
  P: TNativeTraceProperty;
begin
  AValue := 0;
  Result := Find(AName, P) and P.TryUnsigned(AValue);
end;

function TNativeTracePropertyResult.TryText(const AName: string; out AValue: string): Boolean;
var
  P: TNativeTraceProperty;
begin
  AValue := '';
  Result := Find(AName, P) and P.TryText(AValue);
end;

constructor TNativeTracePropertyDecoder.Create(ACache: TNativeTraceSchemaCache);
begin
  inherited Create;
  FCache := ACache;
  FErrorLock := TCriticalSection.Create;
end;

destructor TNativeTracePropertyDecoder.Destroy;
begin
  FErrorLock.Free;
  inherited;
end;

procedure TNativeTracePropertyDecoder.RecordPropertyFailure(const AEvent: TNativeTraceEvent;
  const AName, AOperation: string; AStatus: Cardinal);
begin
  TInterlocked.Increment(FPropertyFailures);
  FErrorLock.Acquire;
  try
    FLastPropertyFailure.Sequence := UInt64(TInterlocked.Increment(GNextPropertyFailure));
    FLastPropertyFailure.ProviderId := AEvent.ProviderId;
    FLastPropertyFailure.EventId := AEvent.Descriptor.Id;
    FLastPropertyFailure.Version := AEvent.Descriptor.Version;
    FLastPropertyFailure.Opcode := AEvent.Descriptor.Opcode;
    FLastPropertyFailure.PropertyName := Copy(AName, 1, 256);
    FLastPropertyFailure.Operation := AOperation;
    FLastPropertyFailure.Status := AStatus;
  finally FErrorLock.Release; end;
end;

function TNativeTracePropertyDecoder.Snapshot: TNativeTraceDecoderStats;
begin
  Result.DecodeCalls := UInt64(TInterlocked.CompareExchange(FDecodeCalls, Int64(0), Int64(0)));
  Result.SchemaFailures := UInt64(TInterlocked.CompareExchange(FSchemaFailures, Int64(0), Int64(0)));
  Result.PropertyFailures := UInt64(TInterlocked.CompareExchange(FPropertyFailures, Int64(0), Int64(0)));
  FErrorLock.Acquire;
  try
    Result.LastPropertyFailure := FLastPropertyFailure;
  finally FErrorLock.Release; end;
end;

function TNativeTracePropertyDecoder.Decode(const AEvent: TNativeTraceEvent): TNativeTracePropertyResult;
begin
  Result := DecodeInternal(AEvent, [], False);
end;

function TNativeTracePropertyDecoder.DecodeSelected(const AEvent: TNativeTraceEvent;
  const APropertyNames: array of string): TNativeTracePropertyResult;
begin
  Result := DecodeInternal(AEvent, APropertyNames, True);
end;

function TNativeTracePropertyDecoder.DecodeInternal(const AEvent: TNativeTraceEvent;
  const APropertyNames: array of string; ASelectProperties: Boolean): TNativeTracePropertyResult;
const
  MaxInfoBytes = 4 * 1024 * 1024;
  MaxPropertyBytes = 256 * 1024;
var
  View: TNativeTraceRecordView;
  InfoBuffer: Pointer;
  Header: PNativeTraceEventInfoHeader;
  PropertyInfo: PNativeTracePropertyInfo;
  Descriptor: TNativeTracePropertyDescriptor;
  Schema: TNativeTraceSchema;
  Item: TNativeTracePropertyDefinition;
  Size, Status, PropertySize, Count: Cardinal;
  I, J: Integer;
  Hit, Requested: Boolean;
begin
  Result := Default(TNativeTracePropertyResult);
  TInterlocked.Increment(FDecodeCalls);
  View := TNativeTraceRecordView.Create(AEvent);
  try
    Schema := Default(TNativeTraceSchema);
    Hit := False;
    if FCache <> nil then Hit := FCache.TryGet(AEvent, Schema);
    if not Hit then
    begin
      Size := 0;
      Status := TdhGetEventInformation(View.RecordPointer, 0, nil, nil, Size);
      Result.Status := Status;
      if (Status <> ERROR_INSUFFICIENT_BUFFER) or (Size < SizeOf(TNativeTraceEventInfoHeader)) or (Size > MaxInfoBytes) then Exit;
      GetMem(InfoBuffer, Size);
      try
        Status := TdhGetEventInformation(View.RecordPointer, 0, nil, InfoBuffer, Size);
        Result.Status := Status;
        if (Status <> ERROR_SUCCESS) or (Size < SizeOf(TNativeTraceEventInfoHeader)) then Exit;
        Header := PNativeTraceEventInfoHeader(InfoBuffer);
        Schema.ProviderName := NativeTraceReadName(InfoBuffer, Size, Header^.ProviderNameOffset);
        Schema.EventName := NativeTraceReadName(InfoBuffer, Size, Header^.EventNameOffset);
        Count := Header^.TopLevelPropertyCount;
        if (Count > Header^.PropertyCount) or (Count > (Size - SizeOf(TNativeTraceEventInfoHeader)) div SizeOf(TNativeTracePropertyInfo)) then
        begin
          Result.Status := ERROR_INVALID_DATA;
          Exit;
        end;
        SetLength(Schema.Properties, Count);
        for I := 0 to Integer(Count) - 1 do
        begin
          PropertyInfo := PNativeTracePropertyInfo(NativeUInt(InfoBuffer) + SizeOf(TNativeTraceEventInfoHeader) + NativeUInt(I) * SizeOf(TNativeTracePropertyInfo));
          Item := Default(TNativeTracePropertyDefinition);
          Item.Name := NativeTraceReadName(InfoBuffer, Size, PropertyInfo^.NameOffset);
          Item.Flags := PropertyInfo^.Flags;
          Item.InType := PropertyInfo^.InType;
          Item.OutType := PropertyInfo^.OutType;
          Schema.Properties[I] := Item;
        end;
        if FCache <> nil then FCache.Put(AEvent, Schema);
      finally
        FreeMem(InfoBuffer);
      end;
    end;
    Result.Status := ERROR_SUCCESS;
    Result.ProviderName := Schema.ProviderName;
    Result.EventName := Schema.EventName;
    SetLength(Result.Properties, Length(Schema.Properties));
    for I := 0 to High(Schema.Properties) do
    begin
      Item := Schema.Properties[I];
      Result.Properties[I].Name := Item.Name;
      Result.Properties[I].InType := Item.InType;
      Result.Properties[I].OutType := Item.OutType;
      Result.Properties[I].Status := ERROR_NOT_SUPPORTED;
      if ASelectProperties then
      begin
        Requested := False;
        for J := 0 to High(APropertyNames) do
          if SameText(Item.Name, APropertyNames[J]) then
          begin
            Requested := True;
            Break;
          end;
        if not Requested then Continue;
      end;
      if (Item.Name = '') or ((Item.Flags and 1) <> 0) then Continue;
      Descriptor := Default(TNativeTracePropertyDescriptor);
      Descriptor.PropertyName := UInt64(NativeUInt(PWideChar(Item.Name)));
      Descriptor.ArrayIndex := High(Cardinal);
      PropertySize := 0;
      Status := TdhGetPropertySize(View.RecordPointer, 0, nil, 1, @Descriptor, PropertySize);
      Result.Properties[I].Status := Status;
      if Status <> ERROR_SUCCESS then
      begin
        RecordPropertyFailure(AEvent, Item.Name, 'TdhGetPropertySize', Status);
        Continue;
      end;
      if PropertySize > MaxPropertyBytes then
      begin
        Result.Properties[I].Status := ERROR_BUFFER_OVERFLOW;
        RecordPropertyFailure(AEvent, Item.Name, 'PropertySizeLimit', ERROR_BUFFER_OVERFLOW);
        Continue;
      end;
      SetLength(Result.Properties[I].Data, PropertySize);
      if PropertySize > 0 then
      begin
        Result.Properties[I].Status := TdhGetProperty(View.RecordPointer, 0, nil, 1, @Descriptor, PropertySize, @Result.Properties[I].Data[0]);
        if Result.Properties[I].Status <> ERROR_SUCCESS then
          RecordPropertyFailure(AEvent, Item.Name, 'TdhGetProperty', Result.Properties[I].Status);
      end;
    end;
  finally
    if Result.Status <> ERROR_SUCCESS then TInterlocked.Increment(FSchemaFailures);
    View.Free;
  end;
end;

end.
