// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeTrace.SchemaCache;

interface

uses
  System.SysUtils, System.SyncObjs, System.Generics.Collections, NativeTrace.Events;

type
  TNativeTracePropertyDefinition = record
    Name: string;
    Flags: Cardinal;
    InType: Word;
    OutType: Word;
  end;

  TNativeTraceSchema = record
    ProviderName: string;
    EventName: string;
    Properties: TArray<TNativeTracePropertyDefinition>;
  end;

  TNativeTraceSchemaCacheStats = record
    Entries: Integer;
    Hits: UInt64;
    Misses: UInt64;
    Evictions: UInt64;
  end;

  TNativeTraceSchemaCache = class
  private
    FLock: TCriticalSection;
    FItems: TDictionary<string, TNativeTraceSchema>;
    FOrder: TQueue<string>;
    FCapacity: Integer;
    FHits: UInt64;
    FMisses: UInt64;
    FEvictions: UInt64;
    class function KeyOf(const AEvent: TNativeTraceEvent): string; static;
  public
    constructor Create(ACapacity: Integer = 512);
    destructor Destroy; override;
    class function Eligible(const AEvent: TNativeTraceEvent): Boolean; static;
    function TryGet(const AEvent: TNativeTraceEvent; out ASchema: TNativeTraceSchema): Boolean;
    procedure Put(const AEvent: TNativeTraceEvent; const ASchema: TNativeTraceSchema);
    procedure Clear;
    function Snapshot: TNativeTraceSchemaCacheStats;
  end;

implementation

const
  ClassicFileProvider: TGUID = '{90CBDC39-4A3E-11D1-84F4-0000F80464E3}';
  ClassicRegistryProvider: TGUID = '{AE53722E-C863-11D2-8659-00C04FA321A1}';
  ClassicTcpProvider: TGUID = '{9A280AC0-C8E0-11D1-84E2-00C04FB998A2}';
  ClassicUdpProvider: TGUID = '{BF3A50C5-A9C9-4988-A005-2DF0B7C80F80}';
  HeaderStringOnly = $0004;
  HeaderTraceMessage = $0008;
  HeaderClassic = $0100;
  SchemaHeaderMask = $0160;

constructor TNativeTraceSchemaCache.Create(ACapacity: Integer);
begin
  inherited Create;
  if ACapacity < 1 then raise EArgumentOutOfRangeException.Create('ACapacity');
  FCapacity := ACapacity;
  FLock := TCriticalSection.Create;
  try
    FItems := TDictionary<string, TNativeTraceSchema>.Create;
    try
      FOrder := TQueue<string>.Create;
    except
      FItems.Free;
      raise;
    end;
  except
    FLock.Free;
    raise;
  end;
end;

destructor TNativeTraceSchemaCache.Destroy;
begin
  FOrder.Free;
  FItems.Free;
  FLock.Free;
  inherited;
end;

class function TNativeTraceSchemaCache.Eligible(const AEvent: TNativeTraceEvent): Boolean;
var
  I: Integer;
  KnownClassic: Boolean;
begin
  Result := False;
  if (AEvent.HeaderFlags and HeaderStringOnly) <> 0 then Exit;
  if (AEvent.HeaderFlags and HeaderTraceMessage) <> 0 then Exit;
  for I := 0 to High(AEvent.ExtendedData) do
    if AEvent.ExtendedData[I].ExtType = 11 then Exit;
  KnownClassic := (AEvent.Descriptor.Version = 2) and
    (IsEqualGUID(AEvent.ProviderId, ClassicFileProvider) or
     IsEqualGUID(AEvent.ProviderId, ClassicRegistryProvider) or
     IsEqualGUID(AEvent.ProviderId, ClassicTcpProvider) or
     IsEqualGUID(AEvent.ProviderId, ClassicUdpProvider));
  if ((AEvent.Descriptor.Id = 0) or ((AEvent.HeaderFlags and HeaderClassic) <> 0)) and not KnownClassic then Exit;
  Result := True;
end;

class function TNativeTraceSchemaCache.KeyOf(const AEvent: TNativeTraceEvent): string;
begin
  Result := GUIDToString(AEvent.ProviderId) + ':' + IntToHex(AEvent.Descriptor.Id, 4) + ':' +
    IntToHex(AEvent.Descriptor.Version, 2) + ':' + IntToHex(AEvent.Descriptor.Channel, 2) + ':' +
    IntToHex(AEvent.Descriptor.Opcode, 2) + ':' + IntToHex(AEvent.Descriptor.Task, 4) + ':' +
    IntToHex(AEvent.Descriptor.Level, 2) + ':' + IntToHex(Int64(AEvent.Descriptor.Keyword), 16) + ':' +
    IntToHex(AEvent.HeaderFlags and SchemaHeaderMask, 4) + ':' + IntToHex(AEvent.Header.EventProperty, 4);
end;

function TNativeTraceSchemaCache.TryGet(const AEvent: TNativeTraceEvent; out ASchema: TNativeTraceSchema): Boolean;
begin
  ASchema := Default(TNativeTraceSchema);
  if not Eligible(AEvent) then Exit(False);
  FLock.Acquire;
  try
    Result := FItems.TryGetValue(KeyOf(AEvent), ASchema);
    if Result then
    begin
      ASchema.Properties := System.Copy(ASchema.Properties, 0, Length(ASchema.Properties));
      Inc(FHits);
    end
    else Inc(FMisses);
  finally
    FLock.Release;
  end;
end;

procedure TNativeTraceSchemaCache.Put(const AEvent: TNativeTraceEvent; const ASchema: TNativeTraceSchema);
var
  Key: string;
  CopySchema: TNativeTraceSchema;
begin
  if not Eligible(AEvent) then Exit;
  Key := KeyOf(AEvent);
  CopySchema := ASchema;
  CopySchema.Properties := System.Copy(ASchema.Properties, 0, Length(ASchema.Properties));
  FLock.Acquire;
  try
    if FItems.ContainsKey(Key) then Exit;
    if FItems.Count >= FCapacity then
    begin
      FItems.Remove(FOrder.Dequeue);
      Inc(FEvictions);
    end;
    FItems.Add(Key, CopySchema);
    FOrder.Enqueue(Key);
  finally
    FLock.Release;
  end;
end;

procedure TNativeTraceSchemaCache.Clear;
begin
  FLock.Acquire;
  try
    FItems.Clear;
    FOrder.Clear;
  finally
    FLock.Release;
  end;
end;

function TNativeTraceSchemaCache.Snapshot: TNativeTraceSchemaCacheStats;
begin
  FLock.Acquire;
  try
    Result.Entries := FItems.Count;
    Result.Hits := FHits;
    Result.Misses := FMisses;
    Result.Evictions := FEvictions;
  finally
    FLock.Release;
  end;
end;

end.
