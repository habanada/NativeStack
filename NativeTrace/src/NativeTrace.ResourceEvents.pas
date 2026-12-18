// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeTrace.ResourceEvents;

interface

{$SCOPEDENUMS ON}

uses
  Winapi.Windows, System.SysUtils, System.SyncObjs, System.Generics.Collections,
  NativeTrace.Events, NativeTrace.Properties;

type
  TNativeResourceKind = (FileName, FileDelete, FileRead, FileWrite,
    RegistryOperation, TcpSend, TcpReceive, TcpConnect, TcpDisconnect, TcpAccept,
    TcpReconnect, TcpRetransmit, UdpSend, UdpReceive, FileOpen, FileClose, FileNameInvalidation);
  TNativeResourceSignal = record
    Kind: TNativeResourceKind;
    Opcode: Byte;
    ProcessId: Cardinal;
    ProcessIdFromPayload: Boolean;
    ThreadId: Cardinal;
    Timestamp: Int64;
    FileKey: UInt64;
    FileObject: UInt64;
    Size: UInt64;
    Offset: UInt64;
    Name: string;
    NameFromCache: Boolean;
    NameFromObjectCache: Boolean;
    OperationStatus: Cardinal;
    HasOperationStatus: Boolean;
    IPv6: Boolean;
    SourceAddress: TBytes;
    DestinationAddress: TBytes;
    SourcePort: Word;
    DestinationPort: Word;
  end;
  TNativeResourceCacheStats = record
    Entries: Integer;
    Resets: UInt64;
    Misses: UInt64;
    ObjectEntries: Integer;
    KeyHits: UInt64;
    ObjectHits: UInt64;
    InvalidatedEntries: Integer;
    MutationEvents: UInt64;
    RundownNames: UInt64;
    IgnoredOlderUpdates: UInt64;
  end;
  TNativeTraceResourceDecoder = class
  private type
    TNameEntry = record
      Name: string;
      Timestamp: Int64;
      BlockFallback: Boolean;
    end;
  private
    FNames: TDictionary<UInt64, TNameEntry>;
    FObjectNames: TDictionary<UInt64, TNameEntry>;
    FLock: TCriticalSection;
    FCapacity: Integer;
    FResets, FMisses: UInt64;
    FKeyHits, FObjectHits: UInt64;
    FMutationEvents, FRundownNames, FIgnoredOlderUpdates: UInt64;
    procedure StoreNameLocked(ACache: TDictionary<UInt64, TNameEntry>; AKey: UInt64;
      const AName: string; ATimestamp: Int64; ABlockFallback: Boolean = False);
  public
    constructor Create(ACapacity: Integer = 8192);
    destructor Destroy; override;
    class function IsCandidate(const AEvent: TNativeTraceEvent): Boolean; static;
    class function TryReadRegistryV2(const AEvent: TNativeTraceEvent;
      out AProperties: TNativeTracePropertyResult): Boolean; static;
    class function TryReadNetworkV2(const AEvent: TNativeTraceEvent;
      out AProperties: TNativeTracePropertyResult): Boolean; static;
    class function TryReadFileNameV2(const AEvent: TNativeTraceEvent;
      out AProperties: TNativeTracePropertyResult): Boolean; static;
    class function TryReadFileIo(const AEvent: TNativeTraceEvent;
      out AProperties: TNativeTracePropertyResult): Boolean; static;
    class function TryReadFileLifecycle(const AEvent: TNativeTraceEvent;
      out AProperties: TNativeTracePropertyResult): Boolean; static;
    class function TryReadFileMutation(const AEvent: TNativeTraceEvent;
      out AProperties: TNativeTracePropertyResult): Boolean; static;
    function TryParse(const AEvent: TNativeTraceEvent; const AProperties: TNativeTracePropertyResult;
      out ASignal: TNativeResourceSignal): Boolean;
    procedure Reset;
    function Stats: TNativeResourceCacheStats;
  end;

const
  NativeTraceFileIoGuid: TGUID = '{90CBDC39-4A3E-11D1-84F4-0000F80464E3}';
  NativeTraceRegistryGuid: TGUID = '{AE53722E-C863-11D2-8659-00C04FA321A1}';
  NativeTraceResourceTcpGuid: TGUID = '{9A280AC0-C8E0-11D1-84E2-00C04FB998A2}';
  NativeTraceUdpIpGuid: TGUID = '{BF3A50C5-A9C9-4988-A005-2DF0B7C80F80}';

implementation

constructor TNativeTraceResourceDecoder.Create(ACapacity: Integer);
begin
  inherited Create;
  if ACapacity < 1 then raise EArgumentOutOfRangeException.Create('ACapacity');
  FCapacity := ACapacity;
  FLock := TCriticalSection.Create;
  FNames := TDictionary<UInt64, TNameEntry>.Create;
  FObjectNames := TDictionary<UInt64, TNameEntry>.Create;
end;

destructor TNativeTraceResourceDecoder.Destroy;
begin
  FObjectNames.Free;
  FNames.Free;
  FLock.Free;
  inherited;
end;

procedure TNativeTraceResourceDecoder.Reset;
begin
  FLock.Acquire;
  try
    FNames.Clear;
    FObjectNames.Clear;
    Inc(FResets);
  finally FLock.Release; end;
end;

function TNativeTraceResourceDecoder.Stats: TNativeResourceCacheStats;
var
  Entry: TNameEntry;
begin
  Result := Default(TNativeResourceCacheStats);
  FLock.Acquire;
  try
    for Entry in FNames.Values do
      if Entry.Name = '' then Inc(Result.InvalidatedEntries) else Inc(Result.Entries);
    Result.Resets := FResets;
    Result.Misses := FMisses;
    for Entry in FObjectNames.Values do
      if Entry.Name = '' then Inc(Result.InvalidatedEntries) else Inc(Result.ObjectEntries);
    Result.KeyHits := FKeyHits;
    Result.ObjectHits := FObjectHits;
    Result.MutationEvents := FMutationEvents;
    Result.RundownNames := FRundownNames;
    Result.IgnoredOlderUpdates := FIgnoredOlderUpdates;
  finally FLock.Release; end;
end;

class function TNativeTraceResourceDecoder.IsCandidate(const AEvent: TNativeTraceEvent): Boolean;
var
  Op: Byte;
begin
  Result := False;
  Op := AEvent.Descriptor.Opcode;
  if IsEqualGUID(AEvent.ProviderId, NativeTraceFileIoGuid) then
    Exit(((AEvent.Descriptor.Version = 2) and (Op in [0, 32, 35, 36, 64, 66..71])) or
      ((AEvent.Descriptor.Version = 3) and (Op in [64, 66..71])));
  if AEvent.Descriptor.Version <> 2 then Exit;
  if IsEqualGUID(AEvent.ProviderId, NativeTraceRegistryGuid) then
    Exit(Op in [10..21, 26, 27]);
  if IsEqualGUID(AEvent.ProviderId, NativeTraceResourceTcpGuid) then
    Exit(Op in [10..16, 26..32]);
  if IsEqualGUID(AEvent.ProviderId, NativeTraceUdpIpGuid) then
    Exit(Op in [10, 11, 26, 27]);
end;

procedure TNativeTraceResourceDecoder.StoreNameLocked(ACache: TDictionary<UInt64, TNameEntry>;
  AKey: UInt64; const AName: string; ATimestamp: Int64; ABlockFallback: Boolean);
var
  Entry: TNameEntry;
begin
  if ACache.TryGetValue(AKey, Entry) then
  begin
    if Entry.Timestamp > ATimestamp then
    begin
      Inc(FIgnoredOlderUpdates);
      Exit;
    end;
    if (AName = '') and (Entry.Name = '') then ABlockFallback := ABlockFallback or Entry.BlockFallback;
  end;
  if not ACache.ContainsKey(AKey) and (FNames.Count + FObjectNames.Count >= FCapacity) then
  begin
    FNames.Clear;
    FObjectNames.Clear;
    Inc(FResets);
  end;
  Entry.Name := AName;
  Entry.Timestamp := ATimestamp;
  Entry.BlockFallback := ABlockFallback;
  ACache.AddOrSetValue(AKey, Entry);
end;

class function TNativeTraceResourceDecoder.TryReadRegistryV2(const AEvent: TNativeTraceEvent;
  out AProperties: TNativeTracePropertyResult): Boolean;
var
  PointerBytes, NameOffset, NameBytes, I: Integer;
  Ch: Word;
begin
  AProperties := Default(TNativeTracePropertyResult);
  Result := False;
  if not IsEqualGUID(AEvent.ProviderId, NativeTraceRegistryGuid) or not IsCandidate(AEvent) then Exit;
  // Only fixed classic v2 layouts with an unambiguous producer pointer width.
  if ((AEvent.HeaderFlags and $0100) = 0) or ((AEvent.HeaderFlags and $000C) <> 0) then Exit;
  for I := 0 to High(AEvent.ExtendedData) do
    if AEvent.ExtendedData[I].ExtType = 11 then Exit;
  case AEvent.HeaderFlags and $0060 of
    $0020: PointerBytes := 4;
    $0040: PointerBytes := 8;
  else Exit;
  end;
  // InitialTime:8, Status:4, Index:4, KeyHandle:pointer, KeyName:UTF-16Z.
  NameOffset := 16 + PointerBytes;
  if (Length(AEvent.UserData) < NameOffset + 2) or
    (Length(AEvent.UserData) > NameOffset + 65536) then Exit;
  NameBytes := Length(AEvent.UserData) - NameOffset;
  if NameBytes mod 2 <> 0 then Exit;
  Ch := 1;
  I := 0;
  while I < NameBytes do
  begin
    Move(AEvent.UserData[NameOffset + I], Ch, SizeOf(Ch));
    if Ch = 0 then Break;
    Inc(I, 2);
  end;
  // Extra data or a missing terminator may denote another layout: use TDH.
  if (Ch <> 0) or (I + 2 <> NameBytes) then Exit;
  SetLength(AProperties.Properties, 3);
  AProperties.Properties[0].Name := 'Status';
  AProperties.Properties[0].InType := 8;
  AProperties.Properties[0].Data := Copy(AEvent.UserData, 8, 4);
  AProperties.Properties[1].Name := 'KeyHandle';
  AProperties.Properties[1].InType := 16;
  AProperties.Properties[1].Data := Copy(AEvent.UserData, 16, PointerBytes);
  AProperties.Properties[2].Name := 'KeyName';
  AProperties.Properties[2].InType := 1;
  AProperties.Properties[2].Data := Copy(AEvent.UserData, NameOffset, NameBytes);
  Result := True;
end;

class function TNativeTraceResourceDecoder.TryReadNetworkV2(const AEvent: TNativeTraceEvent;
  out AProperties: TNativeTracePropertyResult): Boolean;
var
  AddressBytes, I: Integer;

  procedure Field(AIndex: Integer; const AName: string; AType: Word; AOffset, ABytes: Integer);
  begin
    AProperties.Properties[AIndex].Name := AName;
    AProperties.Properties[AIndex].InType := AType;
    AProperties.Properties[AIndex].Data := Copy(AEvent.UserData, AOffset, ABytes);
  end;

begin
  AProperties := Default(TNativeTracePropertyResult);
  Result := False;
  if not (IsEqualGUID(AEvent.ProviderId, NativeTraceResourceTcpGuid) or
    IsEqualGUID(AEvent.ProviderId, NativeTraceUdpIpGuid)) or not IsCandidate(AEvent) then Exit;
  if ((AEvent.HeaderFlags and $0100) = 0) or ((AEvent.HeaderFlags and $000C) <> 0) then Exit;
  for I := 0 to High(AEvent.ExtendedData) do
    if AEvent.ExtendedData[I].ExtType = 11 then Exit;
  AddressBytes := 4;
  if AEvent.Descriptor.Opcode >= 26 then AddressBytes := 16;
  // PID, size, destination/source address, destination/source network-order port.
  // Trailing connection, sequence and timing fields are not consumed.
  if Length(AEvent.UserData) < 12 + AddressBytes * 2 then Exit;
  SetLength(AProperties.Properties, 6);
  Field(0, 'PID', 8, 0, 4);
  Field(1, 'size', 8, 4, 4);
  Field(2, 'daddr', 14, 8, AddressBytes);
  Field(3, 'saddr', 14, 8 + AddressBytes, AddressBytes);
  Field(4, 'dport', 6, 8 + AddressBytes * 2, 2);
  Field(5, 'sport', 6, 10 + AddressBytes * 2, 2);
  Result := True;
end;

class function TNativeTraceResourceDecoder.TryReadFileNameV2(const AEvent: TNativeTraceEvent;
  out AProperties: TNativeTracePropertyResult): Boolean;
var
  PointerBytes, NameBytes, I: Integer;
  Ch: Word;
begin
  AProperties := Default(TNativeTracePropertyResult);
  Result := False;
  if not IsEqualGUID(AEvent.ProviderId, NativeTraceFileIoGuid) or
    (AEvent.Descriptor.Version <> 2) or not (AEvent.Descriptor.Opcode in [0, 32, 35, 36]) then Exit;
  if ((AEvent.HeaderFlags and $0100) = 0) or ((AEvent.HeaderFlags and $000C) <> 0) then Exit;
  for I := 0 to High(AEvent.ExtendedData) do
    if AEvent.ExtendedData[I].ExtType = 11 then Exit;
  case AEvent.HeaderFlags and $0060 of
    $0020: PointerBytes := 4;
    $0040: PointerBytes := 8;
  else Exit;
  end;
  // Delete invalidates the file key; no name is required by the consumer.
  if (AEvent.Descriptor.Opcode = 35) and (Length(AEvent.UserData) = PointerBytes) then
    NameBytes := 0
  else
  begin
    if (Length(AEvent.UserData) < PointerBytes + 2) or
      (Length(AEvent.UserData) > PointerBytes + 65536) then Exit;
    NameBytes := Length(AEvent.UserData) - PointerBytes;
    if NameBytes mod 2 <> 0 then Exit;
    I := 0;
    Ch := 1;
    while I < NameBytes do
    begin
      Move(AEvent.UserData[PointerBytes + I], Ch, 2);
      if Ch = 0 then Break;
      Inc(I, 2);
    end;
    if (Ch <> 0) or (I + 2 <> NameBytes) then Exit;
  end;
  SetLength(AProperties.Properties, 1);
  AProperties.Properties[0].Name := 'FileObject';
  AProperties.Properties[0].InType := 16;
  AProperties.Properties[0].Data := Copy(AEvent.UserData, 0, PointerBytes);
  if NameBytes <> 0 then
  begin
    SetLength(AProperties.Properties, 2);
    AProperties.Properties[1].Name := 'FileName';
    AProperties.Properties[1].InType := 1;
    AProperties.Properties[1].Data := Copy(AEvent.UserData, PointerBytes, NameBytes);
  end;
  Result := True;
end;

class function TNativeTraceResourceDecoder.TryReadFileIo(const AEvent: TNativeTraceEvent;
  out AProperties: TNativeTracePropertyResult): Boolean;
var
  PointerBytes, ThreadOffset, ThreadBytes, ObjectOffset, SizeOffset, I: Integer;
  procedure Field(AIndex: Integer; const AName: string; AType: Word; AOffset, ASize: Integer);
  begin
    AProperties.Properties[AIndex].Name := AName;
    AProperties.Properties[AIndex].InType := AType;
    AProperties.Properties[AIndex].Data := Copy(AEvent.UserData, AOffset, ASize);
  end;
begin
  AProperties := Default(TNativeTracePropertyResult);
  Result := False;
  if not IsEqualGUID(AEvent.ProviderId, NativeTraceFileIoGuid) or
    not (AEvent.Descriptor.Version in [2, 3]) or not (AEvent.Descriptor.Opcode in [67, 68]) then Exit;
  if ((AEvent.HeaderFlags and $0100) = 0) or ((AEvent.HeaderFlags and $000C) <> 0) then Exit;
  for I := 0 to High(AEvent.ExtendedData) do
    if AEvent.ExtendedData[I].ExtType = 11 then Exit;
  case AEvent.HeaderFlags and $0060 of
    $0020: PointerBytes := 4;
    $0040: PointerBytes := 8;
  else Exit;
  end;
  if AEvent.Descriptor.Version = 2 then
  begin
    ThreadOffset := 8 + PointerBytes;
    ThreadBytes := PointerBytes;
    ObjectOffset := 8 + PointerBytes * 2;
    SizeOffset := 8 + PointerBytes * 4;
  end
  else
  begin
    ObjectOffset := 8 + PointerBytes;
    ThreadOffset := 8 + PointerBytes * 3;
    ThreadBytes := 4;
    SizeOffset := ThreadOffset + 4;
  end;
  // Validate the complete known prefix, including the unused IoFlags field.
  if Length(AEvent.UserData) < SizeOffset + 8 then Exit;
  SetLength(AProperties.Properties, 5);
  Field(0, 'Offset', 10, 0, 8);
  Field(1, 'FileObject', 16, ObjectOffset, PointerBytes);
  Field(2, 'FileKey', 16, ObjectOffset + PointerBytes, PointerBytes);
  Field(3, 'IoSize', 8, SizeOffset, 4);
  Field(4, 'TTID', 10, ThreadOffset, ThreadBytes);
  Result := True;
end;

class function TNativeTraceResourceDecoder.TryReadFileLifecycle(const AEvent: TNativeTraceEvent;
  out AProperties: TNativeTracePropertyResult): Boolean;
var
  Width, ObjectOffset, PrefixBytes, NameBytes, I: Integer;
  Ch: Word;
begin
  AProperties := Default(TNativeTracePropertyResult);
  Result := False;
  if not IsEqualGUID(AEvent.ProviderId, NativeTraceFileIoGuid) or
    not (AEvent.Descriptor.Version in [2, 3]) or not (AEvent.Descriptor.Opcode in [64, 66]) then Exit;
  if ((AEvent.HeaderFlags and $0100) = 0) or ((AEvent.HeaderFlags and $000C) <> 0) then Exit;
  for I := 0 to High(AEvent.ExtendedData) do
    if AEvent.ExtendedData[I].ExtType = 11 then Exit;
  case AEvent.HeaderFlags and $0060 of
    $0020: Width := 4;
    $0040: Width := 8;
  else Exit;
  end;
  if AEvent.Descriptor.Version = 2 then
  begin
    ObjectOffset := Width * 2;
    if AEvent.Descriptor.Opcode = 64 then PrefixBytes := 12 + Width * 3
    else PrefixBytes := Width * 4;
  end
  else
  begin
    ObjectOffset := Width;
    if AEvent.Descriptor.Opcode = 64 then PrefixBytes := 16 + Width * 2
    else PrefixBytes := 4 + Width * 3;
  end;
  if Length(AEvent.UserData) < PrefixBytes then Exit;
  if AEvent.Descriptor.Opcode = 64 then
  begin
    NameBytes := Length(AEvent.UserData) - PrefixBytes;
    if (NameBytes < 2) or (NameBytes > 65536) or (NameBytes mod 2 <> 0) then Exit;
    I := 0;
    Ch := 1;
    while I < NameBytes do
    begin
      Move(AEvent.UserData[PrefixBytes + I], Ch, 2);
      if Ch = 0 then Break;
      Inc(I, 2);
    end;
    if (Ch <> 0) or (I + 2 <> NameBytes) then Exit;
  end
  else NameBytes := 0;
  SetLength(AProperties.Properties, 1);
  AProperties.Properties[0].Name := 'FileObject';
  AProperties.Properties[0].InType := 16;
  AProperties.Properties[0].Data := Copy(AEvent.UserData, ObjectOffset, Width);
  if NameBytes <> 0 then
  begin
    SetLength(AProperties.Properties, 2);
    AProperties.Properties[1].Name := 'OpenPath';
    AProperties.Properties[1].InType := 1;
    AProperties.Properties[1].Data := Copy(AEvent.UserData, PrefixBytes, NameBytes);
  end;
  Result := True;
end;

class function TNativeTraceResourceDecoder.TryReadFileMutation(const AEvent: TNativeTraceEvent;
  out AProperties: TNativeTracePropertyResult): Boolean;
var
  Width, ObjectOffset, InfoOffset, I: Integer;
begin
  AProperties := Default(TNativeTracePropertyResult);
  Result := False;
  if not IsEqualGUID(AEvent.ProviderId, NativeTraceFileIoGuid) or
    not (AEvent.Descriptor.Version in [2, 3]) or not (AEvent.Descriptor.Opcode in [69..71]) then Exit;
  if ((AEvent.HeaderFlags and $0100) = 0) or ((AEvent.HeaderFlags and $000C) <> 0) then Exit;
  for I := 0 to High(AEvent.ExtendedData) do
    if AEvent.ExtendedData[I].ExtType = 11 then Exit;
  case AEvent.HeaderFlags and $0060 of
    $0020: Width := 4;
    $0040: Width := 8;
  else Exit;
  end;
  if AEvent.Descriptor.Version = 2 then
  begin
    ObjectOffset := Width * 2;
    InfoOffset := Width * 5;
  end
  else
  begin
    ObjectOffset := Width;
    InfoOffset := Width * 4 + 4;
  end;
  if Length(AEvent.UserData) < InfoOffset + 4 then Exit;
  SetLength(AProperties.Properties, 3);
  AProperties.Properties[0].Name := 'FileObject';
  AProperties.Properties[0].InType := 16;
  AProperties.Properties[0].Data := Copy(AEvent.UserData, ObjectOffset, Width);
  AProperties.Properties[1].Name := 'FileKey';
  AProperties.Properties[1].InType := 16;
  AProperties.Properties[1].Data := Copy(AEvent.UserData, ObjectOffset + Width, Width);
  AProperties.Properties[2].Name := 'InfoClass';
  AProperties.Properties[2].InType := 8;
  AProperties.Properties[2].Data := Copy(AEvent.UserData, InfoOffset, 4);
  Result := True;
end;

function ReadEndpoint(const AProperties: TNativeTracePropertyResult; const AName: string;
  ALength: Integer; out AAddress: TBytes): Boolean;
var
  Prop: TNativeTraceProperty;
begin
  AAddress := nil;
  Result := AProperties.Find(AName, Prop) and (Prop.Status = ERROR_SUCCESS) and
    (Length(Prop.Data) = ALength);
  if Result then AAddress := Copy(Prop.Data);
end;

function ReadPort(const AProperties: TNativeTracePropertyResult; const AName: string; out APort: Word): Boolean;
var
  Prop: TNativeTraceProperty;
begin
  APort := 0;
  Result := AProperties.Find(AName, Prop) and (Prop.Status = ERROR_SUCCESS) and (Length(Prop.Data) = 2);
  if Result then APort := (Word(Prop.Data[0]) shl 8) or Prop.Data[1];
end;

function TNativeTraceResourceDecoder.TryParse(const AEvent: TNativeTraceEvent;
  const AProperties: TNativeTracePropertyResult; out ASignal: TNativeResourceSignal): Boolean;
var
  Signal: TNativeResourceSignal;
  Value: UInt64;
  Entry, ObjectEntry: TNameEntry;
  KeyFound, ObjectFound, KeyPresent, ObjectPresent: Boolean;
  Op, AddressBytes: Integer;
  IsTcp: Boolean;
begin
  ASignal := Default(TNativeResourceSignal);
  Result := False;
  if not IsCandidate(AEvent) or (AProperties.Status <> ERROR_SUCCESS) then Exit;
  Signal := Default(TNativeResourceSignal);
  Signal.Opcode := AEvent.Descriptor.Opcode;
  Signal.Timestamp := AEvent.TimeStamp;
  Signal.ProcessId := AEvent.ProcessId;
  Signal.ThreadId := AEvent.ThreadId;
  if AProperties.TryUnsigned('PID', Value) or AProperties.TryUnsigned('ProcessId', Value) then
  begin
    if (Value = 0) or (Value > High(Cardinal)) then Exit;
    Signal.ProcessId := Cardinal(Value);
    Signal.ProcessIdFromPayload := True;
  end;
  Op := Signal.Opcode;
  if IsEqualGUID(AEvent.ProviderId, NativeTraceFileIoGuid) then
  begin
    case Op of
      0, 32, 35, 36:
        begin
          if not AProperties.TryUnsigned('FileObject', Signal.FileKey) or (Signal.FileKey = 0) then Exit;
          if Op <> 35 then
          begin
            if not AProperties.TryText('FileName', Signal.Name) or (Signal.Name = '') then Exit;
          end
          else AProperties.TryText('FileName', Signal.Name);
          if Length(Signal.Name) > 32768 then Exit;
          Signal.Kind := TNativeResourceKind.FileName;
          if Op = 35 then Signal.Kind := TNativeResourceKind.FileDelete;
          FLock.Acquire;
          try
            if Op = 36 then Inc(FRundownNames);
            if Op = 35 then StoreNameLocked(FNames, Signal.FileKey, '', Signal.Timestamp)
            else
              StoreNameLocked(FNames, Signal.FileKey, Signal.Name, Signal.Timestamp);
          finally FLock.Release; end;
        end;
      64, 66:
        begin
          if not AProperties.TryUnsigned('FileObject', Signal.FileObject) or (Signal.FileObject = 0) then Exit;
          Signal.Kind := TNativeResourceKind.FileClose;
          if Op = 64 then
          begin
            Signal.Kind := TNativeResourceKind.FileOpen;
            if not (AProperties.TryText('OpenPath', Signal.Name) or AProperties.TryText('FileName', Signal.Name)) or
              (Signal.Name = '') or (Length(Signal.Name) > 32768) then Exit;
          end;
          FLock.Acquire;
          try
            if Op = 64 then StoreNameLocked(FObjectNames, Signal.FileObject, Signal.Name, Signal.Timestamp)
            else StoreNameLocked(FObjectNames, Signal.FileObject, '', Signal.Timestamp);
          finally FLock.Release; end;
        end;
      69..71:
        begin
          if not AProperties.TryUnsigned('FileKey', Signal.FileKey) or
            not AProperties.TryUnsigned('FileObject', Signal.FileObject) or
            ((Signal.FileKey = 0) and (Signal.FileObject = 0)) then Exit;
          if Op = 69 then
          begin
            if not AProperties.TryUnsigned('InfoClass', Value) or (Value > High(Cardinal)) then Exit;
            // Rename/disposition variants only; size, timestamps and other setters keep names.
            if not (Cardinal(Value) in [10, 13, 40, 56, 64, 65, 66]) then Exit;
          end;
          Signal.Kind := TNativeResourceKind.FileNameInvalidation;
          FLock.Acquire;
          try
            Inc(FMutationEvents);
            if Signal.FileKey <> 0 then StoreNameLocked(FNames, Signal.FileKey, '', Signal.Timestamp);
            if Signal.FileObject <> 0 then StoreNameLocked(FObjectNames, Signal.FileObject, '', Signal.Timestamp, True);
          finally FLock.Release; end;
        end;
      67, 68:
        begin
          Signal.Kind := TNativeResourceKind.FileRead;
          if Op = 68 then Signal.Kind := TNativeResourceKind.FileWrite;
          if not AProperties.TryUnsigned('FileKey', Signal.FileKey) or
            not AProperties.TryUnsigned('FileObject', Signal.FileObject) or
            ((Signal.FileKey = 0) and (Signal.FileObject = 0)) or
            not AProperties.TryUnsigned('IoSize', Signal.Size) or
            not AProperties.TryUnsigned('Offset', Signal.Offset) or
            not AProperties.TryUnsigned('TTID', Value) or (Value = 0) or (Value > High(Cardinal)) then Exit;
          Signal.ThreadId := Cardinal(Value);
          // File I/O can be emitted by a system thread; TTID identifies the issuer.
          Signal.ProcessId := 0;
          Signal.ProcessIdFromPayload := False;
          FLock.Acquire;
          try
            KeyPresent := FNames.TryGetValue(Signal.FileKey, Entry);
            ObjectPresent := FObjectNames.TryGetValue(Signal.FileObject, ObjectEntry);
            KeyFound := KeyPresent and (Entry.Timestamp <= Signal.Timestamp);
            ObjectFound := ObjectPresent and (ObjectEntry.Timestamp <= Signal.Timestamp);
            // A single retained version cannot resolve IO older than newer metadata safely.
            if (KeyPresent and (Entry.Timestamp > Signal.Timestamp)) or
              (ObjectPresent and (ObjectEntry.Timestamp > Signal.Timestamp)) then
            begin
              KeyFound := False;
              ObjectFound := False;
            end;
            if ObjectFound and (ObjectEntry.Name = '') then
            begin
              if ObjectEntry.BlockFallback and KeyFound and (Entry.Timestamp <= ObjectEntry.Timestamp) then KeyFound := False;
              ObjectFound := False;
            end;
            if KeyFound and (Entry.Name = '') then
            begin
              if ObjectFound and (ObjectEntry.Timestamp <= Entry.Timestamp) then ObjectFound := False;
              KeyFound := False;
            end;
            if ObjectFound and (not KeyFound or (ObjectEntry.Timestamp > Entry.Timestamp)) then
            begin
              Signal.Name := ObjectEntry.Name;
              Signal.NameFromCache := True;
              Signal.NameFromObjectCache := True;
              Inc(FObjectHits);
            end
            else if KeyFound then
            begin
              Signal.Name := Entry.Name;
              Signal.NameFromCache := True;
              Inc(FKeyHits);
            end
            else Inc(FMisses);
          finally FLock.Release; end;
        end;
    else Exit;
    end;
  end
  else if IsEqualGUID(AEvent.ProviderId, NativeTraceRegistryGuid) then
  begin
    // KCB lifetime/rundown events do not describe process registry operations.
    if not ((Op >= 10) and (Op <= 21) or (Op = 26) or (Op = 27)) then Exit;
    Signal.Kind := TNativeResourceKind.RegistryOperation;
    if not AProperties.TryText('KeyName', Signal.Name) or
      not AProperties.TryUnsigned('KeyHandle', Signal.FileObject) or
      not AProperties.TryUnsigned('Status', Value) or (Value > High(Cardinal)) then Exit;
    Signal.OperationStatus := Cardinal(Value);
    Signal.HasOperationStatus := True;
  end
  else
  begin
    IsTcp := IsEqualGUID(AEvent.ProviderId, NativeTraceResourceTcpGuid);
    Signal.IPv6 := (Op >= 26) and (Op <= 32);
    if Signal.IPv6 then Dec(Op, 16);
    if IsTcp then
      case Op of
        10: Signal.Kind := TNativeResourceKind.TcpSend;
        11: Signal.Kind := TNativeResourceKind.TcpReceive;
        12: Signal.Kind := TNativeResourceKind.TcpConnect;
        13: Signal.Kind := TNativeResourceKind.TcpDisconnect;
        14: Signal.Kind := TNativeResourceKind.TcpRetransmit;
        15: Signal.Kind := TNativeResourceKind.TcpAccept;
        16: Signal.Kind := TNativeResourceKind.TcpReconnect;
      else Exit;
      end
    else
      case Op of
        10: Signal.Kind := TNativeResourceKind.UdpSend;
        11: Signal.Kind := TNativeResourceKind.UdpReceive;
      else Exit;
      end;
    if not Signal.ProcessIdFromPayload or not AProperties.TryUnsigned('size', Signal.Size) then Exit;
    AddressBytes := 4;
    if Signal.IPv6 then AddressBytes := 16;
    if not ReadEndpoint(AProperties, 'saddr', AddressBytes, Signal.SourceAddress) or
      not ReadEndpoint(AProperties, 'daddr', AddressBytes, Signal.DestinationAddress) or
      not ReadPort(AProperties, 'sport', Signal.SourcePort) or
      not ReadPort(AProperties, 'dport', Signal.DestinationPort) then Exit;
  end;
  ASignal := Signal;
  Result := True;
end;

end.
