// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program ResourceEventTests;

{$APPTYPE CONSOLE}

uses
  Winapi.Windows, System.SysUtils, NativeTrace.Events, NativeTrace.Properties, NativeTrace.ResourceEvents, NativeTrace.KernelIo,
  NativeTrace.Records, NativeTrace.SchemaCache, NativeTrace.Consumer, NativeProcesses.Monitoring.Pipeline,
  NativeProcesses.Processes, NativeProcesses.Snapshots, NativeProcesses.Monitoring.State,
  NativeProcesses.Monitoring.Threads, NativeProcesses.Monitoring.Observations,
  NativeProcesses.Monitoring.EtwResources, NativeProcesses.Monitoring.EtwIo,
  NativeProcesses.Monitoring.Io;

procedure Require(AValue: Boolean; const AMessage: string);
begin
  if not AValue then raise Exception.Create(AMessage);
end;

function Number(const AName: string; AValue: UInt64): TNativeTraceProperty;
begin
  Result := Default(TNativeTraceProperty);
  Result.Name := AName;
  Result.InType := 10;
  SetLength(Result.Data, 8);
  Move(AValue, Result.Data[0], 8);
end;

function Text(const AName, AValue: string): TNativeTraceProperty;
begin
  Result := Default(TNativeTraceProperty);
  Result.Name := AName;
  Result.InType := 1;
  SetLength(Result.Data, Length(AValue) * 2);
  if AValue <> '' then Move(PWideChar(AValue)^, Result.Data[0], Length(AValue) * 2);
end;

function Bytes(const AName: string; const AValue: array of Byte): TNativeTraceProperty;
var
  I: Integer;
begin
  Result := Default(TNativeTraceProperty);
  Result.Name := AName;
  Result.InType := 14;
  SetLength(Result.Data, Length(AValue));
  for I := 0 to High(AValue) do Result.Data[I] := AValue[I];
end;

procedure Run;
var
  Decoder: TNativeTraceResourceDecoder;
  Event: TNativeTraceEvent;
  Props: TNativeTracePropertyResult;
  ReadProps: TNativeTracePropertyResult;
  Signal: TNativeResourceSignal;
  IoSignal: TNativeTraceIoSignal;
begin
  Decoder := TNativeTraceResourceDecoder.Create(1);
  try
    Event := Default(TNativeTraceEvent);
    Event.Descriptor.Version := 2;
    Event.ProviderId := NativeTraceFileIoGuid;
    Event.ProcessId := 4;
    Event.Timestamp := 100;
    Props := Default(TNativeTracePropertyResult);
    Props.Properties := [Number('FileObject', $123456789), Text('FileName', '\Device\volume\test.txt')];
    Require(Decoder.TryParse(Event, Props, Signal), 'File name rejected');
    Event.Descriptor.Opcode := 67;
    Event.Timestamp := 101;
    Props.Properties := [Number('FileKey', $123456789), Number('FileObject', $4321),
      Number('IoSize', 4096), Number('Offset', $100000000), Number('TTID', 777)];
    Require(Decoder.TryParse(Event, Props, Signal), 'Read rejected');
    Require(Signal.NameFromCache and (Signal.Name = '\Device\volume\test.txt'), 'File key correlation');
    Require((Signal.ProcessId = 0) and (Signal.ThreadId = 777), 'System emitter PID used as issuer');
    Require(Signal.Offset = UInt64($100000000), 'Offset truncated');
    ReadProps := Props;
    Event.Descriptor.Opcode := 35;
    Props.Properties := [Number('FileObject', $123456789)];
    Require(Decoder.TryParse(Event, Props, Signal), 'Delete without a name rejected');
    Event.Descriptor.Opcode := 67;
    Props := ReadProps;
    Require(Decoder.TryParse(Event, Props, Signal) and not Signal.NameFromCache, 'Deleted file key retained');
    Decoder.Reset;
    Require(Decoder.TryParse(Event, Props, Signal) and not Signal.NameFromCache, 'Stale cache after loss');
    Require(Decoder.Stats.Misses = 2, 'Missing name counter');
    Event.ProviderId := NativeTraceRegistryGuid;
    Event.Descriptor.Opcode := 14;
    Props.Properties := [Text('KeyName', '\REGISTRY\MACHINE\test'), Number('KeyHandle', $FF00), Number('Status', $C0000022)];
    Require(Decoder.TryParse(Event, Props, Signal) and Signal.HasOperationStatus and
      (Signal.OperationStatus = $C0000022), 'Registry operation status');
    Event.Descriptor.Opcode := 22;
    Require(not TNativeTraceResourceDecoder.IsCandidate(Event), 'KCB event sent to TDH');
    Require(not Decoder.TryParse(Event, Props, Signal), 'KCB event misclassified');
    Event.ProviderId := NativeTraceResourceTcpGuid;
    Event.Descriptor.Opcode := 12;
    Props.Properties := [Number('PID', 42), Number('size', 0), Bytes('saddr', [127, 0, 0, 1]),
      Bytes('daddr', [10, 0, 0, 1]), Bytes('sport', [$12, $34]), Bytes('dport', [0, 80])];
    Require(Decoder.TryParse(Event, Props, Signal), 'TCP connect rejected');
    Require((Signal.Kind = TNativeResourceKind.TcpConnect) and Signal.ProcessIdFromPayload and
      (Signal.SourcePort = $1234) and (Signal.DestinationPort = 80), 'TCP fields/port byte order');
    Event.ProviderId := NativeTraceUdpIpGuid;
    Event.Descriptor.Opcode := 26;
    Props.Properties := [Number('PID', 42), Number('size', 128),
      Bytes('saddr', [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
      Bytes('daddr', [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]),
      Bytes('sport', [0, 53]), Bytes('dport', [$AB, $CD])];
    Require(Decoder.TryParse(Event, Props, Signal) and Signal.IPv6 and
      (Signal.Kind = TNativeResourceKind.UdpSend), 'UDP IPv6 rejected');
    Require(TNativeTraceKernelIo.TryParse(Event, Props, IoSignal) and
      (IoSignal.Kind = TNativeTraceIoKind.UdpSend) and (IoSignal.Size = 128), 'UDP interval metrics decoder');
    Props.Properties[2].Data := nil;
    Require(not Decoder.TryParse(Event, Props, Signal), 'Malformed endpoint accepted');
    Require(Length(Signal.SourceAddress) = 0, 'Partial signal escaped');
    Event.Descriptor.Version := 99;
    Require(not Decoder.TryParse(Event, Props, Signal), 'Unknown event version accepted');
  finally Decoder.Free; end;
end;

procedure CheckAdapter;
var
  Registry: TNativeProcessRegistry;
  Threads: TNativeThreadRegistry;
  Adapter: TNativeProcessEtwResourceAdapter;
  Info: TNativeProcessInfo;
  Thread: TNativeThreadInfo;
  Change: TNativeProcessChange;
  Event: TNativeTraceEvent;
  Props: TNativeTracePropertyResult;
  Observation: TNativeProcessObservation;
begin
  Registry := TNativeProcessRegistry.Create;
  try
    Threads := TNativeThreadRegistry.Create;
    try
      Info := Default(TNativeProcessInfo);
      Info.ProcessId := 42;
      Info.CreateTime := 100;
      Require(Registry.ApplyStart(Info, Change), 'Process fixture');
      Thread := Default(TNativeThreadInfo);
      Thread.Identity.ProcessId := 42;
      Thread.Identity.CreateTime := 100;
      Thread.ThreadId := 77;
      Thread.CreateTime := 101;
      Threads.Reconcile([Thread]);
      Adapter := TNativeProcessEtwResourceAdapter.Create(Registry, Threads, nil);
      try
        Event := Default(TNativeTraceEvent);
        Event.ProviderId := NativeTraceFileIoGuid;
        Event.Descriptor.Version := 2;
        Event.Descriptor.Opcode := 67;
        Event.ProcessId := 4;
        Props := Default(TNativeTracePropertyResult);
        Props.Properties := [Number('FileKey', 500), Number('FileObject', 600),
          Number('IoSize', 4096), Number('Offset', 0), Number('TTID', 77)];
        Require(Adapter.TryDecodeDecoded(Event, Props, Observation), 'Thread-owner attribution rejected');
        Require((Observation.Identity.ProcessId = 42) and (Observation.Identity.CreateTime = 100) and
          (Observation.Attribution = TNativeObservationAttribution.SnapshotThreadId), 'File emitter used as owner');
        Require(Registry.ApplyStop(42, 100, Change), 'Stop fixture');
        Info.CreateTime := 200;
        Require(Registry.ApplyStart(Info, Change), 'New generation fixture');
        Require(not Adapter.TryDecodeDecoded(Event, Props, Observation), 'Old thread generation accepted');
        Event.ProviderId := NativeTraceRegistryGuid;
        Event.Descriptor.Opcode := 14;
        Event.ProcessId := 42;
        Props.Properties := [Text('KeyName', '\REGISTRY\MACHINE\test'), Number('KeyHandle', 10), Number('Status', 0)];
        Require(not Adapter.TryDecodeDecoded(Event, Props, Observation), 'Header PID accepted without opt-in');
      finally Adapter.Free; end;
    finally Threads.Free; end;
  finally Registry.Free; end;
end;

procedure CheckIoCandidates;
var
  Registry: TNativeProcessRegistry;
  Io: TNativeProcessIoAggregator;
  Adapter: TNativeProcessEtwIoAdapter;
  Event: TNativeTraceEvent;
begin
  Registry := TNativeProcessRegistry.Create;
  try
    Io := TNativeProcessIoAggregator.Create;
    try
      Adapter := TNativeProcessEtwIoAdapter.Create(Registry, Io);
      try
        Event := Default(TNativeTraceEvent);
        Event.ProviderId := NativeTraceTcpIpGuid;
        Event.Descriptor.Version := 2;
        Event.Descriptor.Opcode := 12;
        Require(not Adapter.Consume(Event), 'Connect event counted as interval traffic');
        Event.ProviderId := NativeTraceIoUdpGuid;
        Event.Descriptor.Opcode := 17;
        Require(not Adapter.Consume(Event), 'UDP failure counted as interval traffic');
        Event.ProviderId := NativeTraceDiskIoGuid;
        Event.Descriptor.Opcode := 3;
        Require(not Adapter.Consume(Event), 'Disk rundown counted as interval traffic');
        Require(Adapter.DecoderStats.DecodeCalls = 0, 'Irrelevant events reached TDH');
      finally Adapter.Free; end;
    finally Io.Free; end;
  finally Registry.Free; end;
end;

procedure CheckSelectedProperties;
var
  Cache: TNativeTraceSchemaCache;
  Decoder: TNativeTracePropertyDecoder;
  Event: TNativeTraceEvent;
  Schema: TNativeTraceSchema;
  Props: TNativeTracePropertyResult;
  Stats: TNativeTraceDecoderStats;
begin
  Cache := TNativeTraceSchemaCache.Create;
  try
    Event := Default(TNativeTraceEvent);
    Event.ProviderId := NativeTraceResourceTcpGuid;
    Event.Descriptor.Version := 2;
    Event.Descriptor.Opcode := 10;
    Event.HeaderFlags := $0100 or $0040;
    Event.Header.ProviderId := Event.ProviderId;
    Event.Header.Descriptor := Event.Descriptor;
    Event.Header.Flags := Event.HeaderFlags;
    Schema := Default(TNativeTraceSchema);
    SetLength(Schema.Properties, 1);
    Schema.Properties[0].Name := 'connid';
    Schema.Properties[0].InType := 10;
    Cache.Put(Event, Schema);
    Decoder := TNativeTracePropertyDecoder.Create(Cache);
    try
      Props := Decoder.DecodeSelected(Event, ['PID', 'size']);
      Require((Props.Status = ERROR_SUCCESS) and (Length(Props.Properties) = 1), 'Selected schema result');
      Require((Props.Properties[0].Status = ERROR_NOT_SUPPORTED) and
        (Length(Props.Properties[0].Data) = 0), 'Unrequested property was read');
      Props := Decoder.DecodeSelected(Event, []);
      Stats := Decoder.Snapshot;
      Require((Props.Status = ERROR_SUCCESS) and (Stats.DecodeCalls = 2) and
        (Stats.SchemaFailures = 0) and (Stats.PropertyFailures = 0), 'Selection caused native property reads');
      Require(Cache.Snapshot.Hits = 2, 'Selected decoding bypassed metadata cache');
    finally Decoder.Free; end;
  finally Cache.Free; end;
end;

procedure CheckRegistryV2;
var
  Event, Invalid, EmptyName: TNativeTraceEvent;
  Props: TNativeTracePropertyResult;
  Signal: TNativeResourceSignal;
  Decoder: TNativeTraceResourceDecoder;
  Registry: TNativeProcessRegistry;
  Threads: TNativeThreadRegistry;
  Adapter: TNativeProcessEtwResourceAdapter;
  PointerBytes, NameOffset, I: Integer;
  InitialTime, Key: UInt64;
  Status, Index: Cardinal;
  Name: string;
begin
  Decoder := TNativeTraceResourceDecoder.Create;
  try
    for I := 0 to 1 do
    begin
      PointerBytes := 4 + I * 4;
      Event := Default(TNativeTraceEvent);
      Event.ProviderId := NativeTraceRegistryGuid;
      Event.Descriptor.Version := 2;
      Event.Descriptor.Opcode := 11;
      Event.HeaderFlags := $0100 or $0020;
      Key := UInt64($AABBCCDD);
      if PointerBytes = 8 then
      begin
        Event.HeaderFlags := $0100 or $0040;
        Key := UInt64($1122334455667788);
      end;
      Event.ProcessId := 42;
      Name := '\REGISTRY\MACHINE\Gr' + WideChar($00FC) + 'n';
      NameOffset := 16 + PointerBytes;
      SetLength(Event.UserData, NameOffset + (Length(Name) + 1) * 2);
      InitialTime := UInt64($0102030405060708);
      Status := $C0000022;
      Index := $0A0B0C0D;
      Move(InitialTime, Event.UserData[0], 8);
      Move(Status, Event.UserData[8], 4);
      Move(Index, Event.UserData[12], 4);
      Move(Key, Event.UserData[16], PointerBytes);
      Move(PWideChar(Name)^, Event.UserData[NameOffset], Length(Name) * 2);
      Require(TNativeTraceResourceDecoder.TryReadRegistryV2(Event, Props), 'Raw registry v2 rejected');
      Require(Decoder.TryParse(Event, Props, Signal) and (Signal.Name = Name) and
        (Signal.FileObject = Key) and (Signal.OperationStatus = Status), 'Raw registry layout/Unicode mismatch');
      EmptyName := Event;
      EmptyName.UserData := Copy(Event.UserData, 0, NameOffset + 2);
      EmptyName.UserData[NameOffset] := 0;
      EmptyName.UserData[NameOffset + 1] := 0;
      Require(TNativeTraceResourceDecoder.TryReadRegistryV2(EmptyName, Props) and
        Decoder.TryParse(EmptyName, Props, Signal) and (Signal.Name = ''), 'Empty registry name rejected');
      Registry := TNativeProcessRegistry.Create;
      try
        Threads := TNativeThreadRegistry.Create;
        try
          Adapter := TNativeProcessEtwResourceAdapter.Create(Registry, Threads, nil);
          try
            Props := Adapter.DecodeProperties(Event);
            Require((Adapter.RegistryFastPathEvents = 1) and (Adapter.DecoderStats.DecodeCalls = 0),
              'Registry fast path called TDH');
          finally Adapter.Free; end;
        finally Threads.Free; end;
      finally Registry.Free; end;
      Invalid := Event;
      Invalid.UserData := Copy(Event.UserData);
      SetLength(Invalid.UserData, Length(Invalid.UserData) - 1);
      Require(not TNativeTraceResourceDecoder.TryReadRegistryV2(Invalid, Props), 'Odd/truncated UTF-16 accepted');
      Require(Length(Props.Properties) = 0, 'Malformed raw event exposed properties');
      Invalid.UserData := Copy(Event.UserData, 0, 8);
      Require(not TNativeTraceResourceDecoder.TryReadRegistryV2(Invalid, Props), 'Truncated registry prefix accepted');
      Invalid := Event;
      Invalid.UserData := Copy(Event.UserData);
      Invalid.UserData[Length(Invalid.UserData) - 2] := Ord('X');
      Require(not TNativeTraceResourceDecoder.TryReadRegistryV2(Invalid, Props), 'Unterminated name accepted');
      Invalid := Event;
      Invalid.HeaderFlags := $0100 or $0060;
      Require(not TNativeTraceResourceDecoder.TryReadRegistryV2(Invalid, Props), 'Ambiguous pointer width accepted');
      Invalid.HeaderFlags := $0100;
      Require(not TNativeTraceResourceDecoder.TryReadRegistryV2(Invalid, Props), 'Unknown pointer width accepted');
      Invalid := Event;
      Invalid.Descriptor.Version := 3;
      Require(not TNativeTraceResourceDecoder.TryReadRegistryV2(Invalid, Props), 'Unknown registry version accepted');
      Invalid := Event;
      Invalid.Descriptor.Opcode := 22;
      Require(not TNativeTraceResourceDecoder.TryReadRegistryV2(Invalid, Props), 'KCB event entered raw operation path');
    end;
  finally Decoder.Free; end;
end;

procedure CheckNetworkV2;
const
  Opcodes: array[0..17] of Byte = (10, 11, 12, 13, 14, 15, 16,
    26, 27, 28, 29, 30, 31, 32, 10, 11, 26, 27);
var
  Event, Invalid: TNativeTraceEvent;
  Props: TNativeTracePropertyResult;
  Signal: TNativeResourceSignal;
  Decoder: TNativeTraceResourceDecoder;
  Registry: TNativeProcessRegistry;
  Threads: TNativeThreadRegistry;
  Adapter: TNativeProcessEtwResourceAdapter;
  Pid, Size: Cardinal;
  K, I, AddressBytes, Ports: Integer;
begin
  Decoder := TNativeTraceResourceDecoder.Create;
  try
    for K := 0 to High(Opcodes) do
    begin
      Event := Default(TNativeTraceEvent);
      Event.ProviderId := NativeTraceResourceTcpGuid;
      if K >= 14 then Event.ProviderId := NativeTraceUdpIpGuid;
      Event.Descriptor.Version := 2;
      Event.Descriptor.Opcode := Opcodes[K];
      Event.HeaderFlags := $0100 or $0040;
      Event.ProcessId := 9999;
      AddressBytes := 4;
      if Opcodes[K] >= 26 then AddressBytes := 16;
      Ports := 8 + AddressBytes * 2;
      SetLength(Event.UserData, Ports + 4);
      Pid := 42;
      Size := 1024;
      Move(Pid, Event.UserData[0], 4);
      Move(Size, Event.UserData[4], 4);
      for I := 0 to AddressBytes - 1 do
      begin
        Event.UserData[8 + I] := Byte(I + 1);
        Event.UserData[8 + AddressBytes + I] := Byte($80 + I);
      end;
      Event.UserData[Ports] := 1;
      Event.UserData[Ports + 1] := $BB;
      Event.UserData[Ports + 2] := $AB;
      Event.UserData[Ports + 3] := $CD;
      Require(TNativeTraceResourceDecoder.TryReadNetworkV2(Event, Props), 'Raw network prefix rejected');
      Require(Decoder.TryParse(Event, Props, Signal), 'Raw endpoint properties rejected');
      Require((Signal.ProcessId = 42) and Signal.ProcessIdFromPayload and (Signal.Size = 1024), 'Raw network PID/size');
      Require((Signal.SourcePort = $ABCD) and (Signal.DestinationPort = 443) and
        (Length(Signal.SourceAddress) = AddressBytes) and (Signal.SourceAddress[0] = $80) and
        (Signal.DestinationAddress[0] = 1), 'Raw network offsets or byte order');
      if K = 0 then
      begin
        Registry := TNativeProcessRegistry.Create;
        try
          Threads := TNativeThreadRegistry.Create;
          try
            Adapter := TNativeProcessEtwResourceAdapter.Create(Registry, Threads, nil);
            try
              Props := Adapter.DecodeProperties(Event);
              Require((Adapter.NetworkFastPathEvents = 1) and (Adapter.DecoderStats.DecodeCalls = 0), 'Network path called TDH');
            finally Adapter.Free; end;
          finally Threads.Free; end;
        finally Registry.Free; end;
      end;
      Invalid := Event;
      Invalid.UserData := Copy(Event.UserData, 0, Ports + 3);
      Require(not TNativeTraceResourceDecoder.TryReadNetworkV2(Invalid, Props) and
        (Length(Props.Properties) = 0), 'Truncated network prefix accepted');
      Invalid := Event;
      Invalid.Descriptor.Version := 3;
      Require(not TNativeTraceResourceDecoder.TryReadNetworkV2(Invalid, Props), 'Unknown network version accepted');
      Invalid := Event;
      Invalid.HeaderFlags := 0;
      Require(not TNativeTraceResourceDecoder.TryReadNetworkV2(Invalid, Props), 'Nonclassic payload used as classic');
    end;
  finally Decoder.Free; end;
end;

procedure CheckFileNameV2;
var
  Event, Invalid, ReadEvent: TNativeTraceEvent;
  Props, ReadProps: TNativeTracePropertyResult;
  Signal: TNativeResourceSignal;
  Decoder: TNativeTraceResourceDecoder;
  Registry: TNativeProcessRegistry;
  Threads: TNativeThreadRegistry;
  Adapter: TNativeProcessEtwResourceAdapter;
  Width, Op: Integer;
  Key: UInt64;
  Name: string;
begin
  Name := '\Device\volume\' + WideChar($00E4) + '.txt';
  for Width in [4, 8] do
  begin
    Event := Default(TNativeTraceEvent);
    Event.ProviderId := NativeTraceFileIoGuid;
    Event.Descriptor.Version := 2;
    if Width = 4 then Event.HeaderFlags := $0120 else Event.HeaderFlags := $0140;
    Key := $11223344;
    SetLength(Event.UserData, Width + (Length(Name) + 1) * 2);
    Move(Key, Event.UserData[0], Width);
    Move(PWideChar(Name)^, Event.UserData[Width], Length(Name) * 2);
    ReadEvent := Event;
    ReadEvent.Descriptor.Opcode := 67;
    ReadProps := Default(TNativeTracePropertyResult);
    ReadProps.Properties := [Number('FileKey', Key), Number('FileObject', $4321),
      Number('IoSize', 4096), Number('Offset', 0), Number('TTID', 77)];
    Decoder := TNativeTraceResourceDecoder.Create;
    try
      for Op in [0, 32, 36] do
      begin
        Event.Descriptor.Opcode := Op;
        Require(TNativeTraceResourceDecoder.TryReadFileNameV2(Event, Props), 'File name v2 rejected');
        Require(Decoder.TryParse(Event, Props, Signal) and (Signal.Name = Name) and
          (Signal.FileKey = Key), 'File name/key mismatch');
        Require(Decoder.TryParse(ReadEvent, ReadProps, Signal) and Signal.NameFromCache and
          (Signal.Name = Name), 'Raw file name did not populate cache');
      end;
      Invalid := Event;
      Invalid.UserData := Copy(Event.UserData, 0, Width - 1);
      Require(not TNativeTraceResourceDecoder.TryReadFileNameV2(Invalid, Props) and
        (Length(Props.Properties) = 0), 'Truncated file key accepted');
      Invalid.UserData := Copy(Event.UserData, 0, Length(Event.UserData) - 1);
      Require(not TNativeTraceResourceDecoder.TryReadFileNameV2(Invalid, Props), 'Odd file name accepted');
      Invalid.UserData := Copy(Event.UserData, 0, Length(Event.UserData) - 2);
      Require(not TNativeTraceResourceDecoder.TryReadFileNameV2(Invalid, Props), 'Unterminated file name accepted');
      Invalid := Event;
      Invalid.HeaderFlags := $0160;
      Require(not TNativeTraceResourceDecoder.TryReadFileNameV2(Invalid, Props), 'Ambiguous file pointer width accepted');
      Invalid := Event;
      Invalid.Descriptor.Version := 3;
      Require(not TNativeTraceResourceDecoder.TryReadFileNameV2(Invalid, Props), 'Unknown file name version accepted');
      Invalid := Event;
      Invalid.HeaderFlags := Event.HeaderFlags or $0008;
      Require(not TNativeTraceResourceDecoder.TryReadFileNameV2(Invalid, Props), 'WPP file payload accepted');
      Invalid := Event;
      SetLength(Invalid.ExtendedData, 1);
      Invalid.ExtendedData[0].ExtType := 11;
      Require(not TNativeTraceResourceDecoder.TryReadFileNameV2(Invalid, Props), 'TraceLogging file payload accepted');
      Event.Descriptor.Opcode := 35;
      Require(TNativeTraceResourceDecoder.TryReadFileNameV2(Event, Props) and
        Decoder.TryParse(Event, Props, Signal), 'Named delete rejected');
      Require(Decoder.TryParse(ReadEvent, ReadProps, Signal) and not Signal.NameFromCache,
        'Named delete retained cached name');
      Event.Descriptor.Opcode := 32;
      Require(TNativeTraceResourceDecoder.TryReadFileNameV2(Event, Props) and
        Decoder.TryParse(Event, Props, Signal), 'File name restore rejected');
      Event.Descriptor.Opcode := 35;
      Event.UserData := Copy(Event.UserData, 0, Width);
      Require(TNativeTraceResourceDecoder.TryReadFileNameV2(Event, Props) and
        Decoder.TryParse(Event, Props, Signal), 'Key-only delete rejected');
      Require(Decoder.TryParse(ReadEvent, ReadProps, Signal) and not Signal.NameFromCache,
        'Raw delete retained cached name');
      Registry := TNativeProcessRegistry.Create;
      try
        Threads := TNativeThreadRegistry.Create;
        try
          Adapter := TNativeProcessEtwResourceAdapter.Create(Registry, Threads, nil);
          try
            Props := Adapter.DecodeProperties(Event);
            Require((Adapter.FileNameFastPathEvents = 1) and
              (Adapter.DecoderStats.DecodeCalls = 0), 'File delete path called TDH');
          finally Adapter.Free; end;
        finally Threads.Free; end;
      finally Registry.Free; end;
    finally Decoder.Free; end;
  end;
end;

function FileIoFixture(AVersion, AWidth: Integer; AOpcode: Byte): TNativeTraceEvent;
var
  Cursor: Integer;
  Payload: TBytes;
  procedure Put(AValue: UInt64; ASize: Integer);
  begin
    SetLength(Payload, Cursor + ASize);
    Move(AValue, Payload[Cursor], ASize);
    Inc(Cursor, ASize);
  end;
begin
  Result := Default(TNativeTraceEvent);
  Result.ProviderId := NativeTraceFileIoGuid;
  Result.Descriptor.Version := AVersion;
  Result.Descriptor.Opcode := AOpcode;
  if AWidth = 4 then Result.HeaderFlags := $0120 else Result.HeaderFlags := $0140;
  Result.ProcessId := 4;
  Result.ThreadId := 999;
  Cursor := 0;
  Put($FEDCBA9876543210, 8);
  Put($11112222, AWidth);
  if AVersion = 2 then Put(77, AWidth);
  if AWidth = 8 then
  begin
    Put($1234567833334444, AWidth);
    Put($1234567855556666, AWidth);
  end
  else
  begin
    Put($33334444, AWidth);
    Put($55556666, AWidth);
  end;
  if AVersion = 3 then Put(77, 4);
  Put($FFFFFFFF, 4);
  Put($AABBCCDD, 4);
  Result.UserData := Payload;
end;

procedure CheckFileIo;
var
  Event, Invalid, NameEvent: TNativeTraceEvent;
  Props: TNativeTracePropertyResult;
  Signal: TNativeResourceSignal;
  Decoder: TNativeTraceResourceDecoder;
  Registry: TNativeProcessRegistry;
  Threads: TNativeThreadRegistry;
  Adapter: TNativeProcessEtwResourceAdapter;
  Observation: TNativeProcessObservation;
  Info: TNativeProcessInfo;
  Thread: TNativeThreadInfo;
  Change: TNativeProcessChange;
  Version, Width, Op, N: Integer;
  Key, Obj: UInt64;
begin
  for Version in [2, 3] do
    for Width in [4, 8] do
      for Op in [67, 68] do
      begin
        Event := FileIoFixture(Version, Width, Op);
        if Width = 8 then
        begin
          Key := $1234567855556666;
          Obj := $1234567833334444;
        end
        else
        begin
          Key := $55556666;
          Obj := $33334444;
        end;
        Require(TNativeTraceResourceDecoder.IsCandidate(Event), 'File IO candidate rejected');
        Require(TNativeTraceResourceDecoder.TryReadFileIo(Event, Props), 'File IO prefix rejected');
        Decoder := TNativeTraceResourceDecoder.Create;
        try
          Require(Decoder.TryParse(Event, Props, Signal), 'Raw file IO properties rejected');
          Require((Signal.ProcessId = 0) and (Signal.ThreadId = 77) and
            (Signal.FileObject = Obj) and (Signal.FileKey = Key) and
            (Signal.Size = UInt64($FFFFFFFF)) and (Signal.Offset = UInt64($FEDCBA9876543210)),
            'File IO fields, unsigned values or issuer mismatch');
          if Op = 67 then Require(Signal.Kind = TNativeResourceKind.FileRead, 'Read kind mismatch')
          else Require(Signal.Kind = TNativeResourceKind.FileWrite, 'Write kind mismatch');
          for N := 0 to Length(Event.UserData) - 1 do
          begin
            Invalid := Event;
            Invalid.UserData := Copy(Event.UserData, 0, N);
            Require(not TNativeTraceResourceDecoder.TryReadFileIo(Invalid, Props) and
              (Length(Props.Properties) = 0), 'Truncated file IO prefix accepted');
          end;
          Invalid := Event;
          Invalid.HeaderFlags := $0160;
          Require(not TNativeTraceResourceDecoder.TryReadFileIo(Invalid, Props), 'Ambiguous IO width accepted');
          Invalid.HeaderFlags := 0;
          Require(not TNativeTraceResourceDecoder.TryReadFileIo(Invalid, Props), 'Nonclassic IO accepted');
          Invalid := Event;
          Invalid.HeaderFlags := Event.HeaderFlags or $0008;
          Require(not TNativeTraceResourceDecoder.TryReadFileIo(Invalid, Props), 'WPP IO accepted');
          Invalid := Event;
          SetLength(Invalid.ExtendedData, 1);
          Invalid.ExtendedData[0].ExtType := 11;
          Require(not TNativeTraceResourceDecoder.TryReadFileIo(Invalid, Props), 'TraceLogging IO accepted');
          Invalid := Event;
          Invalid.Descriptor.Version := 4;
          Require(not TNativeTraceResourceDecoder.IsCandidate(Invalid) and
            not TNativeTraceResourceDecoder.TryReadFileIo(Invalid, Props), 'Unknown file IO version accepted');
          if Version = 3 then
          begin
            Invalid := Event;
            Invalid.UserData := Copy(Event.UserData);
            SetLength(Invalid.UserData, Length(Invalid.UserData) + 4);
            Require(TNativeTraceResourceDecoder.TryReadFileIo(Invalid, Props), 'File v3 extra trailing DWORD rejected');
          end;
          Registry := TNativeProcessRegistry.Create;
          try
            Threads := TNativeThreadRegistry.Create;
            try
              Info := Default(TNativeProcessInfo);
              Info.ProcessId := 42;
              Info.CreateTime := 100;
              Require(Registry.ApplyStart(Info, Change), 'File IO process fixture');
              Thread := Default(TNativeThreadInfo);
              Thread.Identity.ProcessId := 42;
              Thread.Identity.CreateTime := 100;
              Thread.ThreadId := 77;
              Thread.CreateTime := 101;
              Threads.Reconcile([Thread]);
              Adapter := TNativeProcessEtwResourceAdapter.Create(Registry, Threads, nil);
              try
                NameEvent := Default(TNativeTraceEvent);
                NameEvent.ProviderId := NativeTraceFileIoGuid;
                NameEvent.Descriptor.Version := 2;
                Props := Default(TNativeTracePropertyResult);
                Props.Properties := [Number('FileObject', Key), Text('FileName', '\Device\fixture.txt')];
                Require(not Adapter.TryDecodeDecoded(NameEvent, Props, Observation), 'Name emitted as IO observation');
                Require(Adapter.TryDecode(Event, Observation) and
                  (Observation.Identity.ProcessId = 42) and (Observation.Identity.CreateTime = 100) and
                  (Observation.ThreadId = 77) and (Observation.Description = '\Device\fixture.txt') and
                  Observation.NameFromCache and (Observation.Size = UInt64($FFFFFFFF)) and
                  (Observation.ResourceOffset = UInt64($FEDCBA9876543210)) and
                  (Observation.Attribution = TNativeObservationAttribution.SnapshotThreadId),
                  'Raw IO name/issuer attribution failed');
                Require((Adapter.FileIoFastPathEvents = 1) and (Adapter.DecoderStats.DecodeCalls = 0),
                  'Valid file IO reached TDH');
                Require(Registry.ApplyStop(42, 100, Change), 'File IO generation retire');
                Info.CreateTime := 200;
                Require(Registry.ApplyStart(Info, Change), 'File IO replacement generation');
                Require(not Adapter.TryDecode(Event, Observation), 'Stale issuing thread attributed to reused PID');
                Threads.Reconcile([]);
                Require(not Adapter.TryDecode(Event, Observation), 'Missing issuing thread accepted');
              finally Adapter.Free; end;
            finally Threads.Free; end;
          finally Registry.Free; end;
        finally Decoder.Free; end;
      end;
end;

function FileLifecycleFixture(AVersion, AWidth, AOpcode: Integer; const AName: string): TNativeTraceEvent;
var
  Data: TBytes;
  Cursor, Count: Integer;
  procedure Put(AValue: UInt64; ASize: Integer);
  begin
    SetLength(Data, Cursor + ASize);
    Move(AValue, Data[Cursor], ASize);
    Inc(Cursor, ASize);
  end;
begin
  Result := Default(TNativeTraceEvent);
  Result.ProviderId := NativeTraceFileIoGuid;
  Result.Descriptor.Version := AVersion;
  Result.Descriptor.Opcode := AOpcode;
  if AWidth = 4 then Result.HeaderFlags := $0120 else Result.HeaderFlags := $0140;
  Cursor := 0;
  Put($1111, AWidth);
  if AVersion = 2 then Put(77, AWidth);
  Put($33334444, AWidth);
  if AOpcode = 64 then
  begin
    if AVersion = 3 then Put(77, 4);
    Put(0, 4); Put(0, 4); Put(0, 4);
    Count := (Length(AName) + 1) * 2;
    SetLength(Data, Cursor + Count);
    if AName <> '' then Move(PWideChar(AName)^, Data[Cursor], Count - 2);
  end
  else
  begin
    Put($55556666, AWidth);
    if AVersion = 3 then Put(77, 4);
  end;
  Result.UserData := Data;
end;

procedure CheckFileLifecycle;
var
  Event, Invalid, ReadEvent: TNativeTraceEvent;
  Props, ReadProps: TNativeTracePropertyResult;
  Signal: TNativeResourceSignal;
  Decoder: TNativeTraceResourceDecoder;
  Registry: TNativeProcessRegistry;
  Threads: TNativeThreadRegistry;
  Adapter: TNativeProcessEtwResourceAdapter;
  Version, Width, Op: Integer;
begin
  for Version in [2, 3] do
    for Width in [4, 8] do
      for Op in [64, 66] do
      begin
        Event := FileLifecycleFixture(Version, Width, Op, '\Device\' + WideChar($00E4) + '.txt');
        Require(TNativeTraceResourceDecoder.IsCandidate(Event) and
          TNativeTraceResourceDecoder.TryReadFileLifecycle(Event, Props), 'File lifecycle prefix rejected');
        Decoder := TNativeTraceResourceDecoder.Create;
        try
          Require(Decoder.TryParse(Event, Props, Signal) and (Signal.FileObject = $33334444), 'Lifecycle object mismatch');
          if Op = 64 then Require((Signal.Kind = TNativeResourceKind.FileOpen) and (Signal.Name <> ''), 'Open name missing')
          else Require(Signal.Kind = TNativeResourceKind.FileClose, 'Close kind mismatch');
        finally Decoder.Free; end;
        Invalid := Event;
        Invalid.UserData := Copy(Event.UserData, 0, Length(Event.UserData) - 1);
        Require(not TNativeTraceResourceDecoder.TryReadFileLifecycle(Invalid, Props) and
          (Length(Props.Properties) = 0), 'Truncated lifecycle record accepted');
        Invalid := Event;
        Invalid.HeaderFlags := $0160;
        Require(not TNativeTraceResourceDecoder.TryReadFileLifecycle(Invalid, Props), 'Ambiguous lifecycle width accepted');
        Invalid := Event;
        Invalid.Descriptor.Version := 4;
        Require(not TNativeTraceResourceDecoder.TryReadFileLifecycle(Invalid, Props), 'Unknown lifecycle version accepted');
        if Op = 64 then
        begin
          Invalid := Event;
          Invalid.UserData := Copy(Event.UserData, 0, Length(Event.UserData) - 2);
          Require(not TNativeTraceResourceDecoder.TryReadFileLifecycle(Invalid, Props), 'Unterminated open path accepted');
        end;
        Registry := TNativeProcessRegistry.Create;
        try
          Threads := TNativeThreadRegistry.Create;
          try
            Adapter := TNativeProcessEtwResourceAdapter.Create(Registry, Threads, nil);
            try
              Props := Adapter.DecodeProperties(Event);
              Require((Adapter.FileLifecycleFastPathEvents = 1) and (Adapter.DecoderStats.DecodeCalls = 0),
                'Lifecycle prefix reached TDH');
            finally Adapter.Free; end;
          finally Threads.Free; end;
        finally Registry.Free; end;
      end;

  Decoder := TNativeTraceResourceDecoder.Create(8);
  try
    Event := FileLifecycleFixture(3, 8, 64, '\Device\object.txt');
    Event.TimeStamp := 100;
    Require(TNativeTraceResourceDecoder.TryReadFileLifecycle(Event, Props) and Decoder.TryParse(Event, Props, Signal), 'Open cache setup');
    ReadEvent := Event;
    ReadEvent.Descriptor.Opcode := 67;
    ReadEvent.TimeStamp := 101;
    ReadProps := Default(TNativeTracePropertyResult);
    ReadProps.Properties := [Number('FileKey', $55556666), Number('FileObject', $33334444),
      Number('IoSize', 4096), Number('Offset', 0), Number('TTID', 77)];
    Require(Decoder.TryParse(ReadEvent, ReadProps, Signal) and Signal.NameFromObjectCache and
      (Signal.Name = '\Device\object.txt'), 'Open-to-read object correlation failed');
    ReadProps.Properties[0] := Number('FileKey', 0);
    Require(Decoder.TryParse(ReadEvent, ReadProps, Signal) and Signal.NameFromObjectCache, 'Object name lost when key is unavailable');
    ReadProps.Properties[0] := Number('FileKey', $55556666);
    Event.Descriptor.Version := 2;
    Event.Descriptor.Opcode := 32;
    Props.Properties := [Number('FileObject', $33334444), Text('FileName', '\Device\wrong-domain.txt')];
    Require(Decoder.TryParse(Event, Props, Signal), 'Key-domain setup');
    Require(Decoder.TryParse(ReadEvent, ReadProps, Signal) and (Signal.Name = '\Device\object.txt'), 'File key/object namespaces aliased');
    Props.Properties[0] := Number('FileObject', $55556666);
    Props.Properties[1] := Text('FileName', '\Device\new-key.txt');
    Event.TimeStamp := 102;
    Require(Decoder.TryParse(Event, Props, Signal), 'New key-name setup');
    ReadEvent.TimeStamp := 103;
    Require(Decoder.TryParse(ReadEvent, ReadProps, Signal) and not Signal.NameFromObjectCache and
      (Signal.Name = '\Device\new-key.txt'), 'Newer key name did not supersede object hint');
    Event := FileLifecycleFixture(3, 8, 66, '');
    Event.TimeStamp := 104;
    Require(TNativeTraceResourceDecoder.TryReadFileLifecycle(Event, Props) and Decoder.TryParse(Event, Props, Signal), 'Close cache invalidation');
    Require(Decoder.Stats.ObjectEntries = 0, 'Closed object retained');
    ReadEvent.TimeStamp := 105;
    Require(Decoder.TryParse(ReadEvent, ReadProps, Signal) and Signal.NameFromCache, 'Closing one object removed shared key name');
    Event := FileLifecycleFixture(3, 8, 64, '\Device\reused.txt');
    Event.TimeStamp := 200;
    Require(TNativeTraceResourceDecoder.TryReadFileLifecycle(Event, Props) and Decoder.TryParse(Event, Props, Signal), 'Object reuse setup');
    Event := FileLifecycleFixture(3, 8, 66, '');
    Event.TimeStamp := 150;
    Require(TNativeTraceResourceDecoder.TryReadFileLifecycle(Event, Props) and Decoder.TryParse(Event, Props, Signal), 'Old close setup');
    ReadEvent.TimeStamp := 201;
    Require(Decoder.TryParse(ReadEvent, ReadProps, Signal) and Signal.NameFromObjectCache and
      (Signal.Name = '\Device\reused.txt'), 'Old close invalidated reused object');
    Decoder.Reset;
    Require(Decoder.TryParse(ReadEvent, ReadProps, Signal) and not Signal.NameFromCache and
      (Decoder.Stats.ObjectEntries = 0), 'Loss reset retained object hints');
  finally Decoder.Free; end;
  Decoder := TNativeTraceResourceDecoder.Create(1);
  try
    Event := FileLifecycleFixture(3, 8, 64, '\Device\bounded.txt');
    Require(TNativeTraceResourceDecoder.TryReadFileLifecycle(Event, Props) and
      Decoder.TryParse(Event, Props, Signal), 'Bounded object setup');
    Require(Decoder.Stats.ObjectEntries = 1, 'Object cache entry missing');
    Event.Descriptor.Version := 2;
    Event.Descriptor.Opcode := 32;
    Props.Properties := [Number('FileObject', 777), Text('FileName', '\Device\key.txt')];
    Require(Decoder.TryParse(Event, Props, Signal), 'Bounded key setup');
    Require((Decoder.Stats.ObjectEntries = 0) and (Decoder.Stats.Entries = 1) and
      (Decoder.Stats.Resets = 1), 'Key/object cache exceeded combined bound');
  finally Decoder.Free; end;
end;

function FileMutationFixture(AVersion, AWidth, AOpcode: Integer; AClass: Cardinal): TNativeTraceEvent;
var
  Data: TBytes;
  Cursor: Integer;
  procedure Put(AValue: UInt64; ASize: Integer);
  begin
    SetLength(Data, Cursor + ASize);
    Move(AValue, Data[Cursor], ASize);
    Inc(Cursor, ASize);
  end;
begin
  Result := Default(TNativeTraceEvent);
  Result.ProviderId := NativeTraceFileIoGuid;
  Result.Descriptor.Version := AVersion;
  Result.Descriptor.Opcode := AOpcode;
  if AWidth = 4 then Result.HeaderFlags := $0120 else Result.HeaderFlags := $0140;
  Cursor := 0;
  Put($1111, AWidth);
  if AVersion = 2 then Put(77, AWidth);
  Put($33334444, AWidth);
  Put($55556666, AWidth);
  Put($DEADBEEF, AWidth);
  if AVersion = 3 then Put(77, 4);
  Put(AClass, 4);
  Result.UserData := Data;
end;

procedure CheckFileMutations;
var
  Event, Invalid, ReadEvent: TNativeTraceEvent;
  Props, ReadProps: TNativeTracePropertyResult;
  Signal: TNativeResourceSignal;
  Decoder: TNativeTraceResourceDecoder;
  Registry: TNativeProcessRegistry;
  Threads: TNativeThreadRegistry;
  Adapter: TNativeProcessEtwResourceAdapter;
  Version, Width, Op, N: Integer;
  NumberValue: UInt64;

  procedure Parse(AOp: Byte; ATime: Int64; const AFields: TArray<TNativeTraceProperty>);
  begin
    Event := Default(TNativeTraceEvent);
    Event.ProviderId := NativeTraceFileIoGuid;
    Event.Descriptor.Version := 2;
    Event.Descriptor.Opcode := AOp;
    Event.TimeStamp := ATime;
    Props := Default(TNativeTracePropertyResult);
    Props.Properties := AFields;
    Require(Decoder.TryParse(Event, Props, Signal), 'Mutation sequence metadata rejected');
  end;

  procedure ReadName(ATime: Int64; AObject: UInt64; const AExpected: string);
  begin
    ReadEvent.TimeStamp := ATime;
    ReadProps.Properties[1] := Number('FileObject', AObject);
    Require(Decoder.TryParse(ReadEvent, ReadProps, Signal) and (Signal.Name = AExpected) and
      (Signal.NameFromCache = (AExpected <> '')), 'Mutation sequence resolved stale or missing name');
  end;
begin
  for Version in [2, 3] do
    for Width in [4, 8] do
      for Op in [69, 70, 71] do
      begin
        Event := FileMutationFixture(Version, Width, Op, 10);
        Require(TNativeTraceResourceDecoder.IsCandidate(Event) and
          TNativeTraceResourceDecoder.TryReadFileMutation(Event, Props), 'Mutation prefix rejected');
        Require(Props.TryUnsigned('InfoClass', NumberValue) and (NumberValue = 10), 'Mutation info class offset');
        Decoder := TNativeTraceResourceDecoder.Create;
        try
          Require(Decoder.TryParse(Event, Props, Signal) and
            (Signal.Kind = TNativeResourceKind.FileNameInvalidation) and
            (Signal.FileObject = $33334444) and (Signal.FileKey = $55556666), 'Mutation identity mismatch');
          Require((Decoder.Stats.MutationEvents = 1) and (Decoder.Stats.InvalidatedEntries = 2), 'Mutation barriers missing');
        finally Decoder.Free; end;
        for N := 0 to Length(Event.UserData) - 1 do
        begin
          Invalid := Event;
          Invalid.UserData := Copy(Event.UserData, 0, N);
          Require(not TNativeTraceResourceDecoder.TryReadFileMutation(Invalid, Props) and
            (Length(Props.Properties) = 0), 'Truncated mutation prefix accepted');
        end;
        Invalid := Event;
        Invalid.HeaderFlags := $0160;
        Require(not TNativeTraceResourceDecoder.TryReadFileMutation(Invalid, Props), 'Ambiguous mutation width accepted');
        Invalid := Event;
        Invalid.HeaderFlags := Event.HeaderFlags or $0008;
        Require(not TNativeTraceResourceDecoder.TryReadFileMutation(Invalid, Props), 'WPP mutation accepted');
        Invalid := Event;
        SetLength(Invalid.ExtendedData, 1);
        Invalid.ExtendedData[0].ExtType := 11;
        Require(not TNativeTraceResourceDecoder.TryReadFileMutation(Invalid, Props), 'TraceLogging mutation accepted');
        Invalid := Event;
        Invalid.Descriptor.Version := 4;
        Require(not TNativeTraceResourceDecoder.TryReadFileMutation(Invalid, Props), 'Unknown mutation version accepted');
        Registry := TNativeProcessRegistry.Create;
        try
          Threads := TNativeThreadRegistry.Create;
          try
            Adapter := TNativeProcessEtwResourceAdapter.Create(Registry, Threads, nil);
            try
              Props := Adapter.DecodeProperties(Event);
              Require((Adapter.FileMutationFastPathEvents = 1) and (Adapter.DecoderStats.DecodeCalls = 0), 'Mutation reached TDH');
            finally Adapter.Free; end;
          finally Threads.Free; end;
        finally Registry.Free; end;
      end;

  Decoder := TNativeTraceResourceDecoder.Create(8);
  try
    ReadEvent := Default(TNativeTraceEvent);
    ReadEvent.ProviderId := NativeTraceFileIoGuid;
    ReadEvent.Descriptor.Version := 2;
    ReadEvent.Descriptor.Opcode := 67;
    ReadProps := Default(TNativeTracePropertyResult);
    ReadProps.Properties := [Number('FileKey', 500), Number('FileObject', 100),
      Number('IoSize', 4096), Number('Offset', 0), Number('TTID', 77)];
    Parse(32, 90, [Number('FileObject', 500), Text('FileName', 'old.txt')]);
    Parse(64, 91, [Number('FileObject', 100), Text('OpenPath', 'old.txt')]);
    Parse(64, 92, [Number('FileObject', 200), Text('OpenPath', 'old.txt')]);
    ReadName(100, 100, 'old.txt');
    Event.Descriptor.Opcode := 69;
    Props.Properties := [Number('FileObject', 100), Number('FileKey', 500), Number('InfoClass', 20)];
    Require(not Decoder.TryParse(Event, Props, Signal), 'Unrelated setter treated as rename');
    ReadName(100, 100, 'old.txt');
    Parse(71, 110, [Number('FileObject', 100), Number('FileKey', 500)]);
    ReadName(111, 100, '');
    ReadName(111, 200, '');
    Parse(36, 109, [Number('FileObject', 500), Text('FileName', 'old-rundown.txt')]);
    Parse(64, 109, [Number('FileObject', 100), Text('OpenPath', 'old-open.txt')]);
    ReadName(111, 100, '');
    Require((Decoder.Stats.RundownNames = 1) and (Decoder.Stats.IgnoredOlderUpdates >= 2), 'Old rundown/open update not rejected');
    Parse(32, 112, [Number('FileObject', 500), Text('FileName', 'new.txt')]);
    ReadName(113, 100, 'new.txt');
    ReadName(113, 200, 'new.txt');
    Parse(71, 120, [Number('FileObject', 100), Number('FileKey', 0)]);
    Parse(66, 121, [Number('FileObject', 100)]);
    ReadName(122, 100, '');
    Parse(32, 123, [Number('FileObject', 500), Text('FileName', 'newer.txt')]);
    ReadName(124, 100, 'newer.txt');
    Parse(35, 130, [Number('FileObject', 500)]);
    Parse(32, 129, [Number('FileObject', 500), Text('FileName', 'late-old.txt')]);
    ReadName(131, 200, '');
    Parse(36, 132, [Number('FileObject', 500), Text('FileName', 'rundown.txt')]);
    ReadName(131, 200, '');
    ReadName(133, 200, 'rundown.txt');
    Require((Decoder.Stats.Entries + Decoder.Stats.ObjectEntries + Decoder.Stats.InvalidatedEntries) <= 8,
      'Invalidation barriers exceeded cache bound');
    Decoder.Reset;
    Require(Decoder.Stats.InvalidatedEntries = 0, 'Loss reset retained invalidation barriers');
    ReadName(134, 200, '');
    for N in [10, 13, 40, 56, 64, 65, 66] do
      Parse(69, 140 + N, [Number('FileObject', 100), Number('FileKey', 500), Number('InfoClass', N)]);
  finally Decoder.Free; end;
end;

procedure CheckCaptureFilter;
var
  Consumer: TNativeTraceConsumer;
  EventRecord: TTraceEventRecord;
  Stats: TNativeTraceConsumerStats;
  Payload: Byte;
begin
  Consumer := TNativeTraceConsumer.Create('HeaderFilterFixture', 8);
  try
    Consumer.HeaderFilter := function(const AHeader: TTraceEventHeader): Boolean
      begin Result := AHeader.Descriptor.Id = 42; end;
    EventRecord := Default(TTraceEventRecord);
    EventRecord.UserDataLength := 1;
    // Rejected headers must not touch payloads or count as queue loss.
    Consumer.CaptureRecord(@EventRecord);
    Stats := Consumer.Snapshot;
    Require((Stats.FilteredEvents = 1) and (Stats.InvalidEvents = 0) and
      (Stats.Queue.Accepted = 0) and (Stats.Queue.Dropped = 0), 'Filter did not precede payload copy');
    EventRecord.EventHeader.Descriptor.Id := 42;
    Consumer.CaptureRecord(@EventRecord);
    Require(Consumer.Snapshot.InvalidEvents = 1, 'Accepted invalid payload was not validated');
    Payload := 7;
    EventRecord.UserData := @Payload;
    Consumer.CaptureRecord(@EventRecord);
    Stats := Consumer.Snapshot;
    Require((Stats.Queue.Accepted = 1) and (Stats.Queue.Pending = 1), 'Accepted header was not queued');
    Consumer.HeaderFilter := function(const AHeader: TTraceEventHeader): Boolean
      begin
        Result := False;
        raise Exception.Create('Filter fixture exception');
      end;
    Consumer.CaptureRecord(@EventRecord);
    Stats := Consumer.Snapshot;
    Require((Stats.HandlerFailures = 1) and (Stats.InvalidEvents = 1) and
      (Stats.FilteredEvents = 1), 'Filter exception miscounted');
    Consumer.HeaderFilter := nil;
    Consumer.CaptureRecord(@EventRecord);
    Require(Consumer.Snapshot.Queue.Accepted = 2, 'Unfiltered default changed');
    EventRecord.EventHeader.ProviderId := NativeTraceRegistryGuid;
    EventRecord.EventHeader.Descriptor.Version := 2;
    EventRecord.EventHeader.Descriptor.Opcode := 11;
    Require(TNativeProcessTracePipeline.IsResourceTraceCandidate(EventRecord.EventHeader), 'Registry capture rejected');
    EventRecord.EventHeader.Descriptor.Opcode := 22;
    Require(not TNativeProcessTracePipeline.IsResourceTraceCandidate(EventRecord.EventHeader), 'Unsupported capture accepted');
    EventRecord.EventHeader.ProviderId := NativeTraceFileIoGuid;
    EventRecord.EventHeader.Descriptor.Opcode := 67;
    Require(TNativeProcessTracePipeline.IsResourceTraceCandidate(EventRecord.EventHeader), 'File read capture rejected');
    EventRecord.EventHeader.Descriptor.Version := 3;
    Require(TNativeProcessTracePipeline.IsResourceTraceCandidate(EventRecord.EventHeader), 'File v3 read capture rejected');
    EventRecord.EventHeader.Descriptor.Opcode := 64;
    Require(TNativeProcessTracePipeline.IsResourceTraceCandidate(EventRecord.EventHeader), 'File v3 open capture rejected');
    EventRecord.EventHeader.Descriptor.Opcode := 66;
    Require(TNativeProcessTracePipeline.IsResourceTraceCandidate(EventRecord.EventHeader), 'File v3 close capture rejected');
    EventRecord.EventHeader.Descriptor.Opcode := 71;
    Require(TNativeProcessTracePipeline.IsResourceTraceCandidate(EventRecord.EventHeader), 'File v3 rename capture rejected');
    EventRecord.EventHeader.Descriptor.Opcode := 32;
    Require(not TNativeProcessTracePipeline.IsResourceTraceCandidate(EventRecord.EventHeader), 'Unknown file-name v3 captured');
    EventRecord.EventHeader.Descriptor.Version := 4;
    EventRecord.EventHeader.Descriptor.Opcode := 67;
    Require(not TNativeProcessTracePipeline.IsResourceTraceCandidate(EventRecord.EventHeader), 'Unknown file IO version captured');
  finally Consumer.Free; end;
end;

begin
  try
    Run;
    CheckAdapter;
    CheckIoCandidates;
    CheckSelectedProperties;
    CheckRegistryV2;
    CheckNetworkV2;
    CheckFileNameV2;
    CheckFileIo;
    CheckFileLifecycle;
    CheckFileMutations;
    CheckCaptureFilter;
    Writeln('PASS: file IO/lifecycle/mutation v2/v3, alias invalidation, late-name barriers, rundown and issuer generations');
  except
    on E: Exception do begin Writeln(ErrOutput, 'FAIL: ', E.Message); ExitCode := 1; end;
  end;
end.
