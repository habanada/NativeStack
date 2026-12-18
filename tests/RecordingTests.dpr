// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program RecordingTests;

{$APPTYPE CONSOLE}
{$B-}

uses
  System.SysUtils, System.Classes, NativeTrace.Archive, NativeTrace.Events, NativeTrace.Properties,
  NativeProcesses.Processes, NativeProcesses.Monitoring.TraceArchive,
  NativeProcesses.Monitoring.Observations, NativeProcesses.Monitoring.Dns;

type
  TFailingWriteStream = class(TMemoryStream)
  public
    FailWrites: Boolean;
    function Write(const Buffer; Count: Longint): Longint; overload; override;
    function Write(const Buffer; Count: NativeInt): NativeInt; overload; override;
  end;

function TFailingWriteStream.Write(const Buffer; Count: Longint): Longint;
begin if FailWrites then raise EWriteError.Create('Injected write failure'); Result := inherited Write(Buffer, Count); end;
function TFailingWriteStream.Write(const Buffer; Count: NativeInt): NativeInt;
begin if FailWrites then raise EWriteError.Create('Injected write failure'); Result := inherited Write(Buffer, Count); end;
procedure Check(AValue: Boolean; const AMessage: string);
begin if not AValue then raise Exception.Create(AMessage); end;
function SameBytes(const A, B: TBytes): Boolean;
begin Result := (Length(A) = Length(B)) and ((Length(A) = 0) or CompareMem(@A[0], @B[0], Length(A))); end;

function RawItem: TNativeRecordedItem;
begin
  Result := Default(TNativeRecordedItem); Result.Kind := NativeArchiveTraceRecord; Result.Timestamp := 12345;
  Result.Event.Header.Size := 80; Result.Event.Header.HeaderType := 7; Result.Event.Header.Flags := $42;
  Result.Event.Header.EventProperty := 9; Result.Event.Header.ProcessId := 111; Result.Event.Header.ThreadId := 222;
  Result.Event.Header.TimeStamp := -123; Result.Event.Header.ProviderId := StringToGUID('{01020304-0506-0708-090A-0B0C0D0E0F10}');
  Result.Event.Header.ActivityId := Result.Event.Header.ProviderId; Result.Event.Header.ProcessorTime := High(UInt64);
  Result.Event.Header.Descriptor.Id := 99; Result.Event.Header.Descriptor.Version := 4;
  Result.Event.Header.Descriptor.Channel := 2; Result.Event.Header.Descriptor.Level := 5;
  Result.Event.Header.Descriptor.Opcode := 11; Result.Event.Header.Descriptor.Task := 333; Result.Event.Header.Descriptor.Keyword := High(UInt64);
  Result.Event.BufferContext.ProcessorIndex := 12; Result.Event.BufferContext.LoggerId := 13;
  Result.Event.ProviderId := StringToGUID('{FFEEDDCC-BBAA-9988-7766-554433221100}');
  Result.Event.ActivityId := Result.Event.Header.ActivityId; Result.Event.Descriptor := Result.Event.Header.Descriptor;
  Result.Event.Descriptor.Id := 3008; Result.Event.ProcessId := 42; Result.Event.ThreadId := 84;
  Result.Event.TimeStamp := 12345; Result.Event.HeaderFlags := 32; Result.Event.ProcessorIndex := 6;
  Result.Event.UserData := TBytes.Create(0,1,2,255); SetLength(Result.Event.ExtendedData, 1);
  Result.Event.ExtendedData[0].Reserved1 := 1; Result.Event.ExtendedData[0].ExtType := 13;
  Result.Event.ExtendedData[0].Linkage := 3; Result.Event.ExtendedData[0].Data := TBytes.Create(8,7,6,5);
  Result.HasProperties := True; Result.Properties.Status := 15005; Result.Properties.ProviderName := 'provider-' + #$00C4;
  Result.Properties.EventName := 'event-' + #$4E2D; SetLength(Result.Properties.Properties, 1);
  Result.Properties.Properties[0].Name := 'QueryOptions'; Result.Properties.Properties[0].Status := 5;
  Result.Properties.Properties[0].InType := 10; Result.Properties.Properties[0].OutType := 21;
  Result.Properties.Properties[0].Data := TBytes.Create(255,255,255,255,255,255,255,255);
end;

function ObservationItem: TNativeRecordedItem;
begin
  Result := Default(TNativeRecordedItem); Result.Kind := NativeArchiveObservation; Result.Timestamp := 8888;
  Result.Observation.Identity.ProcessId := 42; Result.Observation.Identity.CreateTime := 1234567;
  Result.Observation.Kind := TNativeObservationKind.VirtualAlloc; Result.Observation.Attribution := TNativeObservationAttribution.SnapshotThreadId;
  Result.Observation.Timestamp := 8888; Result.Observation.ThreadId := 84;
  Result.Observation.EmitterProcessStartKey := High(UInt64); Result.Observation.HasEmitterProcessStartKey := True;
  Result.Observation.Address := UInt64($FEDCBA9876543210); Result.Observation.Size := UInt64(1) shl 50;
  Result.Observation.Description := 'text' + #0 + #$D800 + #$00C4 + #$4E2D;
  Result.Observation.ResourceOpcode := 11; Result.Observation.ResourceStatus := $C0000022; Result.Observation.HasResourceStatus := True;
  Result.Observation.ResourceOffset := High(UInt64); Result.Observation.NameFromCache := True; Result.Observation.NameFromObjectCache := True;
  Result.Observation.IsUdp := True; Result.Observation.IPv6 := True;
  Result.Observation.SourceAddress := TBytes.Create(127,0,0,1); SetLength(Result.Observation.DestinationAddress, 16);
  Result.Observation.DestinationAddress[15] := 1; Result.Observation.SourcePort := 12345; Result.Observation.DestinationPort := 443;
  Result.Observation.MemoryFlags := $80000001; Result.Observation.HasMemoryFlags := True; Result.Observation.SampleCount := 9;
  Result.Observation.SampleFlags := 17; Result.Observation.SamplePriority := 31; Result.Observation.ProcessorIndex := 63;
  Result.Observation.InitialTime := -9000; Result.Observation.FileKey := UInt64($8877665544332211);
end;

procedure CheckObservation(const A, B: TNativeProcessObservation);
begin
  Check((A.Identity.ProcessId = B.Identity.ProcessId) and (A.Identity.CreateTime = B.Identity.CreateTime) and
    (A.Kind = B.Kind) and (A.Attribution = B.Attribution) and (A.Timestamp = B.Timestamp) and
    (A.ThreadId = B.ThreadId) and (A.EmitterProcessStartKey = B.EmitterProcessStartKey) and
    (A.HasEmitterProcessStartKey = B.HasEmitterProcessStartKey) and (A.Address = B.Address) and (A.Size = B.Size) and
    (A.Description = B.Description) and (A.ResourceOpcode = B.ResourceOpcode) and (A.ResourceStatus = B.ResourceStatus) and
    (A.HasResourceStatus = B.HasResourceStatus) and (A.ResourceOffset = B.ResourceOffset) and
    (A.NameFromCache = B.NameFromCache) and (A.NameFromObjectCache = B.NameFromObjectCache) and
    (A.IsUdp = B.IsUdp) and (A.IPv6 = B.IPv6) and SameBytes(A.SourceAddress, B.SourceAddress) and
    SameBytes(A.DestinationAddress, B.DestinationAddress) and (A.SourcePort = B.SourcePort) and
    (A.DestinationPort = B.DestinationPort) and (A.MemoryFlags = B.MemoryFlags) and
    (A.HasMemoryFlags = B.HasMemoryFlags) and (A.SampleCount = B.SampleCount) and (A.SampleFlags = B.SampleFlags) and
    (A.SamplePriority = B.SamplePriority) and (A.ProcessorIndex = B.ProcessorIndex) and
    (A.InitialTime = B.InitialTime) and (A.FileKey = B.FileKey), 'Observation field fidelity');
end;

procedure TestGolden;
const Expected =
  '4E53545245433031010030000008000000000000000000000403020106050807090A0B0C0D0E0F103D21D06F00000000' +
  '4E46523104010000010000000000000000000000000000000800000036B33C8C0000000000000000' +
  '4E465231000000000200000000000000000000000000000010000000B724572501000000000000000800000000000000';
var Stream: TBytesStream; Writer: TNativeArchiveWriter; Header: TNativeArchiveHeader; Hex: string; I: Integer;
begin
  Header := TNativeArchiveHeader.Default;
  Header.RecordingId := StringToGUID('{01020304-0506-0708-090A-0B0C0D0E0F10}');
  Stream := TBytesStream.Create(nil);
  try
    Writer := TNativeArchiveWriter.Create(Stream, Header, TNativeArchiveLimits.Default);
    try Writer.Append(NativeArchiveCaptureLoss, 0, TBytes.Create(0,0,0,0,0,0,0,0)); Writer.Finish;
    finally Writer.Free; end;
    Hex := ''; for I := 0 to Integer(Stream.Size) - 1 do Hex := Hex + IntToHex(Stream.Bytes[I], 2);
    Check(Hex = Expected, 'Independent Python/zlib golden archive bytes');
  finally Stream.Free; end;
end;

procedure TestCodecs;
var Item, Decoded: TNativeRecordedItem; Frame: TNativeArchiveFrame; Bytes: TBytes;
begin
  Item := RawItem; Frame := Default(TNativeArchiveFrame); Frame.Kind := Item.Kind; Frame.Timestamp := Item.Timestamp;
  Frame.Payload := TNativeMonitoringArchive.Encode(Item); Decoded := TNativeMonitoringArchive.Decode(Frame);
  Check((Decoded.Event.Header.ProcessId = 111) and (Decoded.Event.ProcessId = 42) and
    (Decoded.Event.Header.TimeStamp = -123) and (Decoded.Event.Header.ProcessorTime = High(UInt64)) and
    (Decoded.Event.Descriptor.Id = 3008) and (Decoded.Event.Header.Descriptor.Id = 99) and
    (Decoded.Event.Header.ProviderId.D1 <> Decoded.Event.ProviderId.D1) and
    (Decoded.Event.ExtendedData[0].Linkage = 3) and SameBytes(Decoded.Event.UserData, Item.Event.UserData) and
    Decoded.HasProperties and (Decoded.Properties.Status = 15005) and (Decoded.Properties.Properties[0].Status = 5), 'Raw/header/property fidelity');
  Check(SameBytes(Frame.Payload, TNativeMonitoringArchive.Encode(Decoded)), 'Canonical raw re-encoding');
  Item := ObservationItem; Frame.Kind := Item.Kind; Frame.Payload := TNativeMonitoringArchive.Encode(Item);
  Decoded := TNativeMonitoringArchive.Decode(Frame); CheckObservation(Item.Observation, Decoded.Observation);
  Item := Default(TNativeRecordedItem); Item.Kind := NativeArchiveDns;
  Item.Dns.Kind := TNativeDnsObservationKind.Completed; Item.Dns.Sequence := High(UInt64);
  Item.Dns.Identity.ProcessId := 42; Item.Dns.Identity.CreateTime := 111; Item.Dns.SnapshotIdentityAvailable := True;
  Item.Dns.EmitterProcessId := 42; Item.Dns.ThreadId := 7; Item.Dns.Timestamp := 222;
  Item.Dns.ActivityId := StringToGUID('{11223344-5566-7788-9900-AABBCCDDEEFF}'); Item.Dns.QueryName := 'unicode-' + #$00C4;
  Item.Dns.QueryType := 28; Item.Dns.QueryOptions := High(UInt64); Item.Dns.HasStatus := True; Item.Dns.QueryStatus := 9003;
  Item.Dns.RawResults := 'raw;'; Item.Dns.AddressesTruncated := True; SetLength(Item.Dns.Addresses, 1);
  Item.Dns.Addresses[0] := TBytes.Create(192,0,2,1); Frame.Kind := Item.Kind; Frame.Payload := TNativeMonitoringArchive.Encode(Item);
  Decoded := TNativeMonitoringArchive.Decode(Frame);
  Check((Decoded.Dns.Sequence = High(UInt64)) and (Decoded.Dns.QueryOptions = High(UInt64)) and
    (Decoded.Dns.QueryName = Item.Dns.QueryName) and (Decoded.Dns.QueryStatus = 9003) and
    Decoded.Dns.AddressesTruncated and SameBytes(Decoded.Dns.Addresses[0], Item.Dns.Addresses[0]) and
    SameBytes(Frame.Payload, TNativeMonitoringArchive.Encode(Decoded)), 'DNS fidelity');
  Item := Default(TNativeRecordedItem); Item.Kind := NativeArchiveProcesses; SetLength(Item.Processes, 1);
  Item.Processes[0].ProcessId := 42; Item.Processes[0].ParentProcessId := 4;
  Item.Processes[0].CreateTime := High(Int64); Item.Processes[0].ImageName := 'process-' + #$00C4;
  Item.Processes[0].ThreadCount := High(Cardinal); Item.Processes[0].HandleCount := 123; Item.Processes[0].SessionId := 17;
  Frame.Kind := Item.Kind; Frame.Payload := TNativeMonitoringArchive.Encode(Item); Decoded := TNativeMonitoringArchive.Decode(Frame);
  Check((Decoded.Processes[0].CreateTime = High(Int64)) and (Decoded.Processes[0].ThreadCount = High(Cardinal)) and
    SameBytes(Frame.Payload, TNativeMonitoringArchive.Encode(Decoded)), 'Process context fidelity');
  Item := Default(TNativeRecordedItem); Item.Kind := NativeArchiveHealth;
  Item.Health.SessionGeneration := High(UInt64); Item.Health.ConsumerGeneration := 9;
  Item.Health.QueueDropped := 8; Item.Health.ObservationDropped := 7; Item.Health.InvalidEvents := 6;
  Item.Health.HandlerFailures := 5; Item.Health.EventsLost := 4; Item.Health.RealTimeBuffersLost := 3;
  Item.Health.LogBuffersLost := 2; Item.Health.ProcessTraceError := High(Cardinal);
  Frame.Kind := Item.Kind; Frame.Payload := TNativeMonitoringArchive.Encode(Item); Decoded := TNativeMonitoringArchive.Decode(Frame);
  Check((Decoded.Health.SessionGeneration = High(UInt64)) and (Decoded.Health.ProcessTraceError = High(Cardinal)) and
    SameBytes(Frame.Payload, TNativeMonitoringArchive.Encode(Decoded)), 'Loss/generation fidelity');
  Bytes := TBytes.Create(49,50,51,52,53,54,55,56,57);
  Check(NativeArchiveCrc32(Bytes) = $CBF43926, 'IEEE CRC32 vector');
end;

procedure RepairHeaderCrc(var ABytes: TBytes);
var Header: TBytes; Crc: Cardinal; I: Integer;
begin
  Header := Copy(ABytes, 0, 48); for I := 40 to 43 do Header[I] := 0;
  Crc := NativeArchiveCrc32(Header); for I := 0 to 3 do ABytes[40 + I] := Byte(Crc shr (I * 8));
end;

function ValidArchive: TBytes;
var Stream: TBytesStream; Writer: TNativeArchiveWriter; Item: TNativeRecordedItem;
begin
  Stream := TBytesStream.Create(nil);
  try
    Writer := TNativeArchiveWriter.Create(Stream, TNativeArchiveHeader.Default, TNativeArchiveLimits.Default);
    try
      Item := RawItem; TNativeMonitoringArchive.Append(Writer, Item);
      Item := ObservationItem; TNativeMonitoringArchive.Append(Writer, Item);
      Writer.Finish;
      Result := Copy(Stream.Bytes, 0, Integer(Stream.Size));
    finally Writer.Free; end;
  finally Stream.Free; end;
end;

procedure RejectBeforeCallback(const ABytes: TBytes);
var Stream: TBytesStream; Called: Integer; Rejected: Boolean;
begin
  Stream := TBytesStream.Create(ABytes); Called := 0; Rejected := False;
  try
    try
      TNativeMonitoringArchive.Replay(Stream, TNativeArchiveLimits.Default,
        procedure(const H: TNativeArchiveHeader; const Item: TNativeRecordedItem) begin Inc(Called); end);
    except on E: ENativeArchive do Rejected := True; end;
    Check(Rejected and (Called = 0), 'Invalid archive reached callback');
  finally Stream.Free; end;
end;

procedure TestValidation;
var Bytes, Bad: TBytes; Stream: TBytesStream; Writer: TNativeArchiveWriter;
  Frame: TNativeArchiveFrame; Reader: TNativeArchiveReader; I, Called: Integer; Limits: TNativeArchiveLimits;
begin
  Bytes := ValidArchive;
  // Every prefix must fail, including truncation exactly at a record boundary.
  for I := 0 to Length(Bytes) - 1 do RejectBeforeCallback(Copy(Bytes, 0, I));
  Bad := Copy(Bytes); Bad[Length(Bad) - 1] := Bad[Length(Bad) - 1] xor 1; RejectBeforeCallback(Bad);
  Bad := Copy(Bytes); Bad[48 + 16] := Bad[48 + 16] xor 1; RejectBeforeCallback(Bad);
  Bad := Copy(Bytes); Bad[8] := 2; RepairHeaderCrc(Bad); RejectBeforeCallback(Bad);
  Bad := Copy(Bytes); for I := 48 + 24 to 48 + 27 do Bad[I] := 255; RejectBeforeCallback(Bad);
  Bad := Copy(Bytes); SetLength(Bad, Length(Bad) + 1); Bad[High(Bad)] := 0; RejectBeforeCallback(Bad);
  Stream := TBytesStream.Create(Bytes);
  try
    Called := 0;
    Check(TNativeMonitoringArchive.Replay(Stream, TNativeArchiveLimits.Default,
      procedure(const H: TNativeArchiveHeader; const Item: TNativeRecordedItem)
      begin Inc(Called); Check(Item.Sequence = UInt64(Called), 'Replay order'); end) = 2, 'Replay record count');
    Check(Called = 2, 'Replay callback count');
    Stream.Position := 0; Limits := TNativeArchiveLimits.Default; Limits.MaxRecords := 1;
    Reader := TNativeArchiveReader.Create(Stream, Limits);
    try
      Check(Reader.Next(Frame), 'First bounded record');
      try Reader.Next(Frame); raise Exception.Create('Record limit accepted'); except on E: ENativeArchive do ; end;
    finally Reader.Free; end;
  finally Stream.Free; end;
  Stream := TBytesStream.Create(nil);
  try
    Writer := TNativeArchiveWriter.Create(Stream, TNativeArchiveHeader.Default, TNativeArchiveLimits.Default);
    try Writer.Append(65535, 0, nil); Writer.Finish; finally Writer.Free; end;
    RejectBeforeCallback(Copy(Stream.Bytes, 0, Integer(Stream.Size)));
  finally Stream.Free; end;
  Stream := TBytesStream.Create(nil);
  try
    Writer := TNativeArchiveWriter.Create(Stream, TNativeArchiveHeader.Default, TNativeArchiveLimits.Default);
    try
      Writer.Finish; Writer.Finish;
      try Writer.Append(1, 0, nil); raise Exception.Create('Append after finish accepted'); except on E: ENativeArchive do ; end;
    finally Writer.Free; end;
    Check(Stream.Size = 96, 'Empty archive/footer size'); Stream.Position := 0;
    Check(TNativeMonitoringArchive.Validate(Stream, TNativeArchiveLimits.Default) = 0, 'Empty archive invalid');
  finally Stream.Free; end;
end;

procedure TestQueueAndFailures;
var Queue: TNativeArchiveQueue; Data: TBytes; Frame: TNativeArchiveFrame; I: Integer;
  Stream: TFailingWriteStream; Writer: TNativeArchiveWriter;
begin
  Queue := TNativeArchiveQueue.Create(2, 1024);
  try
    Data := TBytes.Create(1,2,3); Check(Queue.TryAdd(1, 1, Data), 'Queue admission'); Data[0] := 99;
    Check(Queue.TryAdd(2, 2, Data), 'Second admission');
    for I := 1 to 100000 do Check(not Queue.TryAdd(3, 3, Data), 'Overload not bounded');
    Check((Queue.Stats.Dropped = 100000) and (Queue.Stats.Pending = 2), 'Queue drop counters');
    Check(Queue.TryPop(Frame) and (Frame.Payload[0] = 1) and (Frame.Kind = 1), 'FIFO/copied queue payload');
    Check(Queue.TryPop(Frame) and (Frame.Kind = 2) and (Queue.Stats.PendingBytes = 0), 'Queue drain bytes');
  finally Queue.Free; end;
  Stream := TFailingWriteStream.Create;
  try
    Writer := TNativeArchiveWriter.Create(Stream, TNativeArchiveHeader.Default, TNativeArchiveLimits.Default);
    try
      Stream.FailWrites := True;
      try Writer.Append(1, 0, nil); raise Exception.Create('Write error swallowed'); except on E: EWriteError do ; end;
      Stream.FailWrites := False;
      try Writer.Finish; raise Exception.Create('Faulted writer finalized'); except on E: ENativeArchive do ; end;
      Check(not Writer.Finished, 'Faulted archive marked complete');
    finally Writer.Free; end;
    Check(Stream.Size = 48, 'Borrowed stream was closed or overwritten');
  finally Stream.Free; end;
end;

begin
  try
    TestGolden; TestCodecs; TestValidation; TestQueueAndFailures;
    Writeln('PASS: archive fidelity, unsigned/Unicode values, CRC, all truncations, preflight, replay, bounded queue and IO failure');
  except on E: Exception do begin Writeln(ErrOutput, 'FAIL: ', E.Message); ExitCode := 1; end; end;
end.
