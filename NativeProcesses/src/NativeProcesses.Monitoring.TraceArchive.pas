// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeProcesses.Monitoring.TraceArchive;

interface

{$B-}

uses
  System.SysUtils, System.Classes, NativeTrace.Archive, NativeTrace.Events, NativeTrace.Properties,
  NativeProcesses.Processes, NativeProcesses.Monitoring.Observations,
  NativeProcesses.Monitoring.Dns, NativeProcesses.Monitoring.Health;

const
  NativeArchiveProcesses = $100;
  NativeArchiveObservation = $101;
  NativeArchiveDns = $102;
  NativeArchiveHealth = $103;
  NativeArchiveCaptureLoss = $104;

type
  TNativeRecordedItem = record
    Kind: Word;
    Sequence: UInt64;
    Timestamp: Int64;
    Event: TNativeTraceEvent;
    Properties: TNativeTracePropertyResult;
    HasProperties: Boolean;
    Processes: TArray<TNativeProcessInfo>;
    Observation: TNativeProcessObservation;
    Dns: TNativeDnsObservation;
    Health: TNativeTraceHealthSnapshot;
    CaptureDropped: UInt64;
  end;
  TNativeRecordedHandler = reference to procedure(const AHeader: TNativeArchiveHeader; const AItem: TNativeRecordedItem);
  TNativeMonitoringArchive = class
  public
    class function Encode(const AItem: TNativeRecordedItem): TBytes; static;
    class function Decode(const AFrame: TNativeArchiveFrame): TNativeRecordedItem; static;
    class procedure Append(AWriter: TNativeArchiveWriter; const AItem: TNativeRecordedItem); static;
    class function Validate(AStream: TStream; const ALimits: TNativeArchiveLimits): UInt64; static;
    class function Replay(AStream: TStream; const ALimits: TNativeArchiveLimits;
      const AHandler: TNativeRecordedHandler): UInt64; static;
  end;

implementation

procedure Require(AValue: Boolean; const AMessage: string);
begin if not AValue then raise ENativeArchive.Create(AMessage); end;
procedure PutIdentity(B: TNativeArchiveBuffer; const A: TNativeProcessIdentity);
begin B.PutUInt(A.ProcessId, 8); B.PutInt64(A.CreateTime); end;
function GetIdentity(B: TNativeArchiveBuffer): TNativeProcessIdentity;
var Id: UInt64;
begin Id := B.GetUInt(8); Require(Id <= High(NativeUInt), 'Process ID width'); Result.ProcessId := NativeUInt(Id); Result.CreateTime := B.GetInt64; end;

class function TNativeMonitoringArchive.Encode(const AItem: TNativeRecordedItem): TBytes;
var B: TNativeArchiveBuffer; P: TNativeProcessInfo; O: TNativeProcessObservation;
  D: TNativeDnsObservation; H: TNativeTraceHealthSnapshot; Address: TBytes;
begin
  if AItem.Kind = NativeArchiveTraceRecord then
    Exit(NativeArchiveEncodeEvent(AItem.Event, AItem.Properties, AItem.HasProperties));
  B := TNativeArchiveBuffer.Create;
  try
    case AItem.Kind of
      NativeArchiveProcesses:
      begin
        Require(Length(AItem.Processes) <= 16384, 'Process snapshot count limit'); B.PutUInt(Length(AItem.Processes), 4);
        for P in AItem.Processes do
        begin
          B.PutUInt(P.ProcessId, 8); B.PutUInt(P.ParentProcessId, 8); B.PutInt64(P.CreateTime); B.PutText(P.ImageName, 1024);
          B.PutUInt(P.ThreadCount, 4); B.PutUInt(P.HandleCount, 4); B.PutUInt(P.SessionId, 4);
        end;
      end;
      NativeArchiveObservation:
      begin
        O := AItem.Observation;
        Require((Ord(O.Kind) >= 0) and (Ord(O.Kind) <= Ord(High(TNativeObservationKind))) and
          (Ord(O.Attribution) >= 0) and (Ord(O.Attribution) <= Ord(High(TNativeObservationAttribution))), 'Unknown observation enum');
        PutIdentity(B, O.Identity); B.PutUInt(Ord(O.Kind), 2); B.PutUInt(Ord(O.Attribution), 1);
        B.PutInt64(O.Timestamp); B.PutUInt(O.ThreadId, 4); B.PutUInt(O.EmitterProcessStartKey, 8); B.PutBool(O.HasEmitterProcessStartKey);
        B.PutUInt(O.Address, 8); B.PutUInt(O.Size, 8); B.PutText(O.Description); B.PutUInt(O.ResourceOpcode, 1);
        B.PutUInt(O.ResourceStatus, 4); B.PutBool(O.HasResourceStatus); B.PutUInt(O.ResourceOffset, 8);
        B.PutBool(O.NameFromCache); B.PutBool(O.NameFromObjectCache); B.PutBool(O.IsUdp); B.PutBool(O.IPv6);
        Require((Length(O.SourceAddress) in [0,4,16]) and (Length(O.DestinationAddress) in [0,4,16]), 'Endpoint width');
        B.PutBytes(O.SourceAddress, 16); B.PutBytes(O.DestinationAddress, 16); B.PutUInt(O.SourcePort, 2); B.PutUInt(O.DestinationPort, 2);
        B.PutUInt(O.MemoryFlags, 4); B.PutBool(O.HasMemoryFlags); B.PutUInt(O.SampleCount, 2);
        B.PutUInt(O.SampleFlags, 1); B.PutUInt(O.SamplePriority, 1); B.PutUInt(O.ProcessorIndex, 2); B.PutInt64(O.InitialTime); B.PutUInt(O.FileKey, 8);
      end;
      NativeArchiveDns:
      begin
        D := AItem.Dns; Require((Length(D.Addresses) <= 32) and (Ord(D.Kind) >= 0) and
          (Ord(D.Kind) <= Ord(High(TNativeDnsObservationKind))), 'DNS address count/kind limit');
        B.PutUInt(D.Sequence, 8); B.PutUInt(Ord(D.Kind), 1); PutIdentity(B, D.Identity); B.PutBool(D.SnapshotIdentityAvailable);
        B.PutUInt(D.EmitterProcessId, 4); B.PutUInt(D.ThreadId, 4); B.PutInt64(D.Timestamp); B.PutGuid(D.ActivityId);
        B.PutText(D.QueryName, 1024); B.PutUInt(D.QueryType, 2); B.PutUInt(D.QueryOptions, 8); B.PutBool(D.HasStatus);
        B.PutUInt(D.QueryStatus, 4); B.PutText(D.RawResults, 8192); B.PutBool(D.AddressesTruncated); B.PutUInt(Length(D.Addresses), 1);
        for Address in D.Addresses do begin Require(Length(Address) in [4,16], 'DNS address width'); B.PutBytes(Address, 16); end;
      end;
      NativeArchiveHealth:
      begin
        H := AItem.Health; B.PutUInt(H.SessionGeneration, 8); B.PutUInt(H.ConsumerGeneration, 8);
        B.PutUInt(H.QueueDropped, 8); B.PutUInt(H.ObservationDropped, 8); B.PutUInt(H.InvalidEvents, 8); B.PutUInt(H.HandlerFailures, 8);
        B.PutUInt(H.EventsLost, 8); B.PutUInt(H.RealTimeBuffersLost, 8); B.PutUInt(H.LogBuffersLost, 8); B.PutUInt(H.ProcessTraceError, 4);
      end;
      NativeArchiveCaptureLoss: B.PutUInt(AItem.CaptureDropped, 8);
    else raise ENativeArchive.Create('Unsupported monitoring record kind');
    end;
    Result := B.Bytes;
  finally B.Free; end;
end;

class function TNativeMonitoringArchive.Decode(const AFrame: TNativeArchiveFrame): TNativeRecordedItem;
var B: TNativeArchiveBuffer; Count, I: Integer; Value: UInt64;
begin
  Result := Default(TNativeRecordedItem); Result.Kind := AFrame.Kind;
  Result.Timestamp := AFrame.Timestamp; Result.Sequence := AFrame.Sequence;
  if AFrame.Kind = NativeArchiveTraceRecord then
  begin NativeArchiveDecodeEvent(AFrame.Payload, Result.Event, Result.Properties, Result.HasProperties); Exit; end;
  B := TNativeArchiveBuffer.Create(AFrame.Payload);
  try
    case AFrame.Kind of
      NativeArchiveProcesses:
      begin
        Value := B.GetUInt(4); Require(Value <= 16384, 'Process snapshot count limit'); Count := Integer(Value); SetLength(Result.Processes, Count);
        for I := 0 to Count - 1 do
        begin
          Value := B.GetUInt(8); Require(Value <= High(NativeUInt), 'Process ID width'); Result.Processes[I].ProcessId := NativeUInt(Value);
          Value := B.GetUInt(8); Require(Value <= High(NativeUInt), 'Parent PID width'); Result.Processes[I].ParentProcessId := NativeUInt(Value);
          Result.Processes[I].CreateTime := B.GetInt64; Result.Processes[I].ImageName := B.GetText(1024);
          Result.Processes[I].ThreadCount := Cardinal(B.GetUInt(4)); Result.Processes[I].HandleCount := Cardinal(B.GetUInt(4)); Result.Processes[I].SessionId := Cardinal(B.GetUInt(4));
        end;
      end;
      NativeArchiveObservation:
      begin
        Result.Observation.Identity := GetIdentity(B); Value := B.GetUInt(2); Require(Value <= Ord(High(TNativeObservationKind)), 'Unknown observation kind');
        Result.Observation.Kind := TNativeObservationKind(Value); Value := B.GetUInt(1);
        Require(Value <= Ord(High(TNativeObservationAttribution)), 'Unknown attribution'); Result.Observation.Attribution := TNativeObservationAttribution(Value);
        Result.Observation.Timestamp := B.GetInt64; Result.Observation.ThreadId := Cardinal(B.GetUInt(4));
        Result.Observation.EmitterProcessStartKey := B.GetUInt(8); Result.Observation.HasEmitterProcessStartKey := B.GetBool;
        Result.Observation.Address := B.GetUInt(8); Result.Observation.Size := B.GetUInt(8); Result.Observation.Description := B.GetText;
        Result.Observation.ResourceOpcode := Byte(B.GetUInt(1)); Result.Observation.ResourceStatus := Cardinal(B.GetUInt(4));
        Result.Observation.HasResourceStatus := B.GetBool; Result.Observation.ResourceOffset := B.GetUInt(8);
        Result.Observation.NameFromCache := B.GetBool; Result.Observation.NameFromObjectCache := B.GetBool;
        Result.Observation.IsUdp := B.GetBool; Result.Observation.IPv6 := B.GetBool;
        Result.Observation.SourceAddress := B.GetBytes(16); Result.Observation.DestinationAddress := B.GetBytes(16);
        Require((Length(Result.Observation.SourceAddress) in [0,4,16]) and (Length(Result.Observation.DestinationAddress) in [0,4,16]), 'Endpoint width');
        Result.Observation.SourcePort := Word(B.GetUInt(2)); Result.Observation.DestinationPort := Word(B.GetUInt(2));
        Result.Observation.MemoryFlags := Cardinal(B.GetUInt(4)); Result.Observation.HasMemoryFlags := B.GetBool;
        Result.Observation.SampleCount := Word(B.GetUInt(2)); Result.Observation.SampleFlags := Byte(B.GetUInt(1));
        Result.Observation.SamplePriority := Byte(B.GetUInt(1)); Result.Observation.ProcessorIndex := Word(B.GetUInt(2));
        Result.Observation.InitialTime := B.GetInt64; Result.Observation.FileKey := B.GetUInt(8);
      end;
      NativeArchiveDns:
      begin
        Result.Dns.Sequence := B.GetUInt(8); Value := B.GetUInt(1); Require(Value <= Ord(High(TNativeDnsObservationKind)), 'Unknown DNS kind');
        Result.Dns.Kind := TNativeDnsObservationKind(Value); Result.Dns.Identity := GetIdentity(B); Result.Dns.SnapshotIdentityAvailable := B.GetBool;
        Result.Dns.EmitterProcessId := Cardinal(B.GetUInt(4)); Result.Dns.ThreadId := Cardinal(B.GetUInt(4)); Result.Dns.Timestamp := B.GetInt64;
        Result.Dns.ActivityId := B.GetGuid; Result.Dns.QueryName := B.GetText(1024); Result.Dns.QueryType := Word(B.GetUInt(2));
        Result.Dns.QueryOptions := B.GetUInt(8); Result.Dns.HasStatus := B.GetBool; Result.Dns.QueryStatus := Cardinal(B.GetUInt(4));
        Result.Dns.RawResults := B.GetText(8192); Result.Dns.AddressesTruncated := B.GetBool; Count := Integer(B.GetUInt(1));
        Require(Count <= 32, 'DNS address count limit'); SetLength(Result.Dns.Addresses, Count);
        for I := 0 to Count - 1 do
        begin Result.Dns.Addresses[I] := B.GetBytes(16); Require(Length(Result.Dns.Addresses[I]) in [4,16], 'DNS address width'); end;
      end;
      NativeArchiveHealth:
      begin
        Result.Health.SessionGeneration := B.GetUInt(8); Result.Health.ConsumerGeneration := B.GetUInt(8);
        Result.Health.QueueDropped := B.GetUInt(8); Result.Health.ObservationDropped := B.GetUInt(8);
        Result.Health.InvalidEvents := B.GetUInt(8); Result.Health.HandlerFailures := B.GetUInt(8); Result.Health.EventsLost := B.GetUInt(8);
        Result.Health.RealTimeBuffersLost := B.GetUInt(8); Result.Health.LogBuffersLost := B.GetUInt(8); Result.Health.ProcessTraceError := Cardinal(B.GetUInt(4));
      end;
      NativeArchiveCaptureLoss: Result.CaptureDropped := B.GetUInt(8);
    else raise ENativeArchive.Create('Unsupported monitoring record kind');
    end;
    B.RequireEnd;
  finally B.Free; end;
end;

class procedure TNativeMonitoringArchive.Append(AWriter: TNativeArchiveWriter; const AItem: TNativeRecordedItem);
begin
  Require(AWriter <> nil, 'Archive writer is nil');
  Require((AItem.Kind = NativeArchiveTraceRecord) or (AWriter.Header.Clock = TNativeArchiveClock.UtcFileTime100ns),
    'Normalized monitoring records require UTC FILETIME clock');
  AWriter.Append(AItem.Kind, AItem.Timestamp, Encode(AItem));
end;

class function TNativeMonitoringArchive.Validate(AStream: TStream; const ALimits: TNativeArchiveLimits): UInt64;
var Reader: TNativeArchiveReader; Frame: TNativeArchiveFrame; Item: TNativeRecordedItem;
begin
  Result := 0; Reader := TNativeArchiveReader.Create(AStream, ALimits);
  try
    while Reader.Next(Frame) do
    begin
      Require((Frame.Kind = NativeArchiveTraceRecord) or (Reader.Header.Clock = TNativeArchiveClock.UtcFileTime100ns), 'Normalized record clock mismatch');
      Item := Decode(Frame); Inc(Result);
    end;
    Require(Reader.Complete, 'Archive not complete');
  finally Reader.Free; end;
end;

class function TNativeMonitoringArchive.Replay(AStream: TStream; const ALimits: TNativeArchiveLimits;
  const AHandler: TNativeRecordedHandler): UInt64;
var Start: Int64; Reader: TNativeArchiveReader; Frame: TNativeArchiveFrame; Item: TNativeRecordedItem;
begin
  Require(Assigned(AHandler), 'Replay handler is nil'); Require(AStream <> nil, 'Replay stream is nil');
  Start := AStream.Position;
  Validate(AStream, ALimits);
  AStream.Position := Start;
  Result := 0; Reader := TNativeArchiveReader.Create(AStream, ALimits);
  try
    while Reader.Next(Frame) do begin Item := Decode(Frame); AHandler(Reader.Header, Item); Inc(Result); end;
  finally Reader.Free; end;
end;

end.
