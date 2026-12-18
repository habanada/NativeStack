// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeProcesses.Monitoring.EtwResources;

interface

uses
  NativeProcesses.Monitoring.State, NativeProcesses.Monitoring.Threads,
  NativeProcesses.Monitoring.Observations, NativeTrace.Events, NativeTrace.Properties,
  NativeTrace.SchemaCache, NativeTrace.ResourceEvents;

type
  TNativeProcessEtwResourceAdapter = class
  private
    FRegistry: TNativeProcessRegistry;
    FThreads: TNativeThreadRegistry;
    FDecoder: TNativeTracePropertyDecoder;
    FResources: TNativeTraceResourceDecoder;
    FAcceptHeaderPid: Boolean;
    FRegistryFastPathEvents: Int64;
    FNetworkFastPathEvents: Int64;
    FFileNameFastPathEvents: Int64;
    FFileIoFastPathEvents: Int64;
    FFileLifecycleFastPathEvents: Int64;
    FFileMutationFastPathEvents: Int64;
  public
    constructor Create(ARegistry: TNativeProcessRegistry; AThreads: TNativeThreadRegistry;
      ACache: TNativeTraceSchemaCache; AAcceptHeaderPid: Boolean = False);
    destructor Destroy; override;
    function TryDecode(const AEvent: TNativeTraceEvent; out AObservation: TNativeProcessObservation): Boolean;
    function DecodeProperties(const AEvent: TNativeTraceEvent): TNativeTracePropertyResult;
    function TryDecodeDecoded(const AEvent: TNativeTraceEvent; const AProperties: TNativeTracePropertyResult;
      out AObservation: TNativeProcessObservation): Boolean;
    function DecoderStats: TNativeTraceDecoderStats;
    function CacheStats: TNativeResourceCacheStats;
    function RegistryFastPathEvents: UInt64;
    function NetworkFastPathEvents: UInt64;
    function FileNameFastPathEvents: UInt64;
    function FileIoFastPathEvents: UInt64;
    function FileLifecycleFastPathEvents: UInt64;
    function FileMutationFastPathEvents: UInt64;
    procedure Reset;
  end;

implementation

uses
  System.SysUtils, System.SyncObjs, NativeProcesses.Processes, NativeProcesses.Snapshots;

constructor TNativeProcessEtwResourceAdapter.Create(ARegistry: TNativeProcessRegistry;
  AThreads: TNativeThreadRegistry; ACache: TNativeTraceSchemaCache; AAcceptHeaderPid: Boolean);
begin
  inherited Create;
  if ARegistry = nil then raise EArgumentNilException.Create('ARegistry');
  if AThreads = nil then raise EArgumentNilException.Create('AThreads');
  FRegistry := ARegistry;
  FThreads := AThreads;
  FAcceptHeaderPid := AAcceptHeaderPid;
  FDecoder := TNativeTracePropertyDecoder.Create(ACache);
  FResources := TNativeTraceResourceDecoder.Create;
end;

destructor TNativeProcessEtwResourceAdapter.Destroy;
begin
  FResources.Free;
  FDecoder.Free;
  inherited;
end;

procedure TNativeProcessEtwResourceAdapter.Reset;
begin
  FResources.Reset;
end;

function TNativeProcessEtwResourceAdapter.DecoderStats: TNativeTraceDecoderStats;
begin
  Result := FDecoder.Snapshot;
end;

function TNativeProcessEtwResourceAdapter.CacheStats: TNativeResourceCacheStats;
begin
  Result := FResources.Stats;
end;

function TNativeProcessEtwResourceAdapter.RegistryFastPathEvents: UInt64;
begin
  Result := UInt64(TInterlocked.CompareExchange(FRegistryFastPathEvents, Int64(0), Int64(0)));
end;

function TNativeProcessEtwResourceAdapter.NetworkFastPathEvents: UInt64;
begin
  Result := UInt64(TInterlocked.CompareExchange(FNetworkFastPathEvents, Int64(0), Int64(0)));
end;

function TNativeProcessEtwResourceAdapter.TryDecode(const AEvent: TNativeTraceEvent;
  out AObservation: TNativeProcessObservation): Boolean;
begin
  AObservation := Default(TNativeProcessObservation);
  if not TNativeTraceResourceDecoder.IsCandidate(AEvent) then Exit(False);
  Result := TryDecodeDecoded(AEvent, DecodeProperties(AEvent), AObservation);
end;

function TNativeProcessEtwResourceAdapter.FileNameFastPathEvents: UInt64;
begin
  Result := UInt64(TInterlocked.CompareExchange(FFileNameFastPathEvents, Int64(0), Int64(0)));
end;

function TNativeProcessEtwResourceAdapter.DecodeProperties(const AEvent: TNativeTraceEvent): TNativeTracePropertyResult;
begin
  if TNativeTraceResourceDecoder.TryReadFileMutation(AEvent, Result) then
  begin
    TInterlocked.Increment(FFileMutationFastPathEvents);
    Exit;
  end;
  if TNativeTraceResourceDecoder.TryReadFileLifecycle(AEvent, Result) then
  begin
    TInterlocked.Increment(FFileLifecycleFastPathEvents);
    Exit;
  end;
  if TNativeTraceResourceDecoder.TryReadFileIo(AEvent, Result) then
  begin
    TInterlocked.Increment(FFileIoFastPathEvents);
    Exit;
  end;
  if TNativeTraceResourceDecoder.TryReadRegistryV2(AEvent, Result) then
  begin
    TInterlocked.Increment(FRegistryFastPathEvents);
    Exit;
  end;
  if TNativeTraceResourceDecoder.TryReadNetworkV2(AEvent, Result) then
  begin
    TInterlocked.Increment(FNetworkFastPathEvents);
    Exit;
  end;
  if TNativeTraceResourceDecoder.TryReadFileNameV2(AEvent, Result) then
  begin
    TInterlocked.Increment(FFileNameFastPathEvents);
    Exit;
  end;
  if IsEqualGUID(AEvent.ProviderId, NativeTraceFileIoGuid) then
  begin
    if AEvent.Descriptor.Opcode in [0, 32, 35, 36] then
      Result := FDecoder.DecodeSelected(AEvent, ['FileObject', 'FileName'])
    else if AEvent.Descriptor.Opcode in [64, 66] then
      Result := FDecoder.DecodeSelected(AEvent, ['FileObject', 'OpenPath', 'FileName'])
    else if AEvent.Descriptor.Opcode in [69..71] then
      Result := FDecoder.DecodeSelected(AEvent, ['FileObject', 'FileKey', 'InfoClass'])
    else Result := FDecoder.DecodeSelected(AEvent, ['FileKey', 'FileObject', 'IoSize', 'Offset', 'TTID']);
  end
  else if IsEqualGUID(AEvent.ProviderId, NativeTraceRegistryGuid) then
    Result := FDecoder.DecodeSelected(AEvent, ['KeyName', 'KeyHandle', 'Status', 'PID', 'ProcessId'])
  else Result := FDecoder.DecodeSelected(AEvent, ['PID', 'ProcessId', 'size', 'saddr', 'daddr', 'sport', 'dport']);
end;

function TNativeProcessEtwResourceAdapter.FileIoFastPathEvents: UInt64;
begin
  Result := UInt64(TInterlocked.CompareExchange(FFileIoFastPathEvents, Int64(0), Int64(0)));
end;

function TNativeProcessEtwResourceAdapter.FileLifecycleFastPathEvents: UInt64;
begin
  Result := UInt64(TInterlocked.CompareExchange(FFileLifecycleFastPathEvents, Int64(0), Int64(0)));
end;

function TNativeProcessEtwResourceAdapter.FileMutationFastPathEvents: UInt64;
begin
  Result := UInt64(TInterlocked.CompareExchange(FFileMutationFastPathEvents, Int64(0), Int64(0)));
end;

function TNativeProcessEtwResourceAdapter.TryDecodeDecoded(const AEvent: TNativeTraceEvent;
  const AProperties: TNativeTracePropertyResult; out AObservation: TNativeProcessObservation): Boolean;
var
  Signal: TNativeResourceSignal;
  Info: TNativeProcessInfo;
  Thread: TNativeThreadInfo;
  Observation: TNativeProcessObservation;
begin
  AObservation := Default(TNativeProcessObservation);
  Observation := Default(TNativeProcessObservation);
  Result := False;
  if not FResources.TryParse(AEvent, AProperties, Signal) then Exit;
  if Signal.Kind in [TNativeResourceKind.FileName, TNativeResourceKind.FileDelete,
    TNativeResourceKind.FileOpen, TNativeResourceKind.FileClose, TNativeResourceKind.FileNameInvalidation] then Exit;
  if Signal.Kind in [TNativeResourceKind.FileRead, TNativeResourceKind.FileWrite] then
  begin
    if not FThreads.TryFindByThreadId(Signal.ThreadId, Thread) then Exit;
    Observation.Identity := Thread.Identity;
    if not FRegistry.TryGet(Observation.Identity.ProcessId, Info) or
      (Info.CreateTime <> Observation.Identity.CreateTime) then Exit;
    Observation.Attribution := TNativeObservationAttribution.SnapshotThreadId;
  end
  else
  begin
    if not Signal.ProcessIdFromPayload and not FAcceptHeaderPid then Exit;
    if not FRegistry.TryGet(Signal.ProcessId, Info) or (Info.CreateTime = 0) then Exit;
    Observation.Identity.ProcessId := Info.ProcessId;
    Observation.Identity.CreateTime := Info.CreateTime;
    Observation.Attribution := TNativeObservationAttribution.RegistryPidOnly;
  end;
  case Signal.Kind of
    TNativeResourceKind.FileRead: Observation.Kind := TNativeObservationKind.FileRead;
    TNativeResourceKind.FileWrite: Observation.Kind := TNativeObservationKind.FileWrite;
    TNativeResourceKind.RegistryOperation: Observation.Kind := TNativeObservationKind.RegistryOperation;
    TNativeResourceKind.TcpSend, TNativeResourceKind.UdpSend: Observation.Kind := TNativeObservationKind.NetworkSend;
    TNativeResourceKind.TcpReceive, TNativeResourceKind.UdpReceive: Observation.Kind := TNativeObservationKind.NetworkReceive;
    TNativeResourceKind.TcpConnect: Observation.Kind := TNativeObservationKind.NetworkConnect;
    TNativeResourceKind.TcpDisconnect: Observation.Kind := TNativeObservationKind.NetworkDisconnect;
    TNativeResourceKind.TcpAccept: Observation.Kind := TNativeObservationKind.NetworkAccept;
    TNativeResourceKind.TcpReconnect: Observation.Kind := TNativeObservationKind.NetworkReconnect;
    TNativeResourceKind.TcpRetransmit: Observation.Kind := TNativeObservationKind.NetworkRetransmit;
  else Exit;
  end;
  Observation.Timestamp := Signal.Timestamp;
  Observation.ThreadId := Signal.ThreadId;
  Observation.Address := Signal.FileObject;
  Observation.Size := Signal.Size;
  Observation.Description := Signal.Name;
  Observation.ResourceOpcode := Signal.Opcode;
  Observation.ResourceStatus := Signal.OperationStatus;
  Observation.HasResourceStatus := Signal.HasOperationStatus;
  Observation.ResourceOffset := Signal.Offset;
  Observation.NameFromCache := Signal.NameFromCache;
  Observation.NameFromObjectCache := Signal.NameFromObjectCache;
  Observation.IsUdp := Signal.Kind in [TNativeResourceKind.UdpSend, TNativeResourceKind.UdpReceive];
  Observation.IPv6 := Signal.IPv6;
  Observation.SourceAddress := Signal.SourceAddress;
  Observation.DestinationAddress := Signal.DestinationAddress;
  Observation.SourcePort := Signal.SourcePort;
  Observation.DestinationPort := Signal.DestinationPort;
  AObservation := Observation;
  Result := True;
end;

end.
