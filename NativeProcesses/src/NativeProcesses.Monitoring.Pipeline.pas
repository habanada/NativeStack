// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeProcesses.Monitoring.Pipeline;

interface

uses
  NativeProcesses.Monitoring.Coordinator, NativeProcesses.Monitoring.Etw,
  NativeProcesses.Monitoring.EtwIo, NativeProcesses.Monitoring.EtwActivity, NativeProcesses.Monitoring.EtwResources,
  NativeProcesses.Monitoring.Observations, NativeProcesses.Monitoring.Subscriptions, NativeProcesses.Monitoring.State,
  NativeProcesses.Monitoring.Health, NativeTrace.Consumer, NativeTrace.Session, NativeTrace.Events,
  NativeTrace.SchemaCache, NativeTrace.ResourceEvents, NativeTrace.Properties, NativeTrace.Records,
  NativeProcesses.Monitoring.EtwPerformance;

type
  TNativePipelineDiagnostics = record
    TraceAvailable: Boolean;
    Trace: TNativeTraceHealthSnapshot;
    Observations: TNativeObservationStatistics;
    Subscriptions: TNativeActivityDispatchStats;
    SchemaCache: TNativeTraceSchemaCacheStats;
    DecodeCalls: UInt64;
    SchemaFailures: UInt64;
    PropertyFailures: UInt64;
    LastPropertyFailure: TNativeTracePropertyFailure;
    ResourcesEnabled: Boolean;
    ResourceNames: TNativeResourceCacheStats;
    RegistryFastPathEvents: UInt64;
    NetworkFastPathEvents: UInt64;
    ActivityFastPathEvents: UInt64;
    FileNameFastPathEvents: UInt64;
    FileIoFastPathEvents: UInt64;
    FileLifecycleFastPathEvents: UInt64;
    FileMutationFastPathEvents: UInt64;
    ProcessFastPathEvents: UInt64;
    PerformanceEnabled: Boolean;
    Performance: TNativePerformanceAdapterStats;
  end;

  TNativeProcessTracePipeline = class
  private
    FCoordinator: TNativeProcessCoordinator;
    FProcessAdapter: TNativeProcessEtwAdapter;
    FIoAdapter: TNativeProcessEtwIoAdapter;
    FActivityAdapter: TNativeProcessEtwActivityAdapter;
    FResourceAdapter: TNativeProcessEtwResourceAdapter;
    FPerformanceAdapter: TNativeProcessEtwPerformanceAdapter;
    FResourceHealth: TNativeTraceHealthTracker;
    FObservations: TNativeProcessObservationQueue;
    FSubscriptionQueue: TNativeProcessObservationQueue;
    FSubscriptionActive: Integer;
    FDispatcher: TNativeActivityDispatcher;
    FSchemaCache: TNativeTraceSchemaCache;
  public
    class function IsResourceTraceCandidate(const AHeader: TTraceEventHeader): Boolean; static;
    constructor Create(ACoordinator: TNativeProcessCoordinator; AAcceptHeaderProcessId: Boolean = False;
      AObservationCapacity: Integer = 4096); overload;
    constructor Create(ACoordinator: TNativeProcessCoordinator; AAcceptHeaderProcessId: Boolean;
      AObservationCapacity: Integer; AEnableResources: Boolean; AEnablePerformance: Boolean = False); overload;
    destructor Destroy; override;
    function Consume(const AEvent: TNativeTraceEvent): Boolean;
    function AcceptObservation(const AObservation: TNativeProcessObservation): Boolean;
    function Poll(AConsumer: TNativeTraceConsumer; ASession: TNativeTraceSession): TNativeMonitorBatch;
    function DrainObservations(AMaxItems: Integer = 256): TArray<TNativeProcessObservation>;
    function ObservationStats: TNativeObservationStatistics;
    function SchemaCacheStats: TNativeTraceSchemaCacheStats;
    function Diagnostics(AConsumer: TNativeTraceConsumer = nil; ASession: TNativeTraceSession = nil): TNativePipelineDiagnostics;
    procedure StartSubscriptions;
    procedure StopSubscriptions;
    procedure Subscribe(const ASubscriber: INativeProcessActivitySubscriber); overload;
    procedure Subscribe(const ASubscriber: INativeProcessActivitySubscriber; const AFilter: TNativeActivityFilter); overload;
    procedure Unsubscribe(const ASubscriber: INativeProcessActivitySubscriber);
    function SubscriptionStats: TNativeActivityDispatchStats;
    procedure ResetResourceNames;
  end;

implementation

uses
  System.SysUtils, System.SyncObjs, NativeProcesses.Processes, NativeProcesses.Monitoring.TraceHealth,
  NativeTrace.KernelProcess, NativeTrace.KernelActivity, NativeTrace.KernelIo, NativeTrace.Performance;

class function TNativeProcessTracePipeline.IsResourceTraceCandidate(const AHeader: TTraceEventHeader): Boolean;
var
  Event: TNativeTraceEvent;
begin
  if IsEqualGUID(AHeader.ProviderId, NativeTraceKernelProcessGuid) then
    Exit(AHeader.Descriptor.Id in [1..6]);
  if IsEqualGUID(AHeader.ProviderId, NativeTraceClassicProcessGuid) or
    IsEqualGUID(AHeader.ProviderId, NativeTraceClassicThreadGuid) then
    Exit(AHeader.Descriptor.Opcode in [1, 2]);
  if IsEqualGUID(AHeader.ProviderId, NativeTraceClassicImageGuid) then
    Exit(AHeader.Descriptor.Opcode in [10, 2]);
  if IsEqualGUID(AHeader.ProviderId, NativeTraceDiskIoGuid) then
    Exit(AHeader.Descriptor.Opcode in [10, 11]);
  Event := Default(TNativeTraceEvent);
  Event.ProviderId := AHeader.ProviderId;
  Event.Descriptor := AHeader.Descriptor;
  Result := TNativeTraceResourceDecoder.IsCandidate(Event);
end;

constructor TNativeProcessTracePipeline.Create(ACoordinator: TNativeProcessCoordinator;
  AAcceptHeaderProcessId: Boolean; AObservationCapacity: Integer);
begin
  Create(ACoordinator, AAcceptHeaderProcessId, AObservationCapacity, False);
end;

constructor TNativeProcessTracePipeline.Create(ACoordinator: TNativeProcessCoordinator; AAcceptHeaderProcessId: Boolean;
  AObservationCapacity: Integer; AEnableResources: Boolean; AEnablePerformance: Boolean);
begin
  inherited Create;
  if ACoordinator = nil then raise EArgumentNilException.Create('ACoordinator');
  FCoordinator := ACoordinator;
  FSchemaCache := TNativeTraceSchemaCache.Create;
  FObservations := TNativeProcessObservationQueue.Create(AObservationCapacity);
  FSubscriptionQueue := TNativeProcessObservationQueue.Create(AObservationCapacity, TNativeObservationDropPolicy.DropOldest);
  FDispatcher := TNativeActivityDispatcher.Create(FSubscriptionQueue);
  FProcessAdapter := TNativeProcessEtwAdapter.Create(ACoordinator, FSchemaCache);
  FIoAdapter := TNativeProcessEtwIoAdapter.Create(ACoordinator.Registry, ACoordinator.Io, AAcceptHeaderProcessId, FSchemaCache);
  FActivityAdapter := TNativeProcessEtwActivityAdapter.Create(ACoordinator.Registry, FObservations, FSchemaCache);
  if AEnablePerformance then
    FPerformanceAdapter := TNativeProcessEtwPerformanceAdapter.Create(ACoordinator.Registry,
      ACoordinator.Threads, ACoordinator.Io);
  if AEnableResources then
  begin
    FResourceAdapter := TNativeProcessEtwResourceAdapter.Create(ACoordinator.Registry,
      ACoordinator.Threads, FSchemaCache, AAcceptHeaderProcessId);
    FResourceHealth := TNativeTraceHealthTracker.Create;
  end;
end;

destructor TNativeProcessTracePipeline.Destroy;
begin
  FDispatcher.Free;
  FPerformanceAdapter.Free;
  FResourceAdapter.Free;
  FResourceHealth.Free;
  FActivityAdapter.Free;
  FIoAdapter.Free;
  FProcessAdapter.Free;
  FObservations.Free;
  FSubscriptionQueue.Free;
  FSchemaCache.Free;
  inherited;
end;

function TNativeProcessTracePipeline.Consume(const AEvent: TNativeTraceEvent): Boolean;
var
  Change: TNativeProcessChange;
  Observation: TNativeProcessObservation;
  Properties: TNativeTracePropertyResult;
begin
  if (FPerformanceAdapter <> nil) and TNativeTracePerformance.IsCandidate(AEvent) then
  begin
    Result := FPerformanceAdapter.TryDecode(AEvent, Observation);
    if Result then Result := AcceptObservation(Observation);
    Exit;
  end;
  if (FResourceAdapter <> nil) and TNativeTraceResourceDecoder.IsCandidate(AEvent) then
  begin
    Properties := FResourceAdapter.DecodeProperties(AEvent);
    Result := FResourceAdapter.TryDecodeDecoded(AEvent, Properties, Observation);
    if Result then Result := AcceptObservation(Observation);
    if IsEqualGUID(AEvent.ProviderId, NativeTraceResourceTcpGuid) or
      IsEqualGUID(AEvent.ProviderId, NativeTraceUdpIpGuid) then
      Result := FIoAdapter.ConsumeDecoded(AEvent, Properties) or Result;
    Exit;
  end;
  Result := FProcessAdapter.Consume(AEvent, Change);
  if not Result then
  begin
    Result := FActivityAdapter.TryDecode(AEvent, Observation);
    if Result then Result := AcceptObservation(Observation);
  end;
  if not Result then Result := FIoAdapter.Consume(AEvent);
end;

procedure TNativeProcessTracePipeline.ResetResourceNames;
begin
  if FResourceAdapter <> nil then FResourceAdapter.Reset;
end;

function TNativeProcessTracePipeline.AcceptObservation(const AObservation: TNativeProcessObservation): Boolean;
var
  Current: TNativeProcessInfo;
begin
  Result := (AObservation.Identity.ProcessId <> 0) and
    (AObservation.Identity.CreateTime <> 0) and
    FCoordinator.Registry.TryGet(AObservation.Identity.ProcessId, Current) and
    (Current.CreateTime = AObservation.Identity.CreateTime);
  if not Result then Exit;
  FObservations.TryAdd(AObservation);
  if TInterlocked.CompareExchange(FSubscriptionActive, 0, 0) <> 0 then FSubscriptionQueue.TryAdd(AObservation);
  case AObservation.Kind of
    TNativeObservationKind.ThreadStart, TNativeObservationKind.ThreadStop:
      FCoordinator.NoteThreadObservation(AObservation);
    TNativeObservationKind.ImageLoad, TNativeObservationKind.ImageUnload:
      FCoordinator.NoteImageObservation(AObservation);
  end;
end;

function TNativeProcessTracePipeline.Poll(AConsumer: TNativeTraceConsumer; ASession: TNativeTraceSession): TNativeMonitorBatch;
var
  Health: TNativeTraceHealthSnapshot;
  Observations: TNativeObservationStatistics;
begin
  Observations := FObservations.Snapshot;
  Health := ReadTraceHealth(AConsumer, ASession, Observations.Dropped);
  if (FResourceHealth <> nil) and FResourceHealth.Observe(Health) then ResetResourceNames;
  FCoordinator.ObserveTraceHealth(Health);
  Result := FCoordinator.Reconcile;
end;

function TNativeProcessTracePipeline.DrainObservations(AMaxItems: Integer): TArray<TNativeProcessObservation>;
begin
  Result := FObservations.Drain(AMaxItems);
end;

function TNativeProcessTracePipeline.ObservationStats: TNativeObservationStatistics;
begin
  Result := FObservations.Snapshot;
end;

function TNativeProcessTracePipeline.SchemaCacheStats: TNativeTraceSchemaCacheStats;
begin
  Result := FSchemaCache.Snapshot;
end;

function TNativeProcessTracePipeline.Diagnostics(AConsumer: TNativeTraceConsumer; ASession: TNativeTraceSession): TNativePipelineDiagnostics;
var
  Stats: TNativeTraceDecoderStats;
begin
  if (AConsumer = nil) <> (ASession = nil) then raise EArgumentException.Create('Consumer and session must be supplied together');
  Result := Default(TNativePipelineDiagnostics);
  Result.Observations := FObservations.Snapshot;
  Result.Subscriptions := FDispatcher.Stats;
  Result.SchemaCache := FSchemaCache.Snapshot;
  Result.ActivityFastPathEvents := FActivityAdapter.ClassicFastPathEvents;
  Result.ProcessFastPathEvents := FProcessAdapter.ClassicFastPathEvents;
  Result.PerformanceEnabled := FPerformanceAdapter <> nil;
  if FPerformanceAdapter <> nil then Result.Performance := FPerformanceAdapter.Snapshot;
  if AConsumer <> nil then
  begin
    Result.Trace := ReadTraceHealth(AConsumer, ASession, Result.Observations.Dropped);
    Result.TraceAvailable := True;
  end;
  Stats := FProcessAdapter.DecoderStats;
  if Stats.LastPropertyFailure.Sequence > Result.LastPropertyFailure.Sequence then
    Result.LastPropertyFailure := Stats.LastPropertyFailure;
  Inc(Result.DecodeCalls, Stats.DecodeCalls);
  Inc(Result.SchemaFailures, Stats.SchemaFailures);
  Inc(Result.PropertyFailures, Stats.PropertyFailures);
  Stats := FActivityAdapter.DecoderStats;
  if Stats.LastPropertyFailure.Sequence > Result.LastPropertyFailure.Sequence then
    Result.LastPropertyFailure := Stats.LastPropertyFailure;
  Inc(Result.DecodeCalls, Stats.DecodeCalls);
  Inc(Result.SchemaFailures, Stats.SchemaFailures);
  Inc(Result.PropertyFailures, Stats.PropertyFailures);
  Stats := FIoAdapter.DecoderStats;
  if Stats.LastPropertyFailure.Sequence > Result.LastPropertyFailure.Sequence then
    Result.LastPropertyFailure := Stats.LastPropertyFailure;
  Inc(Result.DecodeCalls, Stats.DecodeCalls);
  Inc(Result.SchemaFailures, Stats.SchemaFailures);
  Inc(Result.PropertyFailures, Stats.PropertyFailures);
  if FResourceAdapter <> nil then
  begin
    Result.ResourcesEnabled := True;
    Result.ResourceNames := FResourceAdapter.CacheStats;
    Result.RegistryFastPathEvents := FResourceAdapter.RegistryFastPathEvents;
    Result.NetworkFastPathEvents := FResourceAdapter.NetworkFastPathEvents;
    Result.FileNameFastPathEvents := FResourceAdapter.FileNameFastPathEvents;
    Result.FileIoFastPathEvents := FResourceAdapter.FileIoFastPathEvents;
    Result.FileLifecycleFastPathEvents := FResourceAdapter.FileLifecycleFastPathEvents;
    Result.FileMutationFastPathEvents := FResourceAdapter.FileMutationFastPathEvents;
    Stats := FResourceAdapter.DecoderStats;
    if Stats.LastPropertyFailure.Sequence > Result.LastPropertyFailure.Sequence then
      Result.LastPropertyFailure := Stats.LastPropertyFailure;
    Inc(Result.DecodeCalls, Stats.DecodeCalls);
    Inc(Result.SchemaFailures, Stats.SchemaFailures);
    Inc(Result.PropertyFailures, Stats.PropertyFailures);
  end;
end;

procedure TNativeProcessTracePipeline.StartSubscriptions;
begin
  FDispatcher.Start;
  TInterlocked.Exchange(FSubscriptionActive, 1);
end;

procedure TNativeProcessTracePipeline.StopSubscriptions;
begin
  TInterlocked.Exchange(FSubscriptionActive, 0);
  FDispatcher.Stop;
  FSubscriptionQueue.Clear;
end;

procedure TNativeProcessTracePipeline.Subscribe(const ASubscriber: INativeProcessActivitySubscriber);
begin
  FDispatcher.Subscribe(ASubscriber);
end;

procedure TNativeProcessTracePipeline.Subscribe(const ASubscriber: INativeProcessActivitySubscriber; const AFilter: TNativeActivityFilter);
begin
  FDispatcher.Subscribe(ASubscriber, AFilter);
end;

procedure TNativeProcessTracePipeline.Unsubscribe(const ASubscriber: INativeProcessActivitySubscriber);
begin
  FDispatcher.Unsubscribe(ASubscriber);
end;

function TNativeProcessTracePipeline.SubscriptionStats: TNativeActivityDispatchStats;
begin
  Result := FDispatcher.Stats;
end;

end.
