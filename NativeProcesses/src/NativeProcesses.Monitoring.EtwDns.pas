// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeProcesses.Monitoring.EtwDns;

interface

{$B-}

uses
  System.SysUtils, System.SyncObjs, NativeProcesses.Monitoring.Dns,
  NativeProcesses.Monitoring.State, NativeProcesses.Monitoring.Health,
  NativeTrace.Dns, NativeTrace.Events, NativeTrace.Properties, NativeTrace.SchemaCache;

type
  TNativeDnsAdapterStats = record
    Decoded, Malformed, Unsupported, UnboundIdentity: UInt64;
    Decoder: TNativeTraceDecoderStats;
  end;
  TNativeProcessEtwDnsAdapter = class
  private
    FRegistry: TNativeProcessRegistry;
    FHistory: TNativeDnsHistory;
    FDecoder: TNativeTraceDnsDecoder;
    FHealth: TNativeTraceHealthTracker;
    FDecoded, FMalformed, FUnsupported, FUnbound: Int64;
    function Accept(AState: TNativeDnsDecodeState; const ASignal: TNativeDnsSignal): Boolean;
  public
    constructor Create(ARegistry: TNativeProcessRegistry; AHistory: TNativeDnsHistory;
      ACache: TNativeTraceSchemaCache = nil);
    destructor Destroy; override;
    function Consume(const AEvent: TNativeTraceEvent): Boolean;
    function ConsumeDecoded(const AEvent: TNativeTraceEvent; const AProperties: TNativeTracePropertyResult): Boolean;
    procedure ObserveHealth(const AHealth: TNativeTraceHealthSnapshot);
    function Stats: TNativeDnsAdapterStats;
  end;

implementation

uses NativeProcesses.Processes;

constructor TNativeProcessEtwDnsAdapter.Create(ARegistry: TNativeProcessRegistry;
  AHistory: TNativeDnsHistory; ACache: TNativeTraceSchemaCache);
begin
  inherited Create;
  if ARegistry = nil then raise EArgumentNilException.Create('ARegistry');
  if AHistory = nil then raise EArgumentNilException.Create('AHistory');
  FRegistry := ARegistry; FHistory := AHistory;
  FDecoder := TNativeTraceDnsDecoder.Create(ACache);
  FHealth := TNativeTraceHealthTracker.Create;
end;
destructor TNativeProcessEtwDnsAdapter.Destroy;
begin FHealth.Free; FDecoder.Free; inherited; end;

function TNativeProcessEtwDnsAdapter.Accept(AState: TNativeDnsDecodeState;
  const ASignal: TNativeDnsSignal): Boolean;
var Observation: TNativeDnsObservation; Info: TNativeProcessInfo;
begin
  Result := False;
  case AState of
    TNativeDnsDecodeState.Malformed: begin TInterlocked.Increment(FMalformed); Exit; end;
    TNativeDnsDecodeState.Unsupported: begin TInterlocked.Increment(FUnsupported); Exit; end;
    TNativeDnsDecodeState.NotCandidate: Exit;
  end;
  Observation := Default(TNativeDnsObservation);
  if ASignal.Kind = TNativeDnsEventKind.Completed then Observation.Kind := TNativeDnsObservationKind.Completed;
  Observation.EmitterProcessId := ASignal.EmitterProcessId;
  Observation.Identity.ProcessId := ASignal.EmitterProcessId;
  if (ASignal.EmitterProcessId <> 0) and FRegistry.TryGet(ASignal.EmitterProcessId, Info) and
    (Info.CreateTime > 0) and (ASignal.Timestamp >= Info.CreateTime) then
  begin
    Observation.Identity.ProcessId := Info.ProcessId;
    Observation.Identity.CreateTime := Info.CreateTime;
    Observation.SnapshotIdentityAvailable := True;
  end
  else TInterlocked.Increment(FUnbound);
  Observation.ThreadId := ASignal.ThreadId; Observation.Timestamp := ASignal.Timestamp;
  Observation.ActivityId := ASignal.ActivityId; Observation.QueryName := ASignal.QueryName;
  Observation.QueryType := ASignal.QueryType; Observation.QueryOptions := ASignal.QueryOptions;
  Observation.HasStatus := ASignal.HasStatus; Observation.QueryStatus := ASignal.QueryStatus;
  Observation.RawResults := ASignal.RawResults; Observation.Addresses := ASignal.Addresses;
  Observation.AddressesTruncated := ASignal.AddressesTruncated;
  Result := FHistory.Add(Observation);
  if Result then TInterlocked.Increment(FDecoded) else TInterlocked.Increment(FMalformed);
end;

function TNativeProcessEtwDnsAdapter.Consume(const AEvent: TNativeTraceEvent): Boolean;
var Signal: TNativeDnsSignal; State: TNativeDnsDecodeState;
begin State := FDecoder.Decode(AEvent, Signal); Result := Accept(State, Signal); end;
function TNativeProcessEtwDnsAdapter.ConsumeDecoded(const AEvent: TNativeTraceEvent;
  const AProperties: TNativeTracePropertyResult): Boolean;
var Signal: TNativeDnsSignal; State: TNativeDnsDecodeState;
begin State := TNativeTraceDnsDecoder.Parse(AEvent, AProperties, Signal); Result := Accept(State, Signal); end;
procedure TNativeProcessEtwDnsAdapter.ObserveHealth(const AHealth: TNativeTraceHealthSnapshot);
begin if FHealth.Observe(AHealth) then FHistory.Reset; end;
function TNativeProcessEtwDnsAdapter.Stats: TNativeDnsAdapterStats;
begin
  Result.Decoded := UInt64(TInterlocked.CompareExchange(FDecoded, Int64(0), Int64(0)));
  Result.Malformed := UInt64(TInterlocked.CompareExchange(FMalformed, Int64(0), Int64(0)));
  Result.Unsupported := UInt64(TInterlocked.CompareExchange(FUnsupported, Int64(0), Int64(0)));
  Result.UnboundIdentity := UInt64(TInterlocked.CompareExchange(FUnbound, Int64(0), Int64(0)));
  Result.Decoder := FDecoder.Stats;
end;

end.
