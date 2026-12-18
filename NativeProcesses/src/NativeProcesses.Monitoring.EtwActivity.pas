// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeProcesses.Monitoring.EtwActivity;

interface

uses
  NativeProcesses.Monitoring.State, NativeProcesses.Monitoring.Observations,
  NativeTrace.Events, NativeTrace.Properties, NativeTrace.SchemaCache, NativeTrace.KernelActivity, NativeTrace.ExtendedData;

type
  TNativeProcessEtwActivityAdapter = class
  private
    FRegistry: TNativeProcessRegistry;
    FObservations: TNativeProcessObservationQueue;
    FDecoder: TNativeTracePropertyDecoder;
    FClassicFastPathEvents: Int64;
  public
    constructor Create(ARegistry: TNativeProcessRegistry; AObservations: TNativeProcessObservationQueue; ACache: TNativeTraceSchemaCache = nil);
    destructor Destroy; override;
    function DecoderStats: TNativeTraceDecoderStats;
    function ClassicFastPathEvents: UInt64;
    function TryDecode(const AEvent: TNativeTraceEvent; out AObservation: TNativeProcessObservation): Boolean;
    function TryDecodeDecoded(const AEvent: TNativeTraceEvent; const AProperties: TNativeTracePropertyResult; out AObservation: TNativeProcessObservation): Boolean;
    function Consume(const AEvent: TNativeTraceEvent): Boolean; overload;
    function Consume(const AEvent: TNativeTraceEvent; out AObservation: TNativeProcessObservation): Boolean; overload;
    function ConsumeDecoded(const AEvent: TNativeTraceEvent; const AProperties: TNativeTracePropertyResult): Boolean; overload;
    function ConsumeDecoded(const AEvent: TNativeTraceEvent; const AProperties: TNativeTracePropertyResult; out AObservation: TNativeProcessObservation): Boolean; overload;
  end;

implementation

uses
  System.SysUtils, System.SyncObjs, NativeProcesses.Processes;

constructor TNativeProcessEtwActivityAdapter.Create(ARegistry: TNativeProcessRegistry; AObservations: TNativeProcessObservationQueue; ACache: TNativeTraceSchemaCache);
begin
  inherited Create;
  if ARegistry = nil then raise EArgumentNilException.Create('ARegistry');
  if AObservations = nil then raise EArgumentNilException.Create('AObservations');
  FRegistry := ARegistry;
  FObservations := AObservations;
  FDecoder := TNativeTracePropertyDecoder.Create(ACache);
end;

destructor TNativeProcessEtwActivityAdapter.Destroy;
begin
  FDecoder.Free;
  inherited;
end;

function TNativeProcessEtwActivityAdapter.DecoderStats: TNativeTraceDecoderStats;
begin
  Result := FDecoder.Snapshot;
end;

function TNativeProcessEtwActivityAdapter.ClassicFastPathEvents: UInt64;
begin
  Result := UInt64(TInterlocked.CompareExchange(FClassicFastPathEvents, Int64(0), Int64(0)));
end;

function TNativeProcessEtwActivityAdapter.Consume(const AEvent: TNativeTraceEvent): Boolean;
var
  Observation: TNativeProcessObservation;
begin
  Result := Consume(AEvent, Observation);
end;

function TNativeProcessEtwActivityAdapter.Consume(const AEvent: TNativeTraceEvent; out AObservation: TNativeProcessObservation): Boolean;
begin
  if not TryDecode(AEvent, AObservation) then Exit(False);
  Result := FObservations.TryAdd(AObservation);
end;

function TNativeProcessEtwActivityAdapter.TryDecode(const AEvent: TNativeTraceEvent; out AObservation: TNativeProcessObservation): Boolean;
var
  Properties: TNativeTracePropertyResult;
begin
  AObservation := Default(TNativeProcessObservation);
  if not TNativeTraceKernelActivity.IsCandidate(AEvent) then Exit(False);
  if TNativeTraceKernelActivity.TryReadClassicV3(AEvent, Properties) then
    TInterlocked.Increment(FClassicFastPathEvents)
  else Properties := FDecoder.DecodeSelected(AEvent, ['ProcessID', 'PID', 'ThreadID',
    'Win32StartAddr', 'StartAddr', 'ImageBase', 'ImageSize', 'ImageName', 'FileName']);
  Result := TryDecodeDecoded(AEvent, Properties, AObservation);
end;

function TNativeProcessEtwActivityAdapter.ConsumeDecoded(const AEvent: TNativeTraceEvent; const AProperties: TNativeTracePropertyResult): Boolean;
var
  Observation: TNativeProcessObservation;
begin
  Result := ConsumeDecoded(AEvent, AProperties, Observation);
end;

function TNativeProcessEtwActivityAdapter.ConsumeDecoded(const AEvent: TNativeTraceEvent; const AProperties: TNativeTracePropertyResult; out AObservation: TNativeProcessObservation): Boolean;
begin
  if not TryDecodeDecoded(AEvent, AProperties, AObservation) then Exit(False);
  Result := FObservations.TryAdd(AObservation);
end;

function TNativeProcessEtwActivityAdapter.TryDecodeDecoded(const AEvent: TNativeTraceEvent; const AProperties: TNativeTracePropertyResult; out AObservation: TNativeProcessObservation): Boolean;
var
  Signal: TNativeTraceActivitySignal;
  ProcessInfo: TNativeProcessInfo;
begin
  AObservation := Default(TNativeProcessObservation);
  Result := False;
  if not TNativeTraceKernelActivity.TryParse(AEvent, AProperties, Signal) then Exit;
  if not FRegistry.TryGet(Signal.ProcessId, ProcessInfo) or (ProcessInfo.CreateTime = 0) then Exit;
  AObservation.Attribution := TNativeObservationAttribution.RegistryPidOnly;
  AObservation.Identity.ProcessId := ProcessInfo.ProcessId;
  AObservation.Identity.CreateTime := ProcessInfo.CreateTime;
  AObservation.Timestamp := Signal.Timestamp;
  AObservation.HasEmitterProcessStartKey := TryGetEmitterProcessStartKey(AEvent, AObservation.EmitterProcessStartKey);
  AObservation.ThreadId := Signal.ThreadId;
  case Signal.Kind of
    TNativeTraceActivityKind.ThreadStarted:
      begin
        AObservation.Kind := TNativeObservationKind.ThreadStart;
        AObservation.Address := Signal.StartAddress;
      end;
    TNativeTraceActivityKind.ThreadStopped:
      begin
        AObservation.Kind := TNativeObservationKind.ThreadStop;
        AObservation.Address := Signal.StartAddress;
      end;
    TNativeTraceActivityKind.ImageLoaded:
      begin
        AObservation.Kind := TNativeObservationKind.ImageLoad;
        AObservation.Address := Signal.ImageBase;
        AObservation.Size := Signal.ImageSize;
        AObservation.Description := Signal.ImageName;
      end;
    TNativeTraceActivityKind.ImageUnloaded:
      begin
        AObservation.Kind := TNativeObservationKind.ImageUnload;
        AObservation.Address := Signal.ImageBase;
        AObservation.Size := Signal.ImageSize;
        AObservation.Description := Signal.ImageName;
      end;
  end;
  Result := True;
end;

end.
