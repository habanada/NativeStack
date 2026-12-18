// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeProcesses.Monitoring.Etw;

interface

uses
  NativeProcesses.Processes, NativeProcesses.Monitoring.State, NativeProcesses.Monitoring.Coordinator,
  NativeTrace.Events, NativeTrace.Properties, NativeTrace.SchemaCache, NativeTrace.KernelProcess;

type
  TNativeProcessEtwAdapter = class
  private
    FRegistry: TNativeProcessRegistry;
    FCoordinator: TNativeProcessCoordinator;
    FDecoder: TNativeTracePropertyDecoder;
    FClassicFastPathEvents: Int64;
  public
    constructor Create(ARegistry: TNativeProcessRegistry; ACache: TNativeTraceSchemaCache = nil); overload;
    constructor Create(ACoordinator: TNativeProcessCoordinator; ACache: TNativeTraceSchemaCache = nil); overload;
    destructor Destroy; override;
    function DecoderStats: TNativeTraceDecoderStats;
    function ClassicFastPathEvents: UInt64;
    function Consume(const AEvent: TNativeTraceEvent; out AChange: TNativeProcessChange): Boolean;
    function ConsumeDecoded(const AEvent: TNativeTraceEvent; const AProperties: TNativeTracePropertyResult; out AChange: TNativeProcessChange): Boolean;
  end;

implementation

uses
  System.SysUtils, System.SyncObjs;

constructor TNativeProcessEtwAdapter.Create(ARegistry: TNativeProcessRegistry; ACache: TNativeTraceSchemaCache);
begin
  inherited Create;
  if ARegistry = nil then raise EArgumentNilException.Create('ARegistry');
  FRegistry := ARegistry;
  FDecoder := TNativeTracePropertyDecoder.Create(ACache);
end;

constructor TNativeProcessEtwAdapter.Create(ACoordinator: TNativeProcessCoordinator; ACache: TNativeTraceSchemaCache);
begin
  if ACoordinator = nil then raise EArgumentNilException.Create('ACoordinator');
  inherited Create;
  FRegistry := ACoordinator.Registry;
  FCoordinator := ACoordinator;
  FDecoder := TNativeTracePropertyDecoder.Create(ACache);
end;

destructor TNativeProcessEtwAdapter.Destroy;
begin
  FDecoder.Free;
  inherited;
end;

function TNativeProcessEtwAdapter.DecoderStats: TNativeTraceDecoderStats;
begin
  Result := FDecoder.Snapshot;
end;

function TNativeProcessEtwAdapter.ClassicFastPathEvents: UInt64;
begin
  Result := UInt64(TInterlocked.CompareExchange(FClassicFastPathEvents, Int64(0), Int64(0)));
end;

function TNativeProcessEtwAdapter.Consume(const AEvent: TNativeTraceEvent; out AChange: TNativeProcessChange): Boolean;
var
  Properties: TNativeTracePropertyResult;
begin
  AChange := Default(TNativeProcessChange);
  if not (IsEqualGUID(AEvent.ProviderId, NativeTraceKernelProcessGuid) or
    IsEqualGUID(AEvent.ProviderId, NativeTraceClassicProcessGuid)) then Exit(False);
  if IsEqualGUID(AEvent.ProviderId, NativeTraceKernelProcessGuid) and
    (AEvent.Descriptor.Id <> 1) and (AEvent.Descriptor.Id <> 2) then Exit(False);
  if IsEqualGUID(AEvent.ProviderId, NativeTraceClassicProcessGuid) and
    not (AEvent.Descriptor.Opcode in [1, 2]) then Exit(False);
  if TNativeTraceKernelProcess.TryReadClassicV4(AEvent, Properties) then
    TInterlocked.Increment(FClassicFastPathEvents)
  else Properties := FDecoder.DecodeSelected(AEvent, ['ProcessID', 'ParentProcessID', 'CreateTime', 'ImageName']);
  Result := ConsumeDecoded(AEvent, Properties, AChange);
end;

function TNativeProcessEtwAdapter.ConsumeDecoded(const AEvent: TNativeTraceEvent; const AProperties: TNativeTracePropertyResult; out AChange: TNativeProcessChange): Boolean;
var
  Signal: TNativeTraceProcessSignal;
  Info: TNativeProcessInfo;
begin
  AChange := Default(TNativeProcessChange);
  if not TNativeTraceKernelProcess.TryParse(AEvent, AProperties, Signal) then Exit(False);
  if Signal.Kind = TNativeTraceProcessSignalKind.Stopped then
  begin
    if FCoordinator <> nil then Exit(FCoordinator.StopProcess(Signal.ProcessId, Signal.CreateTime, AChange));
    Exit(FRegistry.ApplyStop(Signal.ProcessId, Signal.CreateTime, AChange));
  end;
  Info := Default(TNativeProcessInfo);
  Info.ProcessId := Signal.ProcessId;
  Info.ParentProcessId := Signal.ParentProcessId;
  Info.CreateTime := Signal.CreateTime;
  Info.ImageName := Signal.ImageName;
  if FCoordinator <> nil then Result := FCoordinator.StartProcess(Info, AChange)
  else Result := FRegistry.ApplyStart(Info, AChange);
end;

end.
