// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeProcesses.Monitoring.EtwIo;

interface

uses
  NativeProcesses.Monitoring.State, NativeProcesses.Monitoring.Io,
  NativeTrace.Events, NativeTrace.Properties, NativeTrace.SchemaCache, NativeTrace.KernelIo;

type
  TNativeProcessEtwIoAdapter = class
  private
    FRegistry: TNativeProcessRegistry;
    FIo: TNativeProcessIoAggregator;
    FDecoder: TNativeTracePropertyDecoder;
    FAcceptHeaderProcessId: Boolean;
  public
    constructor Create(ARegistry: TNativeProcessRegistry; AIo: TNativeProcessIoAggregator; AAcceptHeaderProcessId: Boolean = False; ACache: TNativeTraceSchemaCache = nil);
    destructor Destroy; override;
    function DecoderStats: TNativeTraceDecoderStats;
    function Consume(const AEvent: TNativeTraceEvent): Boolean;
    function ConsumeDecoded(const AEvent: TNativeTraceEvent; const AProperties: TNativeTracePropertyResult): Boolean;
  end;

implementation

uses
  System.SysUtils, NativeProcesses.Processes;

constructor TNativeProcessEtwIoAdapter.Create(ARegistry: TNativeProcessRegistry; AIo: TNativeProcessIoAggregator; AAcceptHeaderProcessId: Boolean; ACache: TNativeTraceSchemaCache);
begin
  inherited Create;
  if ARegistry = nil then raise EArgumentNilException.Create('ARegistry');
  if AIo = nil then raise EArgumentNilException.Create('AIo');
  FRegistry := ARegistry;
  FIo := AIo;
  FAcceptHeaderProcessId := AAcceptHeaderProcessId;
  FDecoder := TNativeTracePropertyDecoder.Create(ACache);
end;

destructor TNativeProcessEtwIoAdapter.Destroy;
begin
  FDecoder.Free;
  inherited;
end;

function TNativeProcessEtwIoAdapter.DecoderStats: TNativeTraceDecoderStats;
begin
  Result := FDecoder.Snapshot;
end;

function TNativeProcessEtwIoAdapter.Consume(const AEvent: TNativeTraceEvent): Boolean;
begin
  if not (IsEqualGUID(AEvent.ProviderId, NativeTraceDiskIoGuid) or
    IsEqualGUID(AEvent.ProviderId, NativeTraceTcpIpGuid) or
    IsEqualGUID(AEvent.ProviderId, NativeTraceIoUdpGuid)) then Exit(False);
  if IsEqualGUID(AEvent.ProviderId, NativeTraceDiskIoGuid) then
  begin
    if not (AEvent.Descriptor.Opcode in [10, 11]) then Exit(False);
  end
  else
  begin
    if not (AEvent.Descriptor.Opcode in [10, 11, 26, 27]) then Exit(False);
    if IsEqualGUID(AEvent.ProviderId, NativeTraceIoUdpGuid) or
      (AEvent.Descriptor.Opcode in [26, 27]) then
      if AEvent.Descriptor.Version <> 2 then Exit(False);
  end;
  if IsEqualGUID(AEvent.ProviderId, NativeTraceDiskIoGuid) then
    Result := ConsumeDecoded(AEvent, FDecoder.DecodeSelected(AEvent, ['PID', 'ProcessId', 'TransferSize']))
  else Result := ConsumeDecoded(AEvent, FDecoder.DecodeSelected(AEvent, ['PID', 'ProcessId', 'size']));
end;

function TNativeProcessEtwIoAdapter.ConsumeDecoded(const AEvent: TNativeTraceEvent; const AProperties: TNativeTracePropertyResult): Boolean;
var
  Signal: TNativeTraceIoSignal;
  Info: TNativeProcessInfo;
  Identity: TNativeProcessIdentity;
  Kind: TNativeIoKind;
begin
  Result := False;
  if not TNativeTraceKernelIo.TryParse(AEvent, AProperties, Signal) then Exit;
  if not Signal.ProcessIdFromPayload and not FAcceptHeaderProcessId then Exit;
  if not FRegistry.TryGet(Signal.ProcessId, Info) or (Info.CreateTime = 0) then Exit;
  Identity.ProcessId := Info.ProcessId;
  Identity.CreateTime := Info.CreateTime;
  case Signal.Kind of
    TNativeTraceIoKind.DiskRead: Kind := TNativeIoKind.DiskRead;
    TNativeTraceIoKind.DiskWrite: Kind := TNativeIoKind.DiskWrite;
    TNativeTraceIoKind.TcpSend, TNativeTraceIoKind.UdpSend: Kind := TNativeIoKind.NetworkSend;
    TNativeTraceIoKind.TcpReceive, TNativeTraceIoKind.UdpReceive: Kind := TNativeIoKind.NetworkReceive;
  else
    Exit;
  end;
  Result := FIo.Add(Identity, Kind, Signal.Size);
end;

end.
