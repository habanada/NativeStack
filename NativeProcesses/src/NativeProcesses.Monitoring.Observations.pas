// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeProcesses.Monitoring.Observations;

interface

{$SCOPEDENUMS ON}

uses
  System.SysUtils, System.SyncObjs, System.Generics.Collections, NativeProcesses.Processes;

type
  TNativeObservationKind = (ThreadStart, ThreadStop, ImageLoad, ImageUnload,
    FileRead, FileWrite, RegistryOperation, NetworkSend, NetworkReceive,
    NetworkConnect, NetworkDisconnect, NetworkAccept, NetworkReconnect, NetworkRetransmit,
    HardFault, CpuSample, VirtualAlloc, VirtualFree);
  TNativeObservationAttribution = (RegistryPidOnly, SnapshotThreadId);
  TNativeObservationDropPolicy = (DropNewest, DropOldest);

  TNativeProcessObservation = record
    Identity: TNativeProcessIdentity;
    Kind: TNativeObservationKind;
    Attribution: TNativeObservationAttribution;
    Timestamp: Int64;
    ThreadId: Cardinal;
    EmitterProcessStartKey: UInt64;
    HasEmitterProcessStartKey: Boolean;
    Address: UInt64;
    Size: UInt64;
    Description: string;
    ResourceOpcode: Byte;
    ResourceStatus: Cardinal;
    HasResourceStatus: Boolean;
    ResourceOffset: UInt64;
    NameFromCache: Boolean;
    NameFromObjectCache: Boolean;
    IsUdp: Boolean;
    IPv6: Boolean;
    SourceAddress: TBytes;
    DestinationAddress: TBytes;
    SourcePort: Word;
    DestinationPort: Word;
    MemoryFlags: Cardinal;
    HasMemoryFlags: Boolean;
    SampleCount: Word;
    SampleFlags: Byte;
    SamplePriority: Byte;
    ProcessorIndex: Word;
    InitialTime: Int64;
    FileKey: UInt64;
  end;

  TNativeObservationStatistics = record
    Pending: Integer;
    Accepted: UInt64;
    Dropped: UInt64;
    Evicted: UInt64;
  end;

  TNativeProcessObservationQueue = class
  private
    FLock: TCriticalSection;
    FReady: TEvent;
    FItems: TQueue<TNativeProcessObservation>;
    FCapacity: Integer;
    FAccepted: UInt64;
    FDropped: UInt64;
    FEvicted: UInt64;
    FDropPolicy: TNativeObservationDropPolicy;
  public
    constructor Create(ACapacity: Integer = 4096; ADropPolicy: TNativeObservationDropPolicy = TNativeObservationDropPolicy.DropNewest);
    destructor Destroy; override;
    function TryAdd(const AObservation: TNativeProcessObservation): Boolean;
    function Drain(AMaxItems: Integer = 256): TArray<TNativeProcessObservation>;
    function Snapshot: TNativeObservationStatistics;
    function WaitForItems(ATimeoutMs: Cardinal): Boolean;
    procedure Wake;
    procedure Clear;
  end;

implementation

constructor TNativeProcessObservationQueue.Create(ACapacity: Integer; ADropPolicy: TNativeObservationDropPolicy);
begin
  inherited Create;
  if ACapacity < 1 then raise EArgumentOutOfRangeException.Create('ACapacity');
  FCapacity := ACapacity;
  FDropPolicy := ADropPolicy;
  FLock := TCriticalSection.Create;
  FReady := TEvent.Create(nil, True, False, '');
  FItems := TQueue<TNativeProcessObservation>.Create;
end;

destructor TNativeProcessObservationQueue.Destroy;
begin
  FItems.Free;
  FReady.Free;
  FLock.Free;
  inherited;
end;

function TNativeProcessObservationQueue.TryAdd(const AObservation: TNativeProcessObservation): Boolean;
begin
  FLock.Acquire;
  try
    Result := FItems.Count < FCapacity;
    if not Result then
    begin
      Inc(FDropped);
      if FDropPolicy = TNativeObservationDropPolicy.DropOldest then
      begin
        FItems.Dequeue;
        Inc(FEvicted);
        Result := True;
      end;
    end;
    if Result then
    begin
      FItems.Enqueue(AObservation);
      FReady.SetEvent;
      Inc(FAccepted);
    end;
  finally
    FLock.Release;
  end;
end;

function TNativeProcessObservationQueue.Drain(AMaxItems: Integer): TArray<TNativeProcessObservation>;
var
  Count, I: Integer;
begin
  if AMaxItems < 1 then raise EArgumentOutOfRangeException.Create('AMaxItems');
  FLock.Acquire;
  try
    Count := FItems.Count;
    if Count > AMaxItems then Count := AMaxItems;
    SetLength(Result, Count);
    for I := 0 to Count - 1 do Result[I] := FItems.Dequeue;
    if FItems.Count = 0 then FReady.ResetEvent;
  finally
    FLock.Release;
  end;
end;

function TNativeProcessObservationQueue.Snapshot: TNativeObservationStatistics;
begin
  FLock.Acquire;
  try
    Result.Pending := FItems.Count;
    Result.Accepted := FAccepted;
    Result.Dropped := FDropped;
    Result.Evicted := FEvicted;
  finally
    FLock.Release;
  end;
end;

function TNativeProcessObservationQueue.WaitForItems(ATimeoutMs: Cardinal): Boolean;
begin
  Result := FReady.WaitFor(ATimeoutMs) = TWaitResult.wrSignaled;
end;

procedure TNativeProcessObservationQueue.Wake;
begin
  FReady.SetEvent;
end;

procedure TNativeProcessObservationQueue.Clear;
begin
  FLock.Acquire;
  try
    FItems.Clear;
    FReady.ResetEvent;
  finally
    FLock.Release;
  end;
end;

end.
