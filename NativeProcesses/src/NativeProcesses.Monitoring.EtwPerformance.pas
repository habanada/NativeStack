// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeProcesses.Monitoring.EtwPerformance;

interface

uses
  NativeTrace.Events, NativeTrace.Performance, NativeProcesses.Monitoring.State,
  NativeProcesses.Monitoring.Threads, NativeProcesses.Monitoring.Io,
  NativeProcesses.Monitoring.Observations;

type
  TNativePerformanceAdapterStats = record
    Decoded: UInt64;
    InvalidPayloads: UInt64;
    Unattributed: UInt64;
    NonProcessSamples: UInt64;
  end;

  TNativeProcessEtwPerformanceAdapter = class
  private
    FRegistry: TNativeProcessRegistry;
    FThreads: TNativeThreadRegistry;
    FIo: TNativeProcessIoAggregator;
    FDecoded, FInvalid, FUnattributed, FNonProcess: Int64;
  public
    constructor Create(ARegistry: TNativeProcessRegistry; AThreads: TNativeThreadRegistry;
      AIo: TNativeProcessIoAggregator);
    function TryDecode(const AEvent: TNativeTraceEvent; out AObservation: TNativeProcessObservation): Boolean;
    function Snapshot: TNativePerformanceAdapterStats;
  end;

implementation

uses
  System.SysUtils, System.SyncObjs, NativeProcesses.Processes, NativeProcesses.Snapshots;

constructor TNativeProcessEtwPerformanceAdapter.Create(ARegistry: TNativeProcessRegistry;
  AThreads: TNativeThreadRegistry; AIo: TNativeProcessIoAggregator);
begin
  inherited Create;
  if ARegistry = nil then raise EArgumentNilException.Create('ARegistry');
  if AThreads = nil then raise EArgumentNilException.Create('AThreads');
  if AIo = nil then raise EArgumentNilException.Create('AIo');
  FRegistry := ARegistry;
  FThreads := AThreads;
  FIo := AIo;
end;

function TNativeProcessEtwPerformanceAdapter.Snapshot: TNativePerformanceAdapterStats;
begin
  Result.Decoded := UInt64(TInterlocked.CompareExchange(FDecoded, Int64(0), Int64(0)));
  Result.InvalidPayloads := UInt64(TInterlocked.CompareExchange(FInvalid, Int64(0), Int64(0)));
  Result.Unattributed := UInt64(TInterlocked.CompareExchange(FUnattributed, Int64(0), Int64(0)));
  Result.NonProcessSamples := UInt64(TInterlocked.CompareExchange(FNonProcess, Int64(0), Int64(0)));
end;

function TNativeProcessEtwPerformanceAdapter.TryDecode(const AEvent: TNativeTraceEvent;
  out AObservation: TNativeProcessObservation): Boolean;
var
  Signal: TNativePerformanceSignal;
  Info: TNativeProcessInfo;
  Thread: TNativeThreadInfo;
  Observation: TNativeProcessObservation;
begin
  Result := False;
  AObservation := Default(TNativeProcessObservation);
  if not TNativeTracePerformance.IsCandidate(AEvent) then Exit;
  if not TNativeTracePerformance.TryParse(AEvent, Signal) then
  begin
    TInterlocked.Increment(FInvalid);
    Exit;
  end;
  TInterlocked.Increment(FDecoded);
  // Interrupt work and the idle thread are not charged to a user process.
  if (Signal.Kind = TNativePerformanceKind.CpuSample) and
    (((Signal.SampleFlags and 3) <> 0) or (Signal.ThreadId = 0)) then
  begin
    TInterlocked.Increment(FNonProcess);
    Exit;
  end;
  Observation := Default(TNativeProcessObservation);
  if Signal.Kind in [TNativePerformanceKind.HardFault, TNativePerformanceKind.CpuSample] then
  begin
    if not FThreads.TryFindByThreadId(Signal.ThreadId, Thread) or
      not FRegistry.TryGet(Thread.Identity.ProcessId, Info) or
      (Info.CreateTime = 0) or (Info.CreateTime <> Thread.Identity.CreateTime) then
    begin
      TInterlocked.Increment(FUnattributed);
      Exit;
    end;
    Observation.Identity := Thread.Identity;
    Observation.Attribution := TNativeObservationAttribution.SnapshotThreadId;
  end
  else
  begin
    if not FRegistry.TryGet(Signal.ProcessId, Info) or (Info.CreateTime = 0) then
    begin
      TInterlocked.Increment(FUnattributed);
      Exit;
    end;
    Observation.Identity.ProcessId := Info.ProcessId;
    Observation.Identity.CreateTime := Info.CreateTime;
    Observation.Attribution := TNativeObservationAttribution.RegistryPidOnly;
  end;
  case Signal.Kind of
    TNativePerformanceKind.HardFault: Observation.Kind := TNativeObservationKind.HardFault;
    TNativePerformanceKind.CpuSample: Observation.Kind := TNativeObservationKind.CpuSample;
    TNativePerformanceKind.VirtualAlloc: Observation.Kind := TNativeObservationKind.VirtualAlloc;
    TNativePerformanceKind.VirtualFree: Observation.Kind := TNativeObservationKind.VirtualFree;
  end;
  Observation.Timestamp := Signal.Timestamp;
  Observation.ThreadId := Signal.ThreadId;
  Observation.Address := Signal.Address;
  Observation.Size := Signal.Size;
  Observation.ResourceOffset := Signal.ReadOffset;
  Observation.FileKey := Signal.FileKey;
  Observation.InitialTime := Signal.InitialTime;
  Observation.MemoryFlags := Signal.MemoryFlags;
  Observation.HasMemoryFlags := Signal.HasMemoryFlags;
  Observation.SampleCount := Signal.SampleCount;
  Observation.SampleFlags := Signal.SampleFlags;
  Observation.SamplePriority := Signal.SamplePriority;
  Observation.ProcessorIndex := Signal.ProcessorIndex;
  if Signal.Kind = TNativePerformanceKind.HardFault then
    FIo.Add(Observation.Identity, TNativeIoKind.HardFault);
  AObservation := Observation;
  Result := True;
end;

end.
