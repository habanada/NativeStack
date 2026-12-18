// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeProcesses.Monitoring.Coordinator;

interface

uses
  System.SysUtils, System.SyncObjs,
  NativeProcesses.Processes, NativeProcesses.Snapshots,
  NativeProcesses.Monitoring.State, NativeProcesses.Monitoring.Metrics,
  NativeProcesses.Monitoring.Health, NativeProcesses.Monitoring.Io,
  NativeProcesses.Monitoring.Threads, NativeProcesses.Monitoring.ThreadMetrics,
  NativeProcesses.Monitoring.Images, NativeProcesses.Monitoring.Observations;

type
  INativeProcessObservationSink = interface
    ['{4C778A65-1BE0-4EDA-BF4A-08B8415C8787}']
    procedure ProcessChanged(const AChange: TNativeProcessChange);
    procedure ProcessMetric(const AMetric: TNativeProcessMetric);
    procedure TraceHealthChanged(const AStats: TNativeTraceHealthSnapshot);
  end;

  INativeThreadObservationSink = interface
    ['{2B94DDCA-DFE8-4FD7-94CC-02728AD15D4E}']
    procedure ThreadChanged(const AChange: TNativeThreadChange);
  end;

  INativeThreadMetricSink = interface
    ['{1FC16E47-8093-4AD7-A304-986A4CF8BD6A}']
    procedure ThreadMetric(const AMetric: TNativeThreadMetric);
  end;

  INativeImageObservationSink = interface
    ['{E984DA76-C3E5-48B5-9A7D-2308535A8C4E}']
    procedure ImageChanged(const AChange: TNativeImageChange);
  end;

  TNativeMonitorBatch = record
    Changes: TArray<TNativeProcessChange>;
    Metrics: TArray<TNativeProcessMetric>;
    Threads: TArray<TNativeThreadInfo>;
    ThreadChanges: TArray<TNativeThreadChange>;
    ThreadMetrics: TArray<TNativeThreadMetric>;
  end;

  TNativeProcessCoordinator = class
  private
    FSource: INativeProcessSnapshotSource;
    FRegistry: TNativeProcessRegistry;
    FMetrics: TNativeProcessMetricSampler;
    FIo: TNativeProcessIoAggregator;
    FThreads: TNativeThreadRegistry;
    FThreadMetrics: TNativeThreadMetricSampler;
    FImages: TNativeImageRegistry;
    FHealth: TNativeTraceHealthTracker;
    FReconcileLock: TCriticalSection;
    FCaptureLock: TCriticalSection;
    FSink: INativeProcessObservationSink;
    procedure Retire(const AChange: TNativeProcessChange);
    procedure Publish(const AChange: TNativeProcessChange);
  public
    constructor Create(const ASource: INativeProcessSnapshotSource; AProcessorCount: Cardinal; const ASink: INativeProcessObservationSink = nil);
    destructor Destroy; override;
    function Reconcile: TNativeMonitorBatch;
    function StartProcess(const AInfo: TNativeProcessInfo; out AChange: TNativeProcessChange): Boolean;
    function StopProcess(APid: NativeUInt; ACreateTime: Int64; out AChange: TNativeProcessChange): Boolean;
    function ObserveTraceHealth(const AHealth: TNativeTraceHealthSnapshot): Boolean;
    function NeedsRecovery: Boolean;
    function NoteThreadObservation(const AObservation: TNativeProcessObservation): Boolean;
    function NoteImageObservation(const AObservation: TNativeProcessObservation): Boolean;
    function ReconcileImages(const AIdentity: TNativeProcessIdentity; const ASource: INativeImageSnapshotSource): TArray<TNativeImageChange>;
    property Registry: TNativeProcessRegistry read FRegistry;
    property Io: TNativeProcessIoAggregator read FIo;
    property Threads: TNativeThreadRegistry read FThreads;
    property Images: TNativeImageRegistry read FImages;
  end;

implementation

constructor TNativeProcessCoordinator.Create(const ASource: INativeProcessSnapshotSource; AProcessorCount: Cardinal; const ASink: INativeProcessObservationSink);
begin
  inherited Create;
  if ASource = nil then raise EArgumentNilException.Create('ASource');
  FSource := ASource;
  FSink := ASink;
  FReconcileLock := TCriticalSection.Create;
  FCaptureLock := TCriticalSection.Create;
  FRegistry := TNativeProcessRegistry.Create;
  FMetrics := TNativeProcessMetricSampler.Create(AProcessorCount);
  FIo := TNativeProcessIoAggregator.Create;
  FThreads := TNativeThreadRegistry.Create;
  FThreadMetrics := TNativeThreadMetricSampler.Create(AProcessorCount);
  FImages := TNativeImageRegistry.Create;
  FHealth := TNativeTraceHealthTracker.Create;
end;

destructor TNativeProcessCoordinator.Destroy;
begin
  FHealth.Free;
  FImages.Free;
  FThreadMetrics.Free;
  FThreads.Free;
  FIo.Free;
  FMetrics.Free;
  FRegistry.Free;
  FCaptureLock.Free;
  FReconcileLock.Free;
  inherited;
end;

procedure TNativeProcessCoordinator.Retire(const AChange: TNativeProcessChange);
var
  Identity: TNativeProcessIdentity;
begin
  if not (AChange.Kind in [TNativeProcessChangeKind.Exited, TNativeProcessChangeKind.Replaced]) then Exit;
  Identity.ProcessId := AChange.Previous.ProcessId;
  Identity.CreateTime := AChange.Previous.CreateTime;
  FMetrics.Remove(Identity);
  FIo.Remove(Identity);
  FThreads.RetireProcess(Identity);
  FThreadMetrics.RetireProcess(Identity);
  FImages.RetireProcess(Identity);
end;

procedure TNativeProcessCoordinator.Publish(const AChange: TNativeProcessChange);
begin
  if FSink <> nil then FSink.ProcessChanged(AChange);
end;

function TNativeProcessCoordinator.Reconcile: TNativeMonitorBatch;
var
  Barrier, ThreadBarrier, RecoveryRevision: UInt64;
  Snapshot: TNativeSystemSnapshot;
  Processes: TArray<TNativeProcessInfo>;
  Info, Current: TNativeProcessInfo;
  I, Count, ThreadCount: Integer;
  Metric: TNativeProcessMetric;
  ThreadSink: INativeThreadObservationSink;
  ThreadMetricSink: INativeThreadMetricSink;
  ThreadInfo, CurrentThread: TNativeThreadInfo;
begin
  Result := Default(TNativeMonitorBatch);
  FCaptureLock.Acquire;
  try
    FReconcileLock.Acquire;
    try
      Barrier := FRegistry.BeginSnapshot;
      ThreadBarrier := FThreads.BeginSnapshot;
      RecoveryRevision := FHealth.BeginRecovery;
    finally
      FReconcileLock.Release;
    end;
    Snapshot := FSource.Capture;
    FReconcileLock.Acquire;
    try
      SetLength(Processes, Length(Snapshot.Processes));
    for I := 0 to High(Snapshot.Processes) do Processes[I] := Snapshot.Processes[I].ProcessInfo;
    Result.Changes := FRegistry.ReconcileAt(Processes, Barrier);
    for I := 0 to High(Result.Changes) do Retire(Result.Changes[I]);
    SetLength(Result.Metrics, Length(Snapshot.Processes));
    Count := 0;
    for I := 0 to High(Snapshot.Processes) do
    begin
      Info := Snapshot.Processes[I].ProcessInfo;
      if not FRegistry.TryGet(Info.ProcessId, Current) or (Current.CreateTime <> Info.CreateTime) then Continue;
      Metric := FMetrics.Update(Snapshot.Processes[I], Snapshot.CapturedTickMs);
      if not FRegistry.TryGet(Info.ProcessId, Current) or (Current.CreateTime <> Info.CreateTime) then
      begin
        FMetrics.Remove(Metric.Identity);
        Continue;
      end;
      Result.Metrics[Count] := Metric;
      Inc(Count);
    end;
    SetLength(Result.Metrics, Count);
    SetLength(Result.Threads, Length(Snapshot.Threads));
    ThreadCount := 0;
    for I := 0 to High(Snapshot.Threads) do
    begin
      if (Snapshot.Threads[I].Identity.ProcessId = 0) or (Snapshot.Threads[I].ThreadId = 0) or
        (Snapshot.Threads[I].Identity.CreateTime = 0) or
        not FRegistry.TryGet(Snapshot.Threads[I].Identity.ProcessId, Current) or
        (Current.CreateTime <> Snapshot.Threads[I].Identity.CreateTime) then Continue;
      Result.Threads[ThreadCount] := Snapshot.Threads[I];
      Inc(ThreadCount);
    end;
    SetLength(Result.Threads, ThreadCount);
    Result.ThreadChanges := FThreads.ReconcileAt(Result.Threads, ThreadBarrier);
    for I := 0 to High(Result.ThreadChanges) do
      if Result.ThreadChanges[I].Kind in [TNativeThreadChangeKind.Exited, TNativeThreadChangeKind.Replaced] then
        FThreadMetrics.Remove(Result.ThreadChanges[I].Previous);
    SetLength(Result.ThreadMetrics, Length(Result.Threads));
    Count := 0;
    for I := 0 to High(Result.Threads) do
    begin
      ThreadInfo := Result.Threads[I];
      if not FThreads.TryGet(ThreadInfo.Identity, ThreadInfo.ThreadId, CurrentThread) or
        (CurrentThread.CreateTime <> ThreadInfo.CreateTime) then Continue;
      Result.ThreadMetrics[Count] := FThreadMetrics.Update(ThreadInfo, Snapshot.CapturedTickMs);
      Inc(Count);
    end;
    SetLength(Result.ThreadMetrics, Count);
      FHealth.CompleteRecovery(RecoveryRevision);
    finally
      FReconcileLock.Release;
    end;
  finally
    FCaptureLock.Release;
  end;
  for I := 0 to High(Result.Changes) do Publish(Result.Changes[I]);
  if FSink <> nil then for I := 0 to High(Result.Metrics) do FSink.ProcessMetric(Result.Metrics[I]);
  if (FSink <> nil) and Supports(FSink, INativeThreadObservationSink, ThreadSink) then
    for I := 0 to High(Result.ThreadChanges) do ThreadSink.ThreadChanged(Result.ThreadChanges[I]);
  if (FSink <> nil) and Supports(FSink, INativeThreadMetricSink, ThreadMetricSink) then
    for I := 0 to High(Result.ThreadMetrics) do ThreadMetricSink.ThreadMetric(Result.ThreadMetrics[I]);
end;

function TNativeProcessCoordinator.StartProcess(const AInfo: TNativeProcessInfo; out AChange: TNativeProcessChange): Boolean;
begin
  FReconcileLock.Acquire;
  try
    Result := FRegistry.ApplyStart(AInfo, AChange);
    if Result then Retire(AChange);
  finally
    FReconcileLock.Release;
  end;
  if Result then Publish(AChange);
end;

function TNativeProcessCoordinator.StopProcess(APid: NativeUInt; ACreateTime: Int64; out AChange: TNativeProcessChange): Boolean;
begin
  FReconcileLock.Acquire;
  try
    Result := FRegistry.ApplyStop(APid, ACreateTime, AChange);
    if Result then Retire(AChange);
  finally
    FReconcileLock.Release;
  end;
  if Result then Publish(AChange);
end;

function TNativeProcessCoordinator.ObserveTraceHealth(const AHealth: TNativeTraceHealthSnapshot): Boolean;
begin
  Result := FHealth.Observe(AHealth);
  if Result and (FSink <> nil) then FSink.TraceHealthChanged(AHealth);
end;

function TNativeProcessCoordinator.NeedsRecovery: Boolean;
begin
  Result := FHealth.NeedsReconcile or FThreads.Stats.RequiresReconcile;
end;

function TNativeProcessCoordinator.NoteThreadObservation(const AObservation: TNativeProcessObservation): Boolean;
var
  Current: TNativeProcessInfo;
begin
  FReconcileLock.Acquire;
  try
    Result := FRegistry.TryGet(AObservation.Identity.ProcessId, Current) and
      (Current.CreateTime = AObservation.Identity.CreateTime) and
      FThreads.NoteObservation(AObservation);
  finally
    FReconcileLock.Release;
  end;
end;

function TNativeProcessCoordinator.NoteImageObservation(const AObservation: TNativeProcessObservation): Boolean;
var
  Change: TNativeImageChange;
  Current: TNativeProcessInfo;
begin
  FReconcileLock.Acquire;
  try
    Result := FRegistry.TryGet(AObservation.Identity.ProcessId, Current) and
      (Current.CreateTime = AObservation.Identity.CreateTime) and
      FImages.NoteObservation(AObservation, Change);
  finally
    FReconcileLock.Release;
  end;
end;

function TNativeProcessCoordinator.ReconcileImages(const AIdentity: TNativeProcessIdentity; const ASource: INativeImageSnapshotSource): TArray<TNativeImageChange>;
var
  Barrier: UInt64;
  Images: TArray<TNativeImageInfo>;
  Current: TNativeProcessInfo;
  ImageSink: INativeImageObservationSink;
  I: Integer;
begin
  if ASource = nil then raise EArgumentNilException.Create('ASource');
  FCaptureLock.Acquire;
  try
    FReconcileLock.Acquire;
    try
      Barrier := FImages.BeginSnapshot;
    finally
      FReconcileLock.Release;
    end;
    if not ASource.TryCaptureProcess(AIdentity, Images) then Exit(nil);
    FReconcileLock.Acquire;
    try
      if not FRegistry.TryGet(AIdentity.ProcessId, Current) or
        (Current.CreateTime <> AIdentity.CreateTime) then Exit(nil);
      Result := FImages.ReconcileAt(AIdentity, Images, Barrier);
    finally
      FReconcileLock.Release;
    end;
  finally
    FCaptureLock.Release;
  end;
  if (FSink <> nil) and Supports(FSink, INativeImageObservationSink, ImageSink) then
    for I := 0 to High(Result) do ImageSink.ImageChanged(Result[I]);
end;

end.
