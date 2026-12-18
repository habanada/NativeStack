// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeProcesses.Monitoring.Health;

interface

uses
  System.SyncObjs;

type
  TNativeTraceHealthSnapshot = record
    SessionGeneration: UInt64;
    ConsumerGeneration: UInt64;
    QueueDropped: UInt64;
    ObservationDropped: UInt64;
    InvalidEvents: UInt64;
    HandlerFailures: UInt64;
    EventsLost: UInt64;
    RealTimeBuffersLost: UInt64;
    LogBuffersLost: UInt64;
    ProcessTraceError: Cardinal;
  end;

  TNativeTraceHealthTracker = class
  private
    FLock: TCriticalSection;
    FPrevious: TNativeTraceHealthSnapshot;
    FHasPrevious: Boolean;
    FNeedsReconcile: Boolean;
    FRevision: UInt64;
  public
    constructor Create;
    destructor Destroy; override;
    function Observe(const AStats: TNativeTraceHealthSnapshot): Boolean;
    function BeginRecovery: UInt64;
    procedure CompleteRecovery(ARevision: UInt64);
    function NeedsReconcile: Boolean;
  end;

implementation

constructor TNativeTraceHealthTracker.Create;
begin
  inherited Create;
  FLock := TCriticalSection.Create;
end;

destructor TNativeTraceHealthTracker.Destroy;
begin
  FLock.Free;
  inherited;
end;

function TNativeTraceHealthTracker.Observe(const AStats: TNativeTraceHealthSnapshot): Boolean;
begin
  FLock.Acquire;
  try
    if FHasPrevious then
    begin
      Result := (AStats.SessionGeneration <> FPrevious.SessionGeneration) or
        (AStats.ConsumerGeneration <> FPrevious.ConsumerGeneration) or
        (AStats.QueueDropped <> FPrevious.QueueDropped) or
        (AStats.ObservationDropped <> FPrevious.ObservationDropped) or
        (AStats.InvalidEvents <> FPrevious.InvalidEvents) or
        (AStats.HandlerFailures <> FPrevious.HandlerFailures) or
        (AStats.EventsLost <> FPrevious.EventsLost) or
        (AStats.RealTimeBuffersLost <> FPrevious.RealTimeBuffersLost) or
        (AStats.LogBuffersLost <> FPrevious.LogBuffersLost) or
        ((AStats.ProcessTraceError <> 0) and (AStats.ProcessTraceError <> FPrevious.ProcessTraceError));
    end
    else
      Result := (AStats.QueueDropped <> 0) or (AStats.ObservationDropped <> 0) or (AStats.InvalidEvents <> 0) or
        (AStats.HandlerFailures <> 0) or (AStats.EventsLost <> 0) or
        (AStats.RealTimeBuffersLost <> 0) or (AStats.LogBuffersLost <> 0) or (AStats.ProcessTraceError <> 0);
    FPrevious := AStats;
    FHasPrevious := True;
    if Result then
    begin
      Inc(FRevision);
      FNeedsReconcile := True;
    end;
  finally
    FLock.Release;
  end;
end;

function TNativeTraceHealthTracker.BeginRecovery: UInt64;
begin
  FLock.Acquire;
  try
    Result := FRevision;
  finally
    FLock.Release;
  end;
end;

procedure TNativeTraceHealthTracker.CompleteRecovery(ARevision: UInt64);
begin
  FLock.Acquire;
  try
    if FRevision = ARevision then FNeedsReconcile := False;
  finally
    FLock.Release;
  end;
end;

function TNativeTraceHealthTracker.NeedsReconcile: Boolean;
begin
  FLock.Acquire;
  try
    Result := FNeedsReconcile;
  finally
    FLock.Release;
  end;
end;

end.
