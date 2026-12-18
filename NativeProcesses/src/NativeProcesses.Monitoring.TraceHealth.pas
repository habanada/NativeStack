// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeProcesses.Monitoring.TraceHealth;

interface

uses
  NativeProcesses.Monitoring.Health,
  NativeTrace.Consumer, NativeTrace.Session;

function BuildTraceHealth(const AConsumer: TNativeTraceConsumerStats; const ASession: TNativeTraceSessionStatistics; ASessionGeneration, AObservationDropped: UInt64): TNativeTraceHealthSnapshot;
function ReadTraceHealth(AConsumer: TNativeTraceConsumer; ASession: TNativeTraceSession; AObservationDropped: UInt64 = 0): TNativeTraceHealthSnapshot;

implementation

uses
  System.SysUtils;

function BuildTraceHealth(const AConsumer: TNativeTraceConsumerStats; const ASession: TNativeTraceSessionStatistics; ASessionGeneration, AObservationDropped: UInt64): TNativeTraceHealthSnapshot;
begin
  Result := Default(TNativeTraceHealthSnapshot);
  Result.SessionGeneration := ASessionGeneration;
  Result.ConsumerGeneration := AConsumer.StartGeneration;
  Result.QueueDropped := AConsumer.Queue.Dropped;
  Result.ObservationDropped := AObservationDropped;
  Result.InvalidEvents := AConsumer.InvalidEvents;
  Result.HandlerFailures := AConsumer.HandlerFailures;
  Result.ProcessTraceError := AConsumer.ProcessTraceError;
  Result.EventsLost := ASession.EventsLost;
  Result.RealTimeBuffersLost := ASession.RealTimeBuffersLost;
  Result.LogBuffersLost := ASession.LogBuffersLost;
end;

function ReadTraceHealth(AConsumer: TNativeTraceConsumer; ASession: TNativeTraceSession; AObservationDropped: UInt64): TNativeTraceHealthSnapshot;
var
  Consumer: TNativeTraceConsumerStats;
  Session: TNativeTraceSessionStatistics;
begin
  if (AConsumer = nil) or (ASession = nil) then raise EArgumentNilException.Create('Trace component');
  Consumer := AConsumer.Snapshot;
  Session := ASession.GetStatistics;
  Result := BuildTraceHealth(Consumer, Session, ASession.StartGeneration, AObservationDropped);
end;

end.
