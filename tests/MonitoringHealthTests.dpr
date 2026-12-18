// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program MonitoringHealthTests;

{$APPTYPE CONSOLE}

uses
  System.SysUtils, NativeProcesses.Monitoring.Health in '..\NativeProcesses\src\NativeProcesses.Monitoring.Health.pas',
  NativeProcesses.Monitoring.TraceHealth in '..\NativeProcesses\src\NativeProcesses.Monitoring.TraceHealth.pas',
  NativeTrace.Consumer in '..\NativeTrace\src\NativeTrace.Consumer.pas',
  NativeTrace.Session in '..\NativeTrace\src\NativeTrace.Session.pas',
  NativeTrace.Runtime in '..\NativeTrace\src\NativeTrace.Runtime.pas';

procedure Require(AOk: Boolean; const AMessage: string);
begin
  if not AOk then raise Exception.Create(AMessage);
end;

type
  TMockRuntimeBackend = class(TInterfacedObject, INativeTraceRuntimeBackend)
  public
    Starts: Integer;
    Stops: Integer;
    FailedStarts: Integer;
    StartError: Cardinal;
    HealthError: Cardinal;
    IsHealthy: Boolean;
    procedure Start;
    procedure Stop;
    function Healthy: Boolean;
    function Session: TNativeTraceSession;
    function Consumer: TNativeTraceConsumer;
  end;

procedure TMockRuntimeBackend.Start;
begin
  Inc(Starts);
  if FailedStarts > 0 then
  begin
    Dec(FailedStarts);
    raise ENativeTraceSession.Create('StartTraceW', StartError);
  end;
  IsHealthy := True;
end;

procedure TMockRuntimeBackend.Stop;
begin
  Inc(Stops);
  IsHealthy := False;
end;

function TMockRuntimeBackend.Healthy: Boolean;
begin
  if HealthError <> 0 then raise ENativeTraceSession.Create('ControlTraceW query', HealthError);
  Result := IsHealthy;
end;

function TMockRuntimeBackend.Session: TNativeTraceSession;
begin
  Result := nil;
end;

function TMockRuntimeBackend.Consumer: TNativeTraceConsumer;
begin
  Result := nil;
end;

procedure CheckRuntimeRecovery;
var
  Backend: TMockRuntimeBackend;
  Runtime: TNativeTraceRuntime;
begin
  Backend := TMockRuntimeBackend.Create;
  Runtime := TNativeTraceRuntime.Create(Backend, 3, 0);
  try
    Runtime.Start;
    Require(Runtime.Tick = rtHealthy, 'Healthy runtime must not restart');
    Backend.IsHealthy := False;
    Require(Runtime.Tick = rtRecovered, 'Failed transport not recovered');
    Require((Backend.Starts = 2) and (Backend.Stops = 1) and (Runtime.RestartCount = 1), 'Transport recreation missing');
    Require(Runtime.Tick = rtHealthy, 'Recovered transport is not healthy');
  finally
    Runtime.Free;
  end;
end;

procedure CheckRetryLimit;
var
  Backend: TMockRuntimeBackend;
  Runtime: TNativeTraceRuntime;
begin
  Backend := TMockRuntimeBackend.Create;
  Runtime := TNativeTraceRuntime.Create(Backend, 2, 0);
  try
    Runtime.Start;
    Backend.IsHealthy := False;
    Backend.FailedStarts := 3;
    Backend.StartError := 4201;
    Require(Runtime.Tick = rtWaiting, 'First transient restart error must wait');
    Require((Runtime.RetryCount = 1) and (Runtime.State = rsWaiting), 'Retry count not recorded');
    Require(Runtime.Tick = rtFailed, 'Retry limit not enforced');
    Require((Backend.Starts = 3) and (Backend.Stops = 2), 'Unexpected restart count');
    Require(Runtime.Tick = rtFailed, 'Failed runtime restarted unexpectedly');
  finally
    Runtime.Free;
  end;
end;

procedure CheckBackoff;
var
  Backend: TMockRuntimeBackend;
  Runtime: TNativeTraceRuntime;
begin
  Backend := TMockRuntimeBackend.Create;
  Runtime := TNativeTraceRuntime.Create(Backend, 3, 60000);
  try
    Runtime.Start;
    Backend.IsHealthy := False;
    Backend.FailedStarts := 1;
    Backend.StartError := 4201;
    Require(Runtime.Tick = rtWaiting, 'Transient restart must wait');
    Require(Runtime.Tick = rtWaiting, 'Backoff not applied');
    Require(Backend.Starts = 2, 'Backoff attempted an early restart');
  finally
    Runtime.Free;
  end;
end;

procedure CheckAccessDenied;
var
  Backend: TMockRuntimeBackend;
  Runtime: TNativeTraceRuntime;
begin
  Backend := TMockRuntimeBackend.Create;
  Runtime := TNativeTraceRuntime.Create(Backend, 3, 0);
  try
    Runtime.Start;
    Backend.HealthError := 5;
    Require(Runtime.Tick = rtFailed, 'Access denied should prevent recovery');
    Require(Runtime.LastErrorCode = 5, 'Access denied code lost');
    Require(Backend.Starts = 1, 'Access denied triggered an unintended restart');
  finally
    Runtime.Free;
  end;
end;

procedure CheckMapping;
var
  Consumer: TNativeTraceConsumerStats;
  Session: TNativeTraceSessionStatistics;
  ResultStats: TNativeTraceHealthSnapshot;
begin
  Consumer := Default(TNativeTraceConsumerStats);
  Session := Default(TNativeTraceSessionStatistics);
  Consumer.StartGeneration := 19;
  Consumer.Queue.Dropped := 7;
  Consumer.InvalidEvents := 3;
  Consumer.HandlerFailures := 2;
  Consumer.ProcessTraceError := 5;
  Session.EventsLost := 11;
  Session.RealTimeBuffersLost := 13;
  Session.LogBuffersLost := 17;
  ResultStats := BuildTraceHealth(Consumer, Session, 23, 29);
  Require((ResultStats.SessionGeneration = 23) and (ResultStats.ConsumerGeneration = 19), 'Transport generation mapping failed');
  Require((ResultStats.QueueDropped = 7) and (ResultStats.ObservationDropped = 29), 'Queue loss mapping failed');
  Require((ResultStats.InvalidEvents = 3) and (ResultStats.HandlerFailures = 2) and (ResultStats.ProcessTraceError = 5), 'Consumer failure mapping failed');
  Require((ResultStats.EventsLost = 11) and (ResultStats.RealTimeBuffersLost = 13) and (ResultStats.LogBuffersLost = 17), 'ETW loss mapping failed');
end;

procedure Check;
var
  Monitor: TNativeTraceHealthTracker;
  Stats: TNativeTraceHealthSnapshot;
  Revision: UInt64;
begin
  Monitor := TNativeTraceHealthTracker.Create;
  try
    Stats := Default(TNativeTraceHealthSnapshot);
    Require(not Monitor.Observe(Stats), 'Zero baseline generated loss');
    Stats.QueueDropped := 1;
    Require(Monitor.Observe(Stats) and Monitor.NeedsReconcile, 'Queue loss not detected');
    Revision := Monitor.BeginRecovery;
    Stats.EventsLost := 10;
    Require(Monitor.Observe(Stats), 'Kernel loss not detected');
    Monitor.CompleteRecovery(Revision);
    Require(Monitor.NeedsReconcile, 'Recovery incorrectly cleared concurrent loss');
    Revision := Monitor.BeginRecovery;
    Monitor.CompleteRecovery(Revision);
    Require(not Monitor.NeedsReconcile, 'Recovery not completed');
    Require(not Monitor.Observe(Stats), 'Unchanged counters generated loss');
    Stats.ObservationDropped := 3;
    Require(Monitor.Observe(Stats) and Monitor.NeedsReconcile, 'Observation queue overflow not detected');
    Revision := Monitor.BeginRecovery;
    Monitor.CompleteRecovery(Revision);
    Stats.SessionGeneration := 10;
    Stats.ConsumerGeneration := 20;
    Require(Monitor.Observe(Stats), 'Session/consumer generations not observed');
    Revision := Monitor.BeginRecovery;
    Monitor.CompleteRecovery(Revision);
    Stats.QueueDropped := 0;
    Stats.ObservationDropped := 0;
    Stats.EventsLost := 0;
    Stats.SessionGeneration := 11;
    Stats.ConsumerGeneration := 21;
    Require(Monitor.Observe(Stats) and Monitor.NeedsReconcile, 'Zero-counter session restart not detected');
    Revision := Monitor.BeginRecovery;
    Stats.ConsumerGeneration := 22;
    Require(Monitor.Observe(Stats), 'Consumer-only restart not detected');
    Monitor.CompleteRecovery(Revision);
    Require(Monitor.NeedsReconcile, 'Concurrent consumer restart incorrectly cleared');
    Revision := Monitor.BeginRecovery;
    Monitor.CompleteRecovery(Revision);
    Require(not Monitor.NeedsReconcile, 'Restart recovery did not complete');
    Require(not Monitor.Observe(Stats), 'Stable generations generated false recovery');
  finally
    Monitor.Free;
  end;
end;

begin
  try
    Check;
    CheckMapping;
    CheckRuntimeRecovery;
    CheckRetryLimit;
    CheckBackoff;
    CheckAccessDenied;
    Writeln('PASS: ETW loss, health recovery, transport restart, backoff and retry policy');
  except
    on E: Exception do begin Writeln(ErrOutput, 'FAIL: ', E.Message); ExitCode := 1; end;
  end;
end.
