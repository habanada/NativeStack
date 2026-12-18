// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program SubscriptionTests;

{$APPTYPE CONSOLE}

uses
  NativeProcesses.NtApi.Buffer in '..\NativeProcesses\src\NativeProcesses.NtApi.Buffer.pas',
  NativeProcesses.NtApi.Provider in '..\NativeProcesses\src\NativeProcesses.NtApi.Provider.pas',
  NativeProcesses.NtApi.Types in '..\NativeProcesses\src\NativeProcesses.NtApi.Types.pas',
  NativeProcesses.Processes in '..\NativeProcesses\src\NativeProcesses.Processes.pas',
  Winapi.Windows, System.SysUtils, System.SyncObjs,
  NativeProcesses.Monitoring.Observations in '..\NativeProcesses\src\NativeProcesses.Monitoring.Observations.pas', NativeProcesses.Monitoring.Subscriptions in '..\NativeProcesses\src\NativeProcesses.Monitoring.Subscriptions.pas';

type
  TCounterSubscriber = class(TInterfacedObject, INativeProcessActivitySubscriber)
  private
    FCount: Integer;
    FFail: Boolean;
  public
    constructor Create(AFail: Boolean);
    procedure Observe(const AObservation: TNativeProcessObservation);
    function Count: Integer;
  end;

  TBlockingSubscriber = class(TInterfacedObject, INativeProcessActivitySubscriber)
  private
    FEntered: TEvent;
    FRelease: TEvent;
    FCount: Integer;
  public
    constructor Create;
    destructor Destroy; override;
    procedure Observe(const AObservation: TNativeProcessObservation);
    function WaitUntilEntered(ATimeoutMs: Cardinal): Boolean;
    procedure Release;
    function Count: Integer;
  end;

constructor TCounterSubscriber.Create(AFail: Boolean);
begin
  inherited Create;
  FFail := AFail;
end;

procedure TCounterSubscriber.Observe(const AObservation: TNativeProcessObservation);
begin
  TInterlocked.Increment(FCount);
  if FFail then raise Exception.Create('Subscriber failure');
end;

function TCounterSubscriber.Count: Integer;
begin
  Result := TInterlocked.CompareExchange(FCount, 0, 0);
end;

constructor TBlockingSubscriber.Create;
begin
  inherited Create;
  FEntered := TEvent.Create(nil, True, False, '');
  FRelease := TEvent.Create(nil, True, False, '');
end;

destructor TBlockingSubscriber.Destroy;
begin
  FRelease.Free;
  FEntered.Free;
  inherited;
end;

procedure TBlockingSubscriber.Observe(const AObservation: TNativeProcessObservation);
begin
  TInterlocked.Increment(FCount);
  FEntered.SetEvent;
  FRelease.WaitFor(10000);
end;

function TBlockingSubscriber.WaitUntilEntered(ATimeoutMs: Cardinal): Boolean;
begin
  Result := FEntered.WaitFor(ATimeoutMs) = TWaitResult.wrSignaled;
end;

procedure TBlockingSubscriber.Release;
begin
  FRelease.SetEvent;
end;

function TBlockingSubscriber.Count: Integer;
begin
  Result := TInterlocked.CompareExchange(FCount, 0, 0);
end;

procedure Require(AValue: Boolean; const AMessage: string);
begin
  if not AValue then raise Exception.Create(AMessage);
end;

procedure Check;
var
  Queue: TNativeProcessObservationQueue;
  Dispatcher: TNativeActivityDispatcher;
  GoodObject, FailObject: TCounterSubscriber;
  Good, Failing: INativeProcessActivitySubscriber;
  Observation: TNativeProcessObservation;
  Deadline: UInt64;
  Stats: TNativeActivityDispatchStats;
begin
  Queue := TNativeProcessObservationQueue.Create(2);
  try
    Require(not Queue.WaitForItems(0), 'Empty queue incorrectly signaled');
    Dispatcher := TNativeActivityDispatcher.Create(Queue);
    try
      GoodObject := TCounterSubscriber.Create(False);
      FailObject := TCounterSubscriber.Create(True);
      Good := GoodObject;
      Failing := FailObject;
      Dispatcher.Subscribe(Failing);
      Dispatcher.Subscribe(Good);
      Dispatcher.Start;
      try
        Observation := Default(TNativeProcessObservation);
        Observation.ThreadId := 7;
        Require(Queue.TryAdd(Observation), 'Queue rejected event');
        Deadline := GetTickCount64 + 3000;
        while (GoodObject.Count = 0) and (GetTickCount64 < Deadline) do Sleep(5);
        Require(GoodObject.Count = 1, 'Subscriber was not invoked');
      finally
        Dispatcher.Stop;
      end;
      Stats := Dispatcher.Stats;
      Require((Stats.Subscribers = 2) and (Stats.Delivered = 1) and
        (Stats.HandlerFailures = 1) and (Stats.DispatchBatches >= 1) and not Stats.Running,
        'Handler isolation or stop failed');
      Dispatcher.Unsubscribe(Failing);
      Dispatcher.Unsubscribe(Good);
      Require(Dispatcher.Stats.Subscribers = 0, 'Unsubscribe failed');
    finally
      Dispatcher.Free;
    end;
  finally
    Queue.Free;
  end;
end;

procedure CheckSlowSubscriberAndStress;
var
  Queue: TNativeProcessObservationQueue;
  Dispatcher: TNativeActivityDispatcher;
  BlockingObject: TBlockingSubscriber;
  FastObject: TCounterSubscriber;
  Blocking, Fast: INativeProcessActivitySubscriber;
  Observation: TNativeProcessObservation;
  Deadline: UInt64;
  Stats: TNativeActivityDispatchStats;
  I, FastBeforeUnsubscribe: Integer;
begin
  Queue := TNativeProcessObservationQueue.Create(1024, TNativeObservationDropPolicy.DropOldest);
  try
    Dispatcher := TNativeActivityDispatcher.Create(Queue, 8, TNativeObservationDropPolicy.DropOldest);
    try
      BlockingObject := TBlockingSubscriber.Create;
      Blocking := BlockingObject;
      FastObject := TCounterSubscriber.Create(False);
      Fast := FastObject;
      Dispatcher.Subscribe(Blocking);
      Dispatcher.Subscribe(Fast);
      Dispatcher.Start;
      try
        Observation := Default(TNativeProcessObservation);
        Require(Queue.TryAdd(Observation), 'Initial observation rejected');
        Require(BlockingObject.WaitUntilEntered(3000), 'Slow subscriber did not start');
        for I := 1 to 100000 do
        begin
          Observation.ThreadId := I;
          Require(Queue.TryAdd(Observation), 'Input queue rejected newest observation');
        end;
        Deadline := GetTickCount64 + 5000;
        while ((FastObject.Count < 2) or (Dispatcher.Stats.SubscriberQueueDropped = 0)) and (GetTickCount64 < Deadline) do Sleep(5);
        Stats := Dispatcher.Stats;
        Require(FastObject.Count >= 2, 'Slow subscriber blocked independent fast subscriber');
        Require(Stats.SubscriberQueueDropped > 0, 'Slow subscriber overflow was not tracked');
        Require((Stats.SubscriberQueuePending <= 16) and (Stats.QueuePending <= 1024), 'Unbounded queue growth');
        Dispatcher.Unsubscribe(Fast);
        FastBeforeUnsubscribe := FastObject.Count;
        Require(Queue.TryAdd(Observation), 'Queue rejected observation after unsubscribe');
        Sleep(50);
        Require(FastObject.Count = FastBeforeUnsubscribe, 'Callback after unsubscribe');
      finally
        BlockingObject.Release;
        Dispatcher.Stop;
      end;
      Stats := Dispatcher.Stats;
      Require((not Stats.Running) and (Stats.SubscriberQueuePending = 0), 'Subscriber worker remained active after stop');
      Require(BlockingObject.Count >= 1, 'Slow subscriber did not receive any observation');
    finally
      Dispatcher.Free;
    end;
  finally
    Queue.Free;
  end;
end;

procedure CheckRestartCycles;
var
  Queue: TNativeProcessObservationQueue;
  Dispatcher: TNativeActivityDispatcher;
  SubscriberObject: TCounterSubscriber;
  Subscriber: INativeProcessActivitySubscriber;
  Observation: TNativeProcessObservation;
  Deadline: UInt64;
  I: Integer;
begin
  Queue := TNativeProcessObservationQueue.Create(8);
  try
    Dispatcher := TNativeActivityDispatcher.Create(Queue, 8);
    try
      SubscriberObject := TCounterSubscriber.Create(False);
      Subscriber := SubscriberObject;
      Dispatcher.Subscribe(Subscriber);
      Observation := Default(TNativeProcessObservation);
      for I := 1 to 100 do
      begin
        Dispatcher.Start;
        try
          Observation.ThreadId := I;
          Require(Queue.TryAdd(Observation), 'Queue rejected restart observation');
          Deadline := GetTickCount64 + 3000;
          while (SubscriberObject.Count < I) and (GetTickCount64 < Deadline) do Sleep(1);
          Require(SubscriberObject.Count = I, 'Restart cycle lost or duplicated observation');
        finally
          Dispatcher.Stop;
        end;
        Require(not Dispatcher.Stats.Running, 'Dispatcher remained active after restart cycle');
      end;
      Require(Dispatcher.Stats.Delivered = 100, 'Restart delivery statistics incorrect');
    finally
      Dispatcher.Free;
    end;
  finally
    Queue.Free;
  end;
end;

begin
  try
    Check;
    CheckSlowSubscriberAndStress;
    CheckRestartCycles;
    Writeln('PASS: independent subscriber workers, bounded 100k-event overload and 100 restart cycles');
  except
    on E: Exception do begin Writeln(ErrOutput, 'FAIL: ', E.Message); ExitCode := 1; end;
  end;
end.
