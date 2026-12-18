// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program SubscriptionFilterTests;

{$APPTYPE CONSOLE}

uses
  NativeProcesses.NtApi.Buffer in '..\NativeProcesses\src\NativeProcesses.NtApi.Buffer.pas',
  NativeProcesses.NtApi.Provider in '..\NativeProcesses\src\NativeProcesses.NtApi.Provider.pas',
  NativeProcesses.NtApi.Types in '..\NativeProcesses\src\NativeProcesses.NtApi.Types.pas',
  NativeProcesses.Processes in '..\NativeProcesses\src\NativeProcesses.Processes.pas',
  Winapi.Windows, System.SysUtils, System.SyncObjs,
  NativeProcesses.Monitoring.Observations in '..\NativeProcesses\src\NativeProcesses.Monitoring.Observations.pas', NativeProcesses.Monitoring.Subscriptions in '..\NativeProcesses\src\NativeProcesses.Monitoring.Subscriptions.pas';

type
  TCountingSubscriber = class(TInterfacedObject, INativeProcessActivitySubscriber)
  private
    FCount: Integer;
  public
    procedure Observe(const AObservation: TNativeProcessObservation);
    function Count: Integer;
  end;

procedure TCountingSubscriber.Observe(const AObservation: TNativeProcessObservation);
begin
  TInterlocked.Increment(FCount);
end;

function TCountingSubscriber.Count: Integer;
begin
  Result := TInterlocked.CompareExchange(FCount, 0, 0);
end;

procedure Require(AValue: Boolean; const AMessage: string);
begin
  if not AValue then raise Exception.Create(AMessage);
end;

procedure Check;
var
  Queue, SmallQueue: TNativeProcessObservationQueue;
  Dispatcher: TNativeActivityDispatcher;
  SubscriberObject: TCountingSubscriber;
  Subscriber: INativeProcessActivitySubscriber;
  Filter: TNativeActivityFilter;
  Item: TNativeProcessObservation;
  Items: TArray<TNativeProcessObservation>;
  Deadline: UInt64;
  Stats: TNativeActivityDispatchStats;
begin
  SmallQueue := TNativeProcessObservationQueue.Create(2, TNativeObservationDropPolicy.DropOldest);
  try
    Item := Default(TNativeProcessObservation);
    Item.ThreadId := 1;
    Require(SmallQueue.TryAdd(Item), 'First event rejected');
    Item.ThreadId := 2;
    Require(SmallQueue.TryAdd(Item), 'Second event rejected');
    Item.ThreadId := 3;
    Require(SmallQueue.TryAdd(Item), 'DropOldest must accept newest event');
    Items := SmallQueue.Drain;
    Require((Length(Items) = 2) and (Items[0].ThreadId = 2) and (Items[1].ThreadId = 3), 'DropOldest ordering incorrect');
    Require((SmallQueue.Snapshot.Dropped = 1) and (SmallQueue.Snapshot.Evicted = 1), 'Eviction counters incorrect');
  finally
    SmallQueue.Free;
  end;
  Queue := TNativeProcessObservationQueue.Create(8);
  try
    Dispatcher := TNativeActivityDispatcher.Create(Queue);
    try
      SubscriberObject := TCountingSubscriber.Create;
      Subscriber := SubscriberObject;
      Filter := TNativeActivityFilter.All;
      Filter.HasProcessId := True;
      Filter.ProcessId := 42;
      Filter.HasCreateTime := True;
      Filter.CreateTime := 100;
      Filter.HasKindFilter := True;
      Filter.Kinds := [TNativeObservationKind.ImageLoad];
      Dispatcher.Subscribe(Subscriber, Filter);
      Dispatcher.Start;
      try
        Item := Default(TNativeProcessObservation);
        Item.Identity.ProcessId := 42;
        Item.Identity.CreateTime := 100;
        Item.Kind := TNativeObservationKind.ImageLoad;
        Require(Queue.TryAdd(Item), 'Matching event rejected');
        Item.Identity.CreateTime := 200;
        Require(Queue.TryAdd(Item), 'Generation filter input rejected');
        Item.Identity.CreateTime := 100;
        Item.Kind := TNativeObservationKind.ThreadStart;
        Require(Queue.TryAdd(Item), 'Kind filter input rejected');
        Deadline := GetTickCount64 + 3000;
        while (Dispatcher.Stats.Delivered + Dispatcher.Stats.FilteredOut < 3) and (GetTickCount64 < Deadline) do Sleep(5);
      finally
        Dispatcher.Stop;
      end;
      Stats := Dispatcher.Stats;
      Require((Stats.Delivered = 1) and (Stats.FilteredOut = 2), 'Subscription filtering incorrect');
      Require(SubscriberObject.Count = 1, 'Filtered subscriber received wrong events');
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
    Writeln('PASS: subscription filters and DropOldest backpressure');
  except
    on E: Exception do begin Writeln(ErrOutput, 'FAIL: ', E.Message); ExitCode := 1; end;
  end;
end.
