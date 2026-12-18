// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeProcesses.Monitoring.Subscriptions;

interface

uses
  System.SysUtils, System.Classes, System.SyncObjs, System.Generics.Collections, Winapi.Windows,
  NativeProcesses.Monitoring.Observations;

type
  INativeProcessActivitySubscriber = interface
    ['{EB6DDCC9-45D5-45E0-8884-21C32A922599}']
    procedure Observe(const AObservation: TNativeProcessObservation);
  end;

  TNativeActivityFilter = record
    HasProcessId: Boolean;
    ProcessId: NativeUInt;
    HasCreateTime: Boolean;
    CreateTime: Int64;
    HasThreadId: Boolean;
    ThreadId: Cardinal;
    HasKindFilter: Boolean;
    Kinds: set of TNativeObservationKind;
    class function All: TNativeActivityFilter; static;
    function Matches(const AObservation: TNativeProcessObservation): Boolean;
  end;

  TNativeActivitySubscription = record
    Subscriber: INativeProcessActivitySubscriber;
    Filter: TNativeActivityFilter;
  end;

  TNativeActivityDispatchStats = record
    Subscribers: Integer;
    Delivered: UInt64;
    FilteredOut: UInt64;
    HandlerFailures: UInt64;
    DispatchBatches: UInt64;
    QueuePending: Integer;
    QueueDropped: UInt64;
    Running: Boolean;
    SubscriberQueuePending: Integer;
    SubscriberQueueDropped: UInt64;
    SubscriberQueueEvicted: UInt64;
  end;

  TNativeActivityDispatcher = class;
  TNativeActivitySubscriptionState = class;

  TNativeActivityDispatchThread = class(TThread)
  private
    FOwner: TNativeActivityDispatcher;
  protected
    procedure Execute; override;
  public
    constructor Create(AOwner: TNativeActivityDispatcher);
  end;

  TNativeActivitySubscriberThread = class(TThread)
  private
    FState: TNativeActivitySubscriptionState;
  protected
    procedure Execute; override;
  public
    constructor Create(AState: TNativeActivitySubscriptionState);
  end;

  TNativeActivitySubscriptionState = class
  private
    FOwner: TNativeActivityDispatcher;
    FSubscriber: INativeProcessActivitySubscriber;
    FFilter: TNativeActivityFilter;
    FQueue: TNativeProcessObservationQueue;
    FWorker: TNativeActivitySubscriberThread;
    procedure Execute(AWorker: TNativeActivitySubscriberThread);
  public
    constructor Create(AOwner: TNativeActivityDispatcher; const ASubscriber: INativeProcessActivitySubscriber; const AFilter: TNativeActivityFilter; ACapacity: Integer; ADropPolicy: TNativeObservationDropPolicy);
    destructor Destroy; override;
    procedure Start;
    procedure Stop;
    function IsWorkerThread: Boolean;
  end;

  TNativeActivityDispatcher = class
  private
    FQueue: TNativeProcessObservationQueue;
    FLock: TCriticalSection;
    FSubscribers: TList<TNativeActivitySubscriptionState>;
    FWorker: TNativeActivityDispatchThread;
    FStopping: Boolean;
    FStarting: Boolean;
    FSubscriberCapacity: Integer;
    FSubscriberDropPolicy: TNativeObservationDropPolicy;
    FDelivered: Int64;
    FFilteredOut: UInt64;
    FHandlerFailures: Int64;
    FDispatchBatches: UInt64;
    FRetiredSubscriberDrops: UInt64;
    FRetiredSubscriberEvictions: UInt64;
    procedure Execute(AWorker: TNativeActivityDispatchThread);
  public
    constructor Create(AQueue: TNativeProcessObservationQueue; APerSubscriberCapacity: Integer = 256; ADropPolicy: TNativeObservationDropPolicy = TNativeObservationDropPolicy.DropOldest);
    destructor Destroy; override;
    procedure Subscribe(const ASubscriber: INativeProcessActivitySubscriber); overload;
    procedure Subscribe(const ASubscriber: INativeProcessActivitySubscriber; const AFilter: TNativeActivityFilter); overload;
    procedure Unsubscribe(const ASubscriber: INativeProcessActivitySubscriber);
    procedure Start;
    procedure Stop;
    function Stats: TNativeActivityDispatchStats;
  end;

implementation

threadvar
  GNativeSubscriptionCallbackOwner: Pointer;

class function TNativeActivityFilter.All: TNativeActivityFilter;
begin
  Result := Default(TNativeActivityFilter);
end;

function TNativeActivityFilter.Matches(const AObservation: TNativeProcessObservation): Boolean;
begin
  Result := (not HasProcessId or (AObservation.Identity.ProcessId = ProcessId)) and
    (not HasCreateTime or (AObservation.Identity.CreateTime = CreateTime)) and
    (not HasThreadId or (AObservation.ThreadId = ThreadId)) and
    (not HasKindFilter or (AObservation.Kind in Kinds));
end;

constructor TNativeActivityDispatchThread.Create(AOwner: TNativeActivityDispatcher);
begin
  inherited Create(True);
  FreeOnTerminate := False;
  FOwner := AOwner;
end;

procedure TNativeActivityDispatchThread.Execute;
begin
  FOwner.Execute(Self);
end;

constructor TNativeActivitySubscriberThread.Create(AState: TNativeActivitySubscriptionState);
begin
  inherited Create(True);
  FreeOnTerminate := False;
  FState := AState;
end;

procedure TNativeActivitySubscriberThread.Execute;
begin
  FState.Execute(Self);
end;

constructor TNativeActivitySubscriptionState.Create(AOwner: TNativeActivityDispatcher; const ASubscriber: INativeProcessActivitySubscriber; const AFilter: TNativeActivityFilter; ACapacity: Integer; ADropPolicy: TNativeObservationDropPolicy);
begin
  inherited Create;
  FOwner := AOwner;
  FSubscriber := ASubscriber;
  FFilter := AFilter;
  FQueue := TNativeProcessObservationQueue.Create(ACapacity, ADropPolicy);
end;

destructor TNativeActivitySubscriptionState.Destroy;
begin
  Stop;
  FQueue.Free;
  inherited;
end;

procedure TNativeActivitySubscriptionState.Start;
begin
  if FWorker <> nil then raise Exception.Create('Subscriber worker already running');
  FQueue.Clear;
  FWorker := TNativeActivitySubscriberThread.Create(Self);
  try
    FWorker.Start;
  except
    FreeAndNil(FWorker);
    raise;
  end;
end;

procedure TNativeActivitySubscriptionState.Stop;
var
  Worker: TNativeActivitySubscriberThread;
begin
  Worker := FWorker;
  if Worker = nil then Exit;
  if IsWorkerThread then raise Exception.Create('Cannot stop subscriber from its callback');
  Worker.Terminate;
  FQueue.Wake;
  try
    Worker.WaitFor;
  finally
    FWorker := nil;
    Worker.Free;
    FQueue.Clear;
  end;
end;

function TNativeActivitySubscriptionState.IsWorkerThread: Boolean;
begin
  Result := (FWorker <> nil) and (FWorker.ThreadID = GetCurrentThreadId);
end;

procedure TNativeActivitySubscriptionState.Execute(AWorker: TNativeActivitySubscriberThread);
var
  Items: TArray<TNativeProcessObservation>;
  Item: TNativeProcessObservation;
begin
  while not AWorker.Terminated do
  begin
    if not FQueue.WaitForItems(100) then Continue;
    if AWorker.Terminated then Break;
    Items := FQueue.Drain(128);
    for Item in Items do
    begin
      if AWorker.Terminated then Break;
      GNativeSubscriptionCallbackOwner := Pointer(FOwner);
      try
        try
          FSubscriber.Observe(Item);
          TInterlocked.Increment(FOwner.FDelivered);
        except
          TInterlocked.Increment(FOwner.FHandlerFailures);
        end;
      finally
        GNativeSubscriptionCallbackOwner := nil;
      end;
    end;
  end;
end;

constructor TNativeActivityDispatcher.Create(AQueue: TNativeProcessObservationQueue; APerSubscriberCapacity: Integer; ADropPolicy: TNativeObservationDropPolicy);
begin
  inherited Create;
  if AQueue = nil then raise EArgumentNilException.Create('AQueue');
  if APerSubscriberCapacity < 1 then raise EArgumentOutOfRangeException.Create('APerSubscriberCapacity');
  FQueue := AQueue;
  FSubscriberCapacity := APerSubscriberCapacity;
  FSubscriberDropPolicy := ADropPolicy;
  FLock := TCriticalSection.Create;
  FSubscribers := TList<TNativeActivitySubscriptionState>.Create;
end;

destructor TNativeActivityDispatcher.Destroy;
var
  Entry: TNativeActivitySubscriptionState;
begin
  Stop;
  for Entry in FSubscribers do Entry.Free;
  FSubscribers.Free;
  FLock.Free;
  inherited;
end;

procedure TNativeActivityDispatcher.Subscribe(const ASubscriber: INativeProcessActivitySubscriber);
begin
  Subscribe(ASubscriber, TNativeActivityFilter.All);
end;

procedure TNativeActivityDispatcher.Subscribe(const ASubscriber: INativeProcessActivitySubscriber; const AFilter: TNativeActivityFilter);
var
  Entry: TNativeActivitySubscriptionState;
begin
  if ASubscriber = nil then raise EArgumentNilException.Create('ASubscriber');
  FLock.Acquire;
  try
    if FStarting or FStopping then raise Exception.Create('Dispatcher is changing state');
    for Entry in FSubscribers do
      if Entry.FSubscriber = ASubscriber then
      begin
        Entry.FFilter := AFilter;
        Exit;
      end;
    Entry := TNativeActivitySubscriptionState.Create(Self, ASubscriber, AFilter, FSubscriberCapacity, FSubscriberDropPolicy);
    try
      if FWorker <> nil then Entry.Start;
      FSubscribers.Add(Entry);
    except
      Entry.Free;
      raise;
    end;
  finally
    FLock.Release;
  end;
end;

procedure TNativeActivityDispatcher.Unsubscribe(const ASubscriber: INativeProcessActivitySubscriber);
var
  I: Integer;
  Entry: TNativeActivitySubscriptionState;
  QueueStats: TNativeObservationStatistics;
begin
  if GNativeSubscriptionCallbackOwner = Pointer(Self) then raise Exception.Create('Unsubscribe is not allowed inside a subscriber callback');
  Entry := nil;
  FLock.Acquire;
  try
    if FStarting or FStopping then raise Exception.Create('Dispatcher is changing state');
    for I := FSubscribers.Count - 1 downto 0 do
      if FSubscribers[I].FSubscriber = ASubscriber then
      begin
        Entry := FSubscribers[I];
        FSubscribers.Delete(I);
        Break;
      end;
  finally
    FLock.Release;
  end;
  if Entry = nil then Exit;
  try
    Entry.Stop;
  finally
    QueueStats := Entry.FQueue.Snapshot;
    FLock.Acquire;
    try
      Inc(FRetiredSubscriberDrops, QueueStats.Dropped);
      Inc(FRetiredSubscriberEvictions, QueueStats.Evicted);
    finally
      FLock.Release;
    end;
    Entry.Free;
  end;
end;

procedure TNativeActivityDispatcher.Start;
var
  Entries: TArray<TNativeActivitySubscriptionState>;
  Entry: TNativeActivitySubscriptionState;
  Worker: TNativeActivityDispatchThread;
begin
  FLock.Acquire;
  try
    if (FWorker <> nil) or FStarting or FStopping then raise Exception.Create('Activity dispatcher is already running or changing state');
    FStarting := True;
    Entries := FSubscribers.ToArray;
  finally
    FLock.Release;
  end;
  Worker := nil;
  try
    for Entry in Entries do Entry.Start;
    Worker := TNativeActivityDispatchThread.Create(Self);
    Worker.Start;
    FLock.Acquire;
    try
      FWorker := Worker;
      FStarting := False;
    finally
      FLock.Release;
    end;
  except
    if Worker <> nil then
    begin
      Worker.Terminate;
      FQueue.Wake;
      Worker.WaitFor;
      Worker.Free;
    end;
    for Entry in Entries do Entry.Stop;
    FLock.Acquire;
    try
      FStarting := False;
    finally
      FLock.Release;
    end;
    raise;
  end;
end;

procedure TNativeActivityDispatcher.Stop;
var
  Worker: TNativeActivityDispatchThread;
  Entries: TArray<TNativeActivitySubscriptionState>;
  Entry: TNativeActivitySubscriptionState;
begin
  if GNativeSubscriptionCallbackOwner = Pointer(Self) then raise Exception.Create('Cannot stop dispatcher from subscriber callback');
  FLock.Acquire;
  try
    if FStarting or FStopping then raise Exception.Create('Activity dispatcher is already changing state');
    Worker := FWorker;
    if Worker = nil then Exit;
    if Worker.ThreadID = GetCurrentThreadId then raise Exception.Create('Cannot stop dispatcher from dispatch thread');
    FStopping := True;
    Entries := FSubscribers.ToArray;
    Worker.Terminate;
  finally
    FLock.Release;
  end;
  FQueue.Wake;
  try
    Worker.WaitFor;
    for Entry in Entries do Entry.Stop;
  finally
    FLock.Acquire;
    try
      FWorker := nil;
      FStopping := False;
    finally
      FLock.Release;
    end;
    Worker.Free;
  end;
end;

procedure TNativeActivityDispatcher.Execute(AWorker: TNativeActivityDispatchThread);
var
  Items: TArray<TNativeProcessObservation>;
  Entry: TNativeActivitySubscriptionState;
  Item: TNativeProcessObservation;
begin
  while not AWorker.Terminated do
  begin
    if not FQueue.WaitForItems(100) then Continue;
    if AWorker.Terminated then Break;
    Items := FQueue.Drain(256);
    if Length(Items) = 0 then Continue;
    FLock.Acquire;
    try
      Inc(FDispatchBatches);
      for Item in Items do
        for Entry in FSubscribers do
          if Entry.FFilter.Matches(Item) then Entry.FQueue.TryAdd(Item)
          else Inc(FFilteredOut);
    finally
      FLock.Release;
    end;
  end;
end;

function TNativeActivityDispatcher.Stats: TNativeActivityDispatchStats;
var
  QueueStats: TNativeObservationStatistics;
  Entry: TNativeActivitySubscriptionState;
begin
  QueueStats := FQueue.Snapshot;
  Result := Default(TNativeActivityDispatchStats);
  FLock.Acquire;
  try
    Result.Subscribers := FSubscribers.Count;
    Result.Delivered := UInt64(TInterlocked.CompareExchange(FDelivered, Int64(0), Int64(0)));
    Result.FilteredOut := FFilteredOut;
    Result.HandlerFailures := UInt64(TInterlocked.CompareExchange(FHandlerFailures, Int64(0), Int64(0)));
    Result.DispatchBatches := FDispatchBatches;
    Result.QueuePending := QueueStats.Pending;
    Result.QueueDropped := QueueStats.Dropped;
    Result.Running := FWorker <> nil;
    Result.SubscriberQueueDropped := FRetiredSubscriberDrops;
    Result.SubscriberQueueEvicted := FRetiredSubscriberEvictions;
    for Entry in FSubscribers do
    begin
      QueueStats := Entry.FQueue.Snapshot;
      Inc(Result.SubscriberQueuePending, QueueStats.Pending);
      Inc(Result.SubscriberQueueDropped, QueueStats.Dropped);
      Inc(Result.SubscriberQueueEvicted, QueueStats.Evicted);
    end;
  finally
    FLock.Release;
  end;
end;

end.
