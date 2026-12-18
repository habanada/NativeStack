// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program PipelineFanoutTests;

{$APPTYPE CONSOLE}

uses
  NativeProcesses.Monitoring.Etw in '..\NativeProcesses\src\NativeProcesses.Monitoring.Etw.pas',
  NativeProcesses.Monitoring.EtwActivity in '..\NativeProcesses\src\NativeProcesses.Monitoring.EtwActivity.pas',
  NativeProcesses.Monitoring.EtwIo in '..\NativeProcesses\src\NativeProcesses.Monitoring.EtwIo.pas',
  NativeProcesses.Monitoring.Health in '..\NativeProcesses\src\NativeProcesses.Monitoring.Health.pas',
  NativeProcesses.Monitoring.Images in '..\NativeProcesses\src\NativeProcesses.Monitoring.Images.pas',
  NativeProcesses.Monitoring.Io in '..\NativeProcesses\src\NativeProcesses.Monitoring.Io.pas',
  NativeProcesses.Monitoring.Metrics in '..\NativeProcesses\src\NativeProcesses.Monitoring.Metrics.pas',
  NativeProcesses.Monitoring.ThreadMetrics in '..\NativeProcesses\src\NativeProcesses.Monitoring.ThreadMetrics.pas',
  NativeProcesses.Monitoring.Threads in '..\NativeProcesses\src\NativeProcesses.Monitoring.Threads.pas',
  NativeProcesses.Monitoring.TraceHealth in '..\NativeProcesses\src\NativeProcesses.Monitoring.TraceHealth.pas',
  NativeProcesses.NtApi.Buffer in '..\NativeProcesses\src\NativeProcesses.NtApi.Buffer.pas',
  NativeProcesses.NtApi.Provider in '..\NativeProcesses\src\NativeProcesses.NtApi.Provider.pas',
  NativeProcesses.NtApi.Types in '..\NativeProcesses\src\NativeProcesses.NtApi.Types.pas',
  NativeTrace.Consumer in '..\NativeTrace\src\NativeTrace.Consumer.pas',
  NativeTrace.Events in '..\NativeTrace\src\NativeTrace.Events.pas',
  NativeTrace.ExtendedData in '..\NativeTrace\src\NativeTrace.ExtendedData.pas',
  NativeTrace.KernelActivity in '..\NativeTrace\src\NativeTrace.KernelActivity.pas',
  NativeTrace.KernelIo in '..\NativeTrace\src\NativeTrace.KernelIo.pas',
  NativeTrace.KernelProcess in '..\NativeTrace\src\NativeTrace.KernelProcess.pas',
  NativeTrace.Properties in '..\NativeTrace\src\NativeTrace.Properties.pas',
  NativeTrace.ResourceEvents,
  NativeTrace.Queue in '..\NativeTrace\src\NativeTrace.Queue.pas',
  NativeTrace.Records in '..\NativeTrace\src\NativeTrace.Records.pas',
  NativeTrace.RecordView in '..\NativeTrace\src\NativeTrace.RecordView.pas',
  NativeTrace.SchemaCache in '..\NativeTrace\src\NativeTrace.SchemaCache.pas',
  NativeTrace.Session in '..\NativeTrace\src\NativeTrace.Session.pas',
  NativeTrace.Tdh in '..\NativeTrace\src\NativeTrace.Tdh.pas',
  NativeTrace.WinApi in '..\NativeTrace\src\NativeTrace.WinApi.pas',
  Winapi.Windows, System.SysUtils, System.SyncObjs,
  NativeProcesses.Processes in '..\NativeProcesses\src\NativeProcesses.Processes.pas', NativeProcesses.Snapshots in '..\NativeProcesses\src\NativeProcesses.Snapshots.pas',
  NativeProcesses.Monitoring.Coordinator in '..\NativeProcesses\src\NativeProcesses.Monitoring.Coordinator.pas', NativeProcesses.Monitoring.State in '..\NativeProcesses\src\NativeProcesses.Monitoring.State.pas',
  NativeProcesses.Monitoring.Pipeline in '..\NativeProcesses\src\NativeProcesses.Monitoring.Pipeline.pas', NativeProcesses.Monitoring.Observations in '..\NativeProcesses\src\NativeProcesses.Monitoring.Observations.pas',
  NativeProcesses.Monitoring.Subscriptions in '..\NativeProcesses\src\NativeProcesses.Monitoring.Subscriptions.pas';

type
  TEmptySnapshot = class(TInterfacedObject, INativeProcessSnapshotSource)
  public
    function Capture: TNativeSystemSnapshot;
  end;

  TSubscriber = class(TInterfacedObject, INativeProcessActivitySubscriber)
  private
    FCount: Integer;
  public
    procedure Observe(const AObservation: TNativeProcessObservation);
    function Count: Integer;
  end;

function TEmptySnapshot.Capture: TNativeSystemSnapshot;
begin
  Result := Default(TNativeSystemSnapshot);
end;

procedure TSubscriber.Observe(const AObservation: TNativeProcessObservation);
begin
  TInterlocked.Increment(FCount);
end;

function TSubscriber.Count: Integer;
begin
  Result := TInterlocked.CompareExchange(FCount, 0, 0);
end;

procedure Require(AValue: Boolean; const AMessage: string);
begin
  if not AValue then raise Exception.Create(AMessage);
end;

procedure Check;
var
  Coordinator: TNativeProcessCoordinator;
  Pipeline: TNativeProcessTracePipeline;
  Source: INativeProcessSnapshotSource;
  ObserverObj: TSubscriber;
  Observer: INativeProcessActivitySubscriber;
  ProcessInfo: TNativeProcessInfo;
  Change: TNativeProcessChange;
  Item: TNativeProcessObservation;
  Items: TArray<TNativeProcessObservation>;
  Diagnostics: TNativePipelineDiagnostics;
  Deadline: UInt64;
begin
  Source := TEmptySnapshot.Create;
  Coordinator := TNativeProcessCoordinator.Create(Source, 2);
  try
    ProcessInfo := Default(TNativeProcessInfo);
    ProcessInfo.ProcessId := 42;
    ProcessInfo.CreateTime := 100;
    Require(Coordinator.StartProcess(ProcessInfo, Change), 'Failed to create monitored process');
    Pipeline := TNativeProcessTracePipeline.Create(Coordinator, False, 8);
    try
      ObserverObj := TSubscriber.Create;
      Observer := ObserverObj;
      Pipeline.Subscribe(Observer);
      Pipeline.StartSubscriptions;
      try
        Item := Default(TNativeProcessObservation);
        Item.Identity.ProcessId := 42;
        Item.Identity.CreateTime := 100;
        Item.Kind := TNativeObservationKind.ThreadStart;
        Item.ThreadId := 7;
        Require(Pipeline.AcceptObservation(Item), 'Observation rejected');
        Item.Identity.CreateTime := 200;
        Require(not Pipeline.AcceptObservation(Item), 'Stale PID generation was accepted');
        Deadline := GetTickCount64 + 3000;
        while (ObserverObj.Count < 1) and (GetTickCount64 < Deadline) do Sleep(5);
        Require(ObserverObj.Count = 1, 'Subscriber did not receive observation');
        Items := Pipeline.DrainObservations;
        Require((Length(Items) = 1) and (Items[0].ThreadId = 7), 'Manual drain competed with subscription worker');
        Require(Pipeline.SubscriptionStats.Delivered = 1, 'Subscription stats incorrect');
        Diagnostics := Pipeline.Diagnostics;
        Require(not Diagnostics.TraceAvailable, 'Trace health claimed without ETW transport');
        Require((Diagnostics.Observations.Accepted = 1) and (Diagnostics.Observations.Pending = 0), 'Observation telemetry incorrect');
        Require((Diagnostics.Subscriptions.Delivered = 1) and (Diagnostics.Subscriptions.Subscribers = 1), 'Subscriber telemetry incorrect');
        Require((Diagnostics.DecodeCalls = 0) and (Diagnostics.SchemaFailures = 0) and (Diagnostics.PropertyFailures = 0), 'Unexpected decoder activity');
        Require(Diagnostics.SchemaCache.Entries = 0, 'Unexpected schema cache contents');
      finally
        Pipeline.StopSubscriptions;
      end;
    finally
      Pipeline.Free;
    end;
  finally
    Coordinator.Free;
  end;
end;

procedure CheckFileIoBurst;
var
  Coordinator: TNativeProcessCoordinator;
  Pipeline: TNativeProcessTracePipeline;
  Info: TNativeProcessInfo;
  Thread: TNativeThreadInfo;
  Change: TNativeProcessChange;
  NameEvent, Event: TNativeTraceEvent;
  Items: TArray<TNativeProcessObservation>;
  Diagnostics: TNativePipelineDiagnostics;
  Key, Obj, Offset: UInt64;
  Tid, Size: Cardinal;
  Name: string;
  I: Integer;
begin
  Coordinator := TNativeProcessCoordinator.Create(TEmptySnapshot.Create, 2);
  try
    Info := Default(TNativeProcessInfo);
    Info.ProcessId := 42;
    Info.CreateTime := 100;
    Require(Coordinator.StartProcess(Info, Change), 'File burst process fixture');
    Thread := Default(TNativeThreadInfo);
    Thread.Identity.ProcessId := 42;
    Thread.Identity.CreateTime := 100;
    Thread.ThreadId := 77;
    Thread.CreateTime := 101;
    Coordinator.Threads.Reconcile([Thread]);
    Pipeline := TNativeProcessTracePipeline.Create(Coordinator, False, 64, True);
    try
      Name := '\Device\burst.txt';
      Key := $55556666;
      Obj := $33334444;
      Offset := UInt64($100000000);
      Tid := 77;
      Size := 4096;
      NameEvent := Default(TNativeTraceEvent);
      NameEvent.ProviderId := NativeTraceFileIoGuid;
      NameEvent.Descriptor.Version := 2;
      NameEvent.HeaderFlags := $0140;
      SetLength(NameEvent.UserData, 8 + (Length(Name) + 1) * 2);
      Move(Key, NameEvent.UserData[0], 8);
      Move(PWideChar(Name)^, NameEvent.UserData[8], Length(Name) * 2);
      Require(not Pipeline.Consume(NameEvent), 'File name emitted as observation');
      Event := Default(TNativeTraceEvent);
      Event.ProviderId := NativeTraceFileIoGuid;
      Event.Descriptor.Version := 3;
      Event.HeaderFlags := $0140;
      Event.ProcessId := 4;
      Event.ThreadId := 999;
      SetLength(Event.UserData, 44);
      Move(Offset, Event.UserData[0], 8);
      Move(Obj, Event.UserData[16], 8);
      Move(Key, Event.UserData[24], 8);
      Move(Tid, Event.UserData[32], 4);
      Move(Size, Event.UserData[36], 4);
      for I := 0 to 99999 do
      begin
        Event.Descriptor.Opcode := 67 + (I mod 2);
        Require(Pipeline.Consume(Event), 'File burst issuer rejected');
      end;
      Diagnostics := Pipeline.Diagnostics;
      Require((Diagnostics.FileIoFastPathEvents = 100000) and (Diagnostics.FileNameFastPathEvents = 1) and
        (Diagnostics.DecodeCalls = 0), 'File burst reached TDH or lost direct-path accounting');
      Require(Length(Coordinator.Io.Flush(1000)) = 0, 'File observations counted again as physical disk traffic');
      Require((Diagnostics.Observations.Pending = 64) and (Diagnostics.Observations.Dropped = 99936),
        'File burst overflow hidden or queue unbounded');
      Items := Pipeline.DrainObservations;
      Require(Length(Items) = 64, 'File burst drain count');
      for I := 0 to High(Items) do
      begin
        Require((Items[I].Identity.ProcessId = 42) and (Items[I].Identity.CreateTime = 100) and
          (Items[I].ThreadId = 77) and (Items[I].Description = Name) and Items[I].NameFromCache and
          (Items[I].Size = Size) and (Items[I].ResourceOffset = Offset), 'File burst detail mismatch');
        if I mod 2 = 0 then Require(Items[I].Kind = TNativeObservationKind.FileRead, 'File read FIFO order')
        else Require(Items[I].Kind = TNativeObservationKind.FileWrite, 'File write FIFO order');
      end;
      Pipeline.ResetResourceNames;
      Require(Pipeline.Consume(Event), 'Post-reset file IO rejected');
      Items := Pipeline.DrainObservations;
      Require((Length(Items) = 1) and not Items[0].NameFromCache and
        (Items[0].Description = ''), 'File name survived loss reset');
      Name := '\Device\object-burst.txt';
      NameEvent.Descriptor.Version := 3;
      NameEvent.Descriptor.Opcode := 64;
      NameEvent.UserData := nil;
      SetLength(NameEvent.UserData, 32 + (Length(Name) + 1) * 2);
      Move(Obj, NameEvent.UserData[8], 8);
      Move(Tid, NameEvent.UserData[16], 4);
      Move(PWideChar(Name)^, NameEvent.UserData[32], Length(Name) * 2);
      Require(not Pipeline.Consume(NameEvent), 'File open emitted as observation');
      Require(Pipeline.Consume(Event), 'File IO after object open rejected');
      Items := Pipeline.DrainObservations;
      Require((Length(Items) = 1) and Items[0].NameFromObjectCache and
        (Items[0].Description = Name), 'Object-name provenance lost in pipeline');
      Diagnostics := Pipeline.Diagnostics;
      Require((Diagnostics.FileLifecycleFastPathEvents = 1) and
        (Diagnostics.ResourceNames.ObjectHits = 1) and (Diagnostics.DecodeCalls = 0), 'Lifecycle pipeline telemetry incorrect');
      NameEvent.Descriptor.Opcode := 71;
      NameEvent.TimeStamp := 10;
      NameEvent.UserData := nil;
      SetLength(NameEvent.UserData, 40);
      Move(Obj, NameEvent.UserData[8], 8);
      Move(Key, NameEvent.UserData[16], 8);
      Require(not Pipeline.Consume(NameEvent), 'Rename attempt emitted as completed IO');
      Event.TimeStamp := 11;
      Require(Pipeline.Consume(Event), 'IO after rename rejected');
      Items := Pipeline.DrainObservations;
      Require((Length(Items) = 1) and not Items[0].NameFromCache and
        (Items[0].Description = ''), 'Rename retained an old object or key name');
      Diagnostics := Pipeline.Diagnostics;
      Require((Diagnostics.FileMutationFastPathEvents = 1) and
        (Diagnostics.ResourceNames.MutationEvents = 1) and (Diagnostics.DecodeCalls = 0), 'Mutation pipeline telemetry incorrect');
      NameEvent.Descriptor.Opcode := 64;
      NameEvent.UserData := nil;
      SetLength(NameEvent.UserData, 32 + (Length(Name) + 1) * 2);
      Move(Obj, NameEvent.UserData[8], 8);
      Move(Tid, NameEvent.UserData[16], 4);
      Move(PWideChar(Name)^, NameEvent.UserData[32], Length(Name) * 2);
      NameEvent.TimeStamp := 9;
      Require(not Pipeline.Consume(NameEvent), 'Late open emitted as IO');
      Require(Pipeline.Consume(Event), 'IO after late open rejected');
      Items := Pipeline.DrainObservations;
      Require((Length(Items) = 1) and not Items[0].NameFromCache, 'Late open resurrected a stale path');
      NameEvent.TimeStamp := 12;
      Require(not Pipeline.Consume(NameEvent), 'Fresh open emitted as IO');
      Event.TimeStamp := 13;
      Require(Pipeline.Consume(Event), 'IO after fresh open rejected');
      Items := Pipeline.DrainObservations;
      Require((Length(Items) = 1) and Items[0].NameFromObjectCache and
        (Items[0].Description = Name), 'Fresh open did not restore name resolution');
    finally Pipeline.Free; end;
  finally Coordinator.Free; end;
end;

procedure CheckClassicDelivery;
var
  Coordinator: TNativeProcessCoordinator;
  Pipeline: TNativeProcessTracePipeline;
  ProcessInfo: TNativeProcessInfo;
  Change: TNativeProcessChange;
  Event: TNativeTraceEvent;
  Items: TArray<TNativeProcessObservation>;
  Address, ImageSize: UInt64;
  Pid, Tid: Cardinal;
  Name: string;
  Diagnostics: TNativePipelineDiagnostics;
begin
  Coordinator := TNativeProcessCoordinator.Create(TEmptySnapshot.Create, 2);
  try
    ProcessInfo := Default(TNativeProcessInfo);
    ProcessInfo.ProcessId := 42;
    ProcessInfo.CreateTime := 100;
    Require(Coordinator.StartProcess(ProcessInfo, Change), 'Classic fixture process');
    Pipeline := TNativeProcessTracePipeline.Create(Coordinator);
    try
      Event := Default(TNativeTraceEvent);
      Event.ProviderId := NativeTraceClassicThreadGuid;
      Event.Descriptor.Version := 3;
      Event.Descriptor.Opcode := 2;
      Event.HeaderFlags := $0100 or $0040;
      Event.ProcessId := 9999;
      SetLength(Event.UserData, 72);
      Pid := 42;
      Tid := 77;
      Address := UInt64($1122334455667788);
      Move(Pid, Event.UserData[0], 4);
      Move(Tid, Event.UserData[4], 4);
      Move(Address, Event.UserData[48], 8);
      Require(Pipeline.Consume(Event), 'Classic thread delivery failed');
      Event.ProviderId := NativeTraceClassicImageGuid;
      Event.Descriptor.Opcode := 10;
      Name := '\Device\fixture.dll';
      Event.UserData := nil;
      SetLength(Event.UserData, 56 + (Length(Name) + 1) * 2);
      ImageSize := $1000;
      Move(Address, Event.UserData[0], 8);
      Move(ImageSize, Event.UserData[8], 8);
      Move(Pid, Event.UserData[16], 4);
      Move(PWideChar(Name)^, Event.UserData[56], Length(Name) * 2);
      Require(Pipeline.Consume(Event), 'Classic image delivery failed');
      Diagnostics := Pipeline.Diagnostics;
      Require((Diagnostics.ActivityFastPathEvents = 2) and (Diagnostics.DecodeCalls = 0),
        'Classic pipeline delivery called TDH');
      Items := Pipeline.DrainObservations;
      Require((Length(Items) = 2) and (Items[0].Kind = TNativeObservationKind.ThreadStop) and
        (Items[1].Kind = TNativeObservationKind.ImageLoad) and
        (Items[1].Description = Name) and (Items[1].Identity.ProcessId = 42), 'Classic observations incorrect');
    finally Pipeline.Free; end;
  finally Coordinator.Free; end;
end;

begin
  try
    Check;
    CheckClassicDelivery;
    CheckFileIoBurst;
    Writeln('PASS: fanout, identities, telemetry and bounded 100k raw file IO burst without TDH');
  except
    on E: Exception do begin Writeln(ErrOutput, 'FAIL: ', E.Message); ExitCode := 1; end;
  end;
end.
