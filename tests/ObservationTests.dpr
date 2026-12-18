// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program ObservationTests;

{$APPTYPE CONSOLE}

uses
  NativeProcesses.NtApi.Buffer in '..\NativeProcesses\src\NativeProcesses.NtApi.Buffer.pas',
  NativeProcesses.NtApi.Provider in '..\NativeProcesses\src\NativeProcesses.NtApi.Provider.pas',
  NativeProcesses.NtApi.Types in '..\NativeProcesses\src\NativeProcesses.NtApi.Types.pas',
  NativeTrace.ExtendedData in '..\NativeTrace\src\NativeTrace.ExtendedData.pas',
  NativeTrace.Records in '..\NativeTrace\src\NativeTrace.Records.pas',
  NativeTrace.RecordView in '..\NativeTrace\src\NativeTrace.RecordView.pas',
  NativeTrace.SchemaCache in '..\NativeTrace\src\NativeTrace.SchemaCache.pas',
  NativeTrace.Tdh in '..\NativeTrace\src\NativeTrace.Tdh.pas',
  System.SysUtils, NativeProcesses.Processes in '..\NativeProcesses\src\NativeProcesses.Processes.pas', NativeProcesses.Monitoring.State in '..\NativeProcesses\src\NativeProcesses.Monitoring.State.pas',
  NativeProcesses.Monitoring.Observations in '..\NativeProcesses\src\NativeProcesses.Monitoring.Observations.pas', NativeProcesses.Monitoring.EtwActivity in '..\NativeProcesses\src\NativeProcesses.Monitoring.EtwActivity.pas',
  NativeTrace.Events in '..\NativeTrace\src\NativeTrace.Events.pas', NativeTrace.Properties in '..\NativeTrace\src\NativeTrace.Properties.pas', NativeTrace.KernelActivity in '..\NativeTrace\src\NativeTrace.KernelActivity.pas';

procedure Require(AValue: Boolean; const AMessage: string);
begin
  if not AValue then raise Exception.Create(AMessage);
end;

function Number(const AName: string; AValue: UInt64; ABytes: Integer): TNativeTraceProperty;
begin
  Result := Default(TNativeTraceProperty);
  Result.Name := AName;
  Result.Status := 0;
  Result.InType := 10;
  SetLength(Result.Data, ABytes);
  Move(AValue, Result.Data[0], ABytes);
end;

procedure Check;
var
  Registry: TNativeProcessRegistry;
  Queue: TNativeProcessObservationQueue;
  Adapter: TNativeProcessEtwActivityAdapter;
  Event: TNativeTraceEvent;
  Props: TNativeTracePropertyResult;
  Change: TNativeProcessChange;
  Info: TNativeProcessInfo;
  Stats: TNativeObservationStatistics;
  Items: TArray<TNativeProcessObservation>;
begin
  Registry := TNativeProcessRegistry.Create;
  try
    Queue := TNativeProcessObservationQueue.Create(2);
    try
      Adapter := TNativeProcessEtwActivityAdapter.Create(Registry, Queue);
      try
        Event := Default(TNativeTraceEvent);
        Event.ProviderId := NativeTraceActivityProcessGuid;
        Event.Descriptor.Id := 3;
        Event.ProcessId := 9999;
        Props := Default(TNativeTracePropertyResult);
        Props.Properties := [Number('ProcessID', 42, 4), Number('ThreadID', 77, 4)];
        Require(not Adapter.ConsumeDecoded(Event, Props), 'Unknown process should not be attributed');
        Info := Default(TNativeProcessInfo);
        Info.ProcessId := 42;
        Info.CreateTime := 100;
        Require(Registry.ApplyStart(Info, Change), 'Create process');
        Require(Adapter.ConsumeDecoded(Event, Props), 'Thread start observation');
        Info.CreateTime := 200;
        Require(Registry.ApplyStart(Info, Change), 'PID reuse');
        Event.Descriptor.Id := 4;
        Require(Adapter.ConsumeDecoded(Event, Props), 'Thread stop observation');
        Event.Descriptor.Id := 3;
        Require(not Adapter.ConsumeDecoded(Event, Props), 'Queue cap must be enforced');
        Stats := Queue.Snapshot;
        Require((Stats.Pending = 2) and (Stats.Dropped = 1), 'Bounded queue statistics');
        Items := Queue.Drain;
        Require((Length(Items) = 2) and (Items[0].Identity.CreateTime = 100) and
          (Items[1].Identity.CreateTime = 200), 'Process generations mixed');
        Require((Items[0].Kind = TNativeObservationKind.ThreadStart) and
          (Items[1].Kind = TNativeObservationKind.ThreadStop), 'Observation kind');
        Require(Length(Queue.Drain) = 0, 'Queue was not drained');
      finally
        Adapter.Free;
      end;
    finally
      Queue.Free;
    end;
  finally
    Registry.Free;
  end;
end;

begin
  try
    Check;
    Writeln('PASS: observation isolation, bounded backpressure, separate process generations');
  except
    on E: Exception do begin Writeln(ErrOutput, 'FAIL: ', E.Message); ExitCode := 1; end;
  end;
end.
