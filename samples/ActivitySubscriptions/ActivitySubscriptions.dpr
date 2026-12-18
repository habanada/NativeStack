// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program ActivitySubscriptions;

{$APPTYPE CONSOLE}

uses
  NativeProcesses.NtApi.Buffer in '..\..\NativeProcesses\src\NativeProcesses.NtApi.Buffer.pas',
  NativeProcesses.NtApi.Provider in '..\..\NativeProcesses\src\NativeProcesses.NtApi.Provider.pas',
  NativeProcesses.NtApi.Types in '..\..\NativeProcesses\src\NativeProcesses.NtApi.Types.pas',
  NativeProcesses.Processes in '..\..\NativeProcesses\src\NativeProcesses.Processes.pas',
  Winapi.Windows, System.SysUtils, System.SyncObjs,
  NativeProcesses.Monitoring.Observations in '..\..\NativeProcesses\src\NativeProcesses.Monitoring.Observations.pas', NativeProcesses.Monitoring.Subscriptions in '..\..\NativeProcesses\src\NativeProcesses.Monitoring.Subscriptions.pas';

type
  TConsoleSubscriber = class(TInterfacedObject, INativeProcessActivitySubscriber)
  private
    FReceived: Integer;
  public
    procedure Observe(const AObservation: TNativeProcessObservation);
    function Received: Integer;
  end;

procedure TConsoleSubscriber.Observe(const AObservation: TNativeProcessObservation);
begin
  Writeln('Observed PID=', AObservation.Identity.ProcessId, ' generation=', AObservation.Identity.CreateTime,
    ' TID=', AObservation.ThreadId, ' kind=', Ord(AObservation.Kind));
  TInterlocked.Increment(FReceived);
end;

function TConsoleSubscriber.Received: Integer;
begin
  Result := TInterlocked.CompareExchange(FReceived, 0, 0);
end;

var
  Queue: TNativeProcessObservationQueue;
  Dispatcher: TNativeActivityDispatcher;
  Subscriber: INativeProcessActivitySubscriber;
  WorkerObject: TConsoleSubscriber;
  Observation: TNativeProcessObservation;
  Deadline: UInt64;
begin
  Queue := TNativeProcessObservationQueue.Create(64);
  try
    Dispatcher := TNativeActivityDispatcher.Create(Queue);
    try
      WorkerObject := TConsoleSubscriber.Create;
      Subscriber := WorkerObject;
      Dispatcher.Subscribe(Subscriber);
      Dispatcher.Start;
      try
        Observation := Default(TNativeProcessObservation);
        Observation.Kind := TNativeObservationKind.ThreadStart;
        Observation.Identity.ProcessId := GetCurrentProcessId;
        Observation.Identity.CreateTime := 1;
        Observation.ThreadId := GetCurrentThreadId;
        if not Queue.TryAdd(Observation) then raise Exception.Create('Observation queue is full');
        Deadline := GetTickCount64 + 2000;
        while (WorkerObject.Received = 0) and (GetTickCount64 < Deadline) do Sleep(5);
        if WorkerObject.Received <> 1 then raise Exception.Create('Observation not delivered');
      finally
        Dispatcher.Stop;
      end;
      Writeln('Dispatch complete: ', Dispatcher.Stats.Delivered);
    finally
      Dispatcher.Free;
    end;
  finally
    Queue.Free;
  end;
end.
