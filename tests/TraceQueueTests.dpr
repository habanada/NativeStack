// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program TraceQueueTests;

{$APPTYPE CONSOLE}

uses
  System.SysUtils, NativeTrace.Session, NativeTrace.Records in '..\NativeTrace\src\NativeTrace.Records.pas', NativeTrace.Events in '..\NativeTrace\src\NativeTrace.Events.pas', NativeTrace.Queue in '..\NativeTrace\src\NativeTrace.Queue.pas';

procedure CheckUnstartedStatistics;
var
  Session: TNativeTraceSession;
  Rejected: Boolean;
begin
  Session := TNativeTraceSession.Create('NativeStack_UnstartedFixture');
  try
    if Session.HasFinalStatistics then raise Exception.Create('Unstarted session claimed final counters');
    Session.Stop;
    if Session.HasFinalStatistics then raise Exception.Create('No-op stop claimed final counters');
    Rejected := False;
    try
      Session.GetStatistics;
    except
      on E: ENativeTraceState do Rejected := True;
    end;
    if not Rejected then raise Exception.Create('Unstarted session returned fabricated counters');
  finally Session.Free; end;
end;

procedure CheckCopy;
var
  LRecord: TTraceEventRecord;
  LExtended: TTraceExtendedDataItem;
  LPayload: array[0..3] of Byte;
  LExtra: array[0..1] of Byte;
  LEvent: TNativeTraceEvent;
begin
  LPayload[0] := 10;
  LPayload[1] := 20;
  LPayload[2] := 30;
  LPayload[3] := 40;
  LExtra[0] := 99;
  LExtra[1] := 88;
  LExtended := Default(TTraceExtendedDataItem);
  LExtended.ExtType := 7;
  LExtended.DataSize := SizeOf(LExtra);
  LExtended.DataPtr := UInt64(NativeUInt(@LExtra[0]));
  LRecord := Default(TTraceEventRecord);
  LRecord.EventHeader.ProcessId := 1234;
  LRecord.EventHeader.Descriptor.Id := 10;
  LRecord.UserDataLength := SizeOf(LPayload);
  LRecord.UserData := @LPayload[0];
  LRecord.ExtendedDataCount := 1;
  LRecord.ExtendedData := @LExtended;
  LEvent := TNativeTraceEvent.FromRecord(@LRecord);
  LPayload[0] := 0;
  LExtra[0] := 0;
  if (LEvent.ProcessId <> 1234) or (LEvent.Descriptor.Id <> 10) or
    (Length(LEvent.UserData) <> 4) or (LEvent.UserData[0] <> 10) or
    (Length(LEvent.ExtendedData) <> 1) or (LEvent.ExtendedData[0].Data[0] <> 99) then
    raise Exception.Create('Copied event still depends on ETW source buffer');
end;

procedure CheckBoundedOverload;
var
  LQueue: TNativeTraceQueue;
  LEvent, LRead: TNativeTraceEvent;
  LStats: TNativeTraceQueueStats;
  I: Integer;
begin
  LQueue := TNativeTraceQueue.Create(64);
  try
    LEvent := Default(TNativeTraceEvent);
    for I := 1 to 100000 do
    begin
      LEvent.ProcessId := Cardinal(I);
      LQueue.TryPush(LEvent);
    end;
    LStats := LQueue.Snapshot;
    if (LStats.Accepted <> 64) or (LStats.Dropped <> 99936) or (LStats.Pending <> 64) or
      (LStats.HighWaterMark <> 64) then
      raise Exception.Create('ETW bounded overload counters incorrect');
    for I := 1 to 64 do
      if not LQueue.TryPop(LRead) or (LRead.ProcessId <> Cardinal(I)) then
        raise Exception.Create('ETW bounded overload changed FIFO order');
    if LQueue.TryPop(LRead) then raise Exception.Create('ETW overload queue did not drain');
    if LQueue.Snapshot.HighWaterMark <> 64 then raise Exception.Create('Queue peak lost after drain');
    LQueue.Reset;
    LStats := LQueue.Snapshot;
    if (LStats.Accepted <> 0) or (LStats.Dropped <> 0) or (LStats.Pending <> 0) or
      (LStats.HighWaterMark <> 0) then
      raise Exception.Create('ETW queue restart did not reset counters');
  finally
    LQueue.Free;
  end;
end;

procedure CheckQueue;
var
  LQueue: TNativeTraceQueue;
  LEvent, LRead: TNativeTraceEvent;
  LStats: TNativeTraceQueueStats;
begin
  LQueue := TNativeTraceQueue.Create(2);
  try
    LEvent := Default(TNativeTraceEvent);
    LEvent.ProcessId := 11;
    if not LQueue.TryPush(LEvent) then raise Exception.Create('First enqueue failed');
    LEvent.ProcessId := 22;
    if not LQueue.TryPush(LEvent) then raise Exception.Create('Second enqueue failed');
    if LQueue.TryPush(LEvent) then raise Exception.Create('Queue limit was not enforced');
    LStats := LQueue.Snapshot;
    if (LStats.Accepted <> 2) or (LStats.Dropped <> 1) or (LStats.Pending <> 2) then
      raise Exception.Create('Queue statistics mismatch');
    if not LQueue.TryPop(LRead) or (LRead.ProcessId <> 11) then raise Exception.Create('Queue order 1 failed');
    if not LQueue.TryPop(LRead) or (LRead.ProcessId <> 22) then raise Exception.Create('Queue order 2 failed');
    LQueue.StopAccepting;
    if LQueue.TryPush(LEvent) then raise Exception.Create('Stopped queue accepted an event');
    LQueue.Reset;
    if not LQueue.TryPush(LEvent) then raise Exception.Create('Reset queue did not accept event');
  finally
    LQueue.Free;
  end;
end;

begin
  try
    CheckCopy;
    CheckQueue;
    CheckBoundedOverload;
    CheckUnstartedStatistics;
    Writeln('PASS: deep-copy ETW event, bounded FIFO, 100k overload, restart and unstarted-statistics guards');
  except
    on E: Exception do
    begin
      Writeln(ErrOutput, 'FAIL: ', E.Message);
      ExitCode := 1;
    end;
  end;
end.
