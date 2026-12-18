// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program MonitoringIoTests;

{$APPTYPE CONSOLE}

uses
  NativeProcesses.NtApi.Buffer in '..\NativeProcesses\src\NativeProcesses.NtApi.Buffer.pas',
  NativeProcesses.NtApi.Provider in '..\NativeProcesses\src\NativeProcesses.NtApi.Provider.pas',
  NativeProcesses.NtApi.Types in '..\NativeProcesses\src\NativeProcesses.NtApi.Types.pas',
  NativeTrace.Records in '..\NativeTrace\src\NativeTrace.Records.pas',
  NativeTrace.RecordView in '..\NativeTrace\src\NativeTrace.RecordView.pas',
  NativeTrace.SchemaCache in '..\NativeTrace\src\NativeTrace.SchemaCache.pas',
  NativeTrace.Tdh in '..\NativeTrace\src\NativeTrace.Tdh.pas',
  System.SysUtils, NativeProcesses.Processes in '..\NativeProcesses\src\NativeProcesses.Processes.pas', NativeProcesses.Monitoring.State in '..\NativeProcesses\src\NativeProcesses.Monitoring.State.pas',
  NativeProcesses.Monitoring.Io in '..\NativeProcesses\src\NativeProcesses.Monitoring.Io.pas', NativeProcesses.Monitoring.EtwIo in '..\NativeProcesses\src\NativeProcesses.Monitoring.EtwIo.pas',
  NativeTrace.Events in '..\NativeTrace\src\NativeTrace.Events.pas', NativeTrace.Properties in '..\NativeTrace\src\NativeTrace.Properties.pas', NativeTrace.KernelIo in '..\NativeTrace\src\NativeTrace.KernelIo.pas';

procedure Require(AOk: Boolean; const AMessage: string);
begin
  if not AOk then raise Exception.Create(AMessage);
end;

function MakeProcess(ACreateTime: Int64): TNativeProcessInfo;
begin
  Result := Default(TNativeProcessInfo);
  Result.ProcessId := 400;
  Result.CreateTime := ACreateTime;
end;

function MakeProperties(AProcessId: Cardinal; ASize: UInt64; AIncludePid: Boolean): TNativeTracePropertyResult;
var
  P: TNativeTraceProperty;
begin
  Result := Default(TNativeTracePropertyResult);
  P := Default(TNativeTraceProperty);
  P.Name := 'TransferSize';
  P.InType := 8;
  SetLength(P.Data, 8);
  Move(ASize, P.Data[0], 8);
  SetLength(Result.Properties, 1);
  Result.Properties[0] := P;
  if AIncludePid then
  begin
    P := Default(TNativeTraceProperty);
    P.Name := 'ProcessId';
    P.InType := 8;
    SetLength(P.Data, 4);
    Move(AProcessId, P.Data[0], 4);
    SetLength(Result.Properties, 2);
    Result.Properties[1] := P;
  end;
end;

procedure Check;
var
  Registry: TNativeProcessRegistry;
  Aggregator: TNativeProcessIoAggregator;
  Adapter: TNativeProcessEtwIoAdapter;
  Event: TNativeTraceEvent;
  Change: TNativeProcessChange;
  Intervals: TArray<TNativeIoInterval>;
  HasOld, HasNew: Boolean;
  I: Integer;
begin
  Registry := TNativeProcessRegistry.Create;
  Aggregator := TNativeProcessIoAggregator.Create;
  try
    Adapter := TNativeProcessEtwIoAdapter.Create(Registry, Aggregator);
    try
      Registry.ApplyStart(MakeProcess(10), Change);
      Event := Default(TNativeTraceEvent);
      Event.ProviderId := NativeTraceDiskIoGuid;
      Event.Descriptor.Opcode := 10;
      Event.ProcessId := 900;
      Require(Adapter.ConsumeDecoded(Event, MakeProperties(400, 100, True)), 'Payload PID not accepted');
      Require(not Adapter.ConsumeDecoded(Event, MakeProperties(400, 100, False)), 'Untrusted header PID accepted');
      Registry.ApplyStart(MakeProcess(20), Change);
      Require(Adapter.ConsumeDecoded(Event, MakeProperties(400, 500, True)), 'New PID generation not accepted');
      Intervals := Aggregator.Flush(1000);
      Require(Length(Intervals) = 2, 'Separate process generations were merged');
      HasOld := False;
      HasNew := False;
      for I := 0 to High(Intervals) do
      begin
        if Intervals[I].Identity.CreateTime = 10 then HasOld := Intervals[I].DiskReadBytes = 100;
        if Intervals[I].Identity.CreateTime = 20 then HasNew := Intervals[I].DiskReadBytes = 500;
      end;
      Require(HasOld and HasNew, 'Incorrect IO generation allocation');
    finally
      Adapter.Free;
    end;
  finally
    Aggregator.Free;
    Registry.Free;
  end;
end;

begin
  try
    Check;
    Writeln('PASS: IO payload PID, generation attribution, untrusted header rejection');
  except
    on E: Exception do begin Writeln(ErrOutput, 'FAIL: ', E.Message); ExitCode := 1; end;
  end;
end.
