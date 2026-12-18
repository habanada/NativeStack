// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program ProcessEventTests;

{$APPTYPE CONSOLE}

uses
  NativeProcesses.Monitoring.Coordinator in '..\NativeProcesses\src\NativeProcesses.Monitoring.Coordinator.pas',
  NativeProcesses.Monitoring.Health in '..\NativeProcesses\src\NativeProcesses.Monitoring.Health.pas',
  NativeProcesses.Monitoring.Images in '..\NativeProcesses\src\NativeProcesses.Monitoring.Images.pas',
  NativeProcesses.Monitoring.Io in '..\NativeProcesses\src\NativeProcesses.Monitoring.Io.pas',
  NativeProcesses.Monitoring.Metrics in '..\NativeProcesses\src\NativeProcesses.Monitoring.Metrics.pas',
  NativeProcesses.Monitoring.Observations in '..\NativeProcesses\src\NativeProcesses.Monitoring.Observations.pas',
  NativeProcesses.Monitoring.ThreadMetrics in '..\NativeProcesses\src\NativeProcesses.Monitoring.ThreadMetrics.pas',
  NativeProcesses.Monitoring.Threads in '..\NativeProcesses\src\NativeProcesses.Monitoring.Threads.pas',
  NativeProcesses.NtApi.Buffer in '..\NativeProcesses\src\NativeProcesses.NtApi.Buffer.pas',
  NativeProcesses.NtApi.Provider in '..\NativeProcesses\src\NativeProcesses.NtApi.Provider.pas',
  NativeProcesses.NtApi.Types in '..\NativeProcesses\src\NativeProcesses.NtApi.Types.pas',
  NativeProcesses.Snapshots in '..\NativeProcesses\src\NativeProcesses.Snapshots.pas',
  NativeTrace.Records in '..\NativeTrace\src\NativeTrace.Records.pas',
  NativeTrace.RecordView in '..\NativeTrace\src\NativeTrace.RecordView.pas',
  NativeTrace.SchemaCache in '..\NativeTrace\src\NativeTrace.SchemaCache.pas',
  NativeTrace.Tdh in '..\NativeTrace\src\NativeTrace.Tdh.pas',
  System.SysUtils, NativeTrace.Events in '..\NativeTrace\src\NativeTrace.Events.pas', NativeTrace.Properties in '..\NativeTrace\src\NativeTrace.Properties.pas', NativeTrace.KernelProcess in '..\NativeTrace\src\NativeTrace.KernelProcess.pas',
  NativeProcesses.Processes in '..\NativeProcesses\src\NativeProcesses.Processes.pas', NativeProcesses.Monitoring.State in '..\NativeProcesses\src\NativeProcesses.Monitoring.State.pas', NativeProcesses.Monitoring.Etw in '..\NativeProcesses\src\NativeProcesses.Monitoring.Etw.pas';

procedure AssertTrue(AOk: Boolean; const ALabel: string);
begin
  if not AOk then raise Exception.Create(ALabel);
end;

function UnsignedProperty(const AName: string; AValue: UInt64; ASize: Integer): TNativeTraceProperty;
begin
  Result := Default(TNativeTraceProperty);
  Result.Name := AName;
  Result.InType := 10;
  Result.Status := 0;
  SetLength(Result.Data, ASize);
  Move(AValue, Result.Data[0], ASize);
end;

function TextProperty(const AName, AValue: string): TNativeTraceProperty;
begin
  Result := Default(TNativeTraceProperty);
  Result.Name := AName;
  Result.InType := 1;
  Result.Status := 0;
  SetLength(Result.Data, (Length(AValue) + 1) * 2);
  Move(PWideChar(AValue)^, Result.Data[0], Length(AValue) * 2);
end;

function Props(APid: Cardinal; ACreateTime: UInt64): TNativeTracePropertyResult;
begin
  Result := Default(TNativeTracePropertyResult);
  Result.Properties := [UnsignedProperty('ProcessID', APid, 4), UnsignedProperty('CreateTime', ACreateTime, 8),
    UnsignedProperty('ParentProcessID', 4, 4), TextProperty('ImageName', 'tested.exe')];
end;

procedure CheckClassicV4;
var
  Event, Invalid: TNativeTraceEvent;
  Properties: TNativeTracePropertyResult;
  Signal: TNativeTraceProcessSignal;
  Registry: TNativeProcessRegistry;
  Adapter: TNativeProcessEtwAdapter;
  Change: TNativeProcessChange;
  Info: TNativeProcessInfo;
  Width: Integer;
  Pid, Parent: Cardinal;
  Key: UInt64;
begin
  for Width in [4, 8] do
  begin
    Event := Default(TNativeTraceEvent);
    Event.ProviderId := NativeTraceClassicProcessGuid;
    Event.Descriptor.Version := 4;
    Event.Descriptor.Opcode := 1;
    if Width = 4 then Event.HeaderFlags := $0120 else Event.HeaderFlags := $0140;
    Event.ProcessId := 9999;
    Event.TimeStamp := 987654;
    SetLength(Event.UserData, 20 + Width * 2);
    Key := $11223344;
    Pid := 42;
    Parent := 4;
    Move(Key, Event.UserData[0], Width);
    Move(Pid, Event.UserData[Width], 4);
    Move(Parent, Event.UserData[Width + 4], 4);
    AssertTrue(TNativeTraceKernelProcess.TryReadClassicV4(Event, Properties), 'Classic v4 prefix rejected');
    AssertTrue(TNativeTraceKernelProcess.TryParse(Event, Properties, Signal) and
      (Signal.ProcessId = 42) and (Signal.ParentProcessId = 4) and
      (Signal.CreateTime = 0) and (Signal.ImageName = ''), 'Classic key/timestamp used as identity');
    Invalid := Event;
    Invalid.UserData := Copy(Event.UserData, 0, Length(Event.UserData) - 1);
    AssertTrue(not TNativeTraceKernelProcess.TryReadClassicV4(Invalid, Properties) and
      (Length(Properties.Properties) = 0), 'Truncated process prefix accepted');
    Invalid := Event;
    Invalid.HeaderFlags := $0160;
    AssertTrue(not TNativeTraceKernelProcess.TryReadClassicV4(Invalid, Properties), 'Ambiguous pointer width accepted');
    Invalid.HeaderFlags := $0040;
    AssertTrue(not TNativeTraceKernelProcess.TryReadClassicV4(Invalid, Properties), 'Nonclassic process accepted');
    Invalid := Event;
    Invalid.Descriptor.Version := 3;
    AssertTrue(not TNativeTraceKernelProcess.TryReadClassicV4(Invalid, Properties), 'Unknown process version accepted');
    Invalid := Event;
    Invalid.Descriptor.Opcode := 3;
    AssertTrue(not TNativeTraceKernelProcess.TryReadClassicV4(Invalid, Properties), 'Process rundown accepted');
    Invalid := Event;
    Invalid.HeaderFlags := Event.HeaderFlags or $0008;
    AssertTrue(not TNativeTraceKernelProcess.TryReadClassicV4(Invalid, Properties), 'WPP process payload accepted');
    Invalid := Event;
    SetLength(Invalid.ExtendedData, 1);
    Invalid.ExtendedData[0].ExtType := 11;
    AssertTrue(not TNativeTraceKernelProcess.TryReadClassicV4(Invalid, Properties), 'TraceLogging process payload accepted');
    Registry := TNativeProcessRegistry.Create;
    try
      Adapter := TNativeProcessEtwAdapter.Create(Registry);
      try
        AssertTrue(Adapter.Consume(Event, Change) and (Change.Current.CreateTime = 0), 'Unconfirmed start rejected');
        Info := Default(TNativeProcessInfo);
        Info.ProcessId := 42;
        Info.CreateTime := 100;
        AssertTrue(Registry.ApplyStart(Info, Change), 'Native identity confirmation failed');
        AssertTrue(not Adapter.Consume(Event, Change), 'Unconfirmed start replaced confirmed identity');
        Event.Descriptor.Opcode := 2;
        AssertTrue(not Adapter.Consume(Event, Change), 'Unconfirmed stop removed confirmed identity');
        AssertTrue(Registry.TryGet(42, Info) and (Info.CreateTime = 100), 'Confirmed identity lost');
        AssertTrue((Adapter.ClassicFastPathEvents = 3) and
          (Adapter.DecoderStats.DecodeCalls = 0), 'Classic process path called TDH');
      finally Adapter.Free; end;
    finally Registry.Free; end;
  end;
end;

procedure CheckEvents;
var
  Registry: TNativeProcessRegistry;
  Adapter: TNativeProcessEtwAdapter;
  Event: TNativeTraceEvent;
  Signal: TNativeTraceProcessSignal;
  Properties: TNativeTracePropertyResult;
  Change: TNativeProcessChange;
  Info: TNativeProcessInfo;
  Text: string;
  Number: UInt64;
begin
  Registry := TNativeProcessRegistry.Create;
  try
    Adapter := TNativeProcessEtwAdapter.Create(Registry);
    try
      Event := Default(TNativeTraceEvent);
      Event.ProviderId := NativeTraceKernelProcessGuid;
      Event.Descriptor.Id := 1;
      Event.ProcessId := 9999;
      Properties := Props(4040, 100);
      AssertTrue(Properties.TryUnsigned('processid', Number) and (Number = 4040), 'Case-insensitive numeric property');
      AssertTrue(Properties.TryText('ImageName', Text) and (Text = 'tested.exe'), 'Unicode property');
      AssertTrue(TNativeTraceKernelProcess.TryParse(Event, Properties, Signal) and (Signal.ProcessId = 4040), 'Process payload ID not decoded');
      AssertTrue(Adapter.ConsumeDecoded(Event, Properties, Change), 'Process start not applied');
      AssertTrue((Change.Kind = TNativeProcessChangeKind.Started) and (Change.Current.ProcessId = 4040), 'Header PID used instead of payload PID');
      Event.Descriptor.Id := 3;
      AssertTrue(not Adapter.ConsumeDecoded(Event, Properties, Change), 'Thread event misclassified as process event');
      Event.Descriptor.Id := 2;
      Properties := Props(4040, 50);
      AssertTrue(not Adapter.ConsumeDecoded(Event, Properties, Change), 'Stale stop removed newer generation');
      Properties := Props(4040, 100);
      AssertTrue(Adapter.ConsumeDecoded(Event, Properties, Change), 'Matching stop rejected');
      AssertTrue(not Registry.TryGet(4040, Info), 'Stop did not remove process');
      Event.Descriptor.Id := 1;
      Properties := Default(TNativeTracePropertyResult);
      AssertTrue(not Adapter.ConsumeDecoded(Event, Properties, Change), 'Header PID fallback accepted');
      Event.ProviderId := NativeTraceClassicProcessGuid;
      Event.Descriptor.Id := 0;
      Event.Descriptor.Opcode := 1;
      Properties := Props(4041, 101);
      AssertTrue(Adapter.ConsumeDecoded(Event, Properties, Change), 'Classic start was not decoded');
      Event.Descriptor.Opcode := 3;
      AssertTrue(not Adapter.ConsumeDecoded(Event, Properties, Change), 'Classic snapshot enumeration was misclassified as start');
    finally
      Adapter.Free;
    end;
  finally
    Registry.Free;
  end;
end;

begin
  try
    CheckEvents;
    CheckClassicV4;
    Writeln('PASS: typed properties, classic v4 prefix, no-TDH process delivery and generation protection');
  except
    on E: Exception do
    begin
      Writeln(ErrOutput, 'FAIL: ', E.Message);
      ExitCode := 1;
    end;
  end;
end.
