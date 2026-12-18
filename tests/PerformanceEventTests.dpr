// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program PerformanceEventTests;

{$APPTYPE CONSOLE}

uses
  System.SysUtils, NativeTrace.Events, NativeTrace.Performance, NativeTrace.OptionalProviders,
  NativeTrace.Session, NativeProcesses.Processes, NativeProcesses.Snapshots,
  NativeProcesses.Monitoring.State, NativeProcesses.Monitoring.Threads,
  NativeProcesses.Monitoring.Io, NativeProcesses.Monitoring.Observations,
  NativeProcesses.Monitoring.EtwPerformance, NativeProcesses.Monitoring.Pipeline,
  NativeProcesses.Monitoring.Coordinator;

procedure Require(AValue: Boolean; const AMessage: string);
begin
  if not AValue then raise Exception.Create(AMessage);
end;

function Fixture(AWidth: Integer; AOpcode: Byte): TNativeTraceEvent;
  procedure Put(AOffset, ASize: Integer; AValue: UInt64);
  begin
    Move(AValue, Result.UserData[AOffset], ASize);
  end;
begin
  Result := Default(TNativeTraceEvent);
  Result.ProviderId := NativeTraceMemoryGuid;
  Result.HeaderFlags := $0100 or $0020;
  if AWidth = 8 then Result.HeaderFlags := $0100 or $0040;
  Result.Descriptor.Version := 2;
  Result.Descriptor.Opcode := AOpcode;
  Result.ProcessId := 999;
  Result.ThreadId := 888;
  Result.TimeStamp := 1000;
  case AOpcode of
    32:
      begin
        SetLength(Result.UserData, 24 + AWidth * 2);
        Put(0, 8, 900);
        Put(8, 8, $100000001);
        Put(16, AWidth, $10000);
        Put(16 + AWidth, AWidth, $ABCD);
        Put(16 + AWidth * 2, 4, 77);
        Put(20 + AWidth * 2, 4, 4096);
      end;
    46:
      begin
        Result.ProviderId := NativeTracePerfInfoGuid;
        SetLength(Result.UserData, AWidth + 8);
        Put(0, AWidth, $10000);
        Put(AWidth, 4, 77);
        Put(AWidth + 4, 2, 3);
      end;
    98, 99:
      begin
        SetLength(Result.UserData, AWidth * 2 + 8);
        Put(0, AWidth, $10000);
        Put(AWidth, AWidth, $20000);
        Put(AWidth * 2, 4, 42);
        Put(AWidth * 2 + 4, 4, $3000);
      end;
  end;
end;

procedure CheckLayouts;
const
  Opcodes: array[0..3] of Byte = (32, 46, 98, 99);
var
  Width, I, N, FullSize: Integer;
  Event, Invalid: TNativeTraceEvent;
  Signal: TNativePerformanceSignal;
  WideAddress: UInt64;
begin
  for Width in [4, 8] do
    for I := 0 to High(Opcodes) do
    begin
      Event := Fixture(Width, Opcodes[I]);
      Require(TNativeTracePerformance.TryParse(Event, Signal), 'Valid layout rejected');
      Require((Signal.Address = $10000) and (Signal.Timestamp = 1000), 'Address/time mismatch');
      if Opcodes[I] = 32 then
        Require((Signal.ThreadId = 77) and (Signal.ProcessId = 0) and
          (Signal.FileKey = $ABCD) and (Signal.Size = 4096) and
          (Signal.ReadOffset = $100000001) and (Signal.InitialTime = 900), 'Hard fault fields')
      else if Opcodes[I] = 46 then
        Require((Signal.ThreadId = 77) and (Signal.ProcessId = 0) and (Signal.SampleCount = 3), 'Sample fields')
      else Require((Signal.ProcessId = 42) and (Signal.Size = $20000) and
        (Signal.MemoryFlags = $3000), 'Virtual memory fields');
      FullSize := Length(Event.UserData);
      for N := 0 to FullSize - 1 do
      begin
        Invalid := Event;
        Invalid.UserData := Copy(Event.UserData, 0, N);
        if (Opcodes[I] in [98, 99]) and (N = FullSize - 4) then
          Require(TNativeTracePerformance.TryParse(Invalid, Signal) and not Signal.HasMemoryFlags,
            'Documented virtual-memory prefix without flags rejected')
        else Require(not TNativeTracePerformance.TryParse(Invalid, Signal), 'Truncated data accepted');
      end;
      Invalid := Event;
      Invalid.UserData := Copy(Event.UserData);
      SetLength(Invalid.UserData, FullSize + 1);
      Require(not TNativeTracePerformance.TryParse(Invalid, Signal), 'Unknown extension accepted');
      Invalid := Event;
      Invalid.HeaderFlags := $0160;
      Require(not TNativeTracePerformance.TryParse(Invalid, Signal), 'Ambiguous width accepted');
      Invalid.HeaderFlags := Event.HeaderFlags or 8;
      Require(not TNativeTracePerformance.TryParse(Invalid, Signal), 'WPP accepted');
      Invalid := Event;
      Invalid.Descriptor.Version := 3;
      Require(not TNativeTracePerformance.TryParse(Invalid, Signal), 'Unknown version accepted');
      Invalid := Event;
      SetLength(Invalid.ExtendedData, 1);
      Invalid.ExtendedData[0].ExtType := 11;
      Require(not TNativeTracePerformance.TryParse(Invalid, Signal), 'TraceLogging accepted');
    end;
  Event := Fixture(8, 98);
  WideAddress := UInt64($1122334455667700);
  Move(WideAddress, Event.UserData[0], 8);
  Require(TNativeTracePerformance.TryParse(Event, Signal) and (Signal.Address = WideAddress),
    '64-bit address truncated');
  Event := Fixture(4, 98);
  WideAddress := $FFFFF000;
  Move(WideAddress, Event.UserData[0], 4);
  Require(not TNativeTracePerformance.TryParse(Event, Signal), '32-bit region wrap accepted');
  Event := Fixture(8, 32);
  FillChar(Event.UserData[32], 4, $FF);
  Require(not TNativeTracePerformance.TryParse(Event, Signal), 'Invalid payload TID accepted');
  Event := Fixture(8, 98);
  FillChar(Event.UserData[16], 4, $FF);
  Require(not TNativeTracePerformance.TryParse(Event, Signal), 'Invalid payload PID accepted');
end;

type
  TEmptySource = class(TInterfacedObject, INativeProcessSnapshotSource)
    function Capture: TNativeSystemSnapshot;
  end;

function TEmptySource.Capture: TNativeSystemSnapshot;
begin
  Result := Default(TNativeSystemSnapshot);
end;

procedure CheckAdapter;
var
  Coordinator: TNativeProcessCoordinator;
  Pipeline: TNativeProcessTracePipeline;
  Info: TNativeProcessInfo;
  Thread: TNativeThreadInfo;
  Change: TNativeProcessChange;
  Event: TNativeTraceEvent;
  Items: TArray<TNativeProcessObservation>;
  Intervals: TArray<TNativeIoInterval>;
  Stats: TNativePipelineDiagnostics;
  I: Integer;
begin
  Coordinator := TNativeProcessCoordinator.Create(TEmptySource.Create, 1);
  try
    Info := Default(TNativeProcessInfo);
    Info.ProcessId := 42;
    Info.CreateTime := 100;
    Coordinator.StartProcess(Info, Change);
    Thread := Default(TNativeThreadInfo);
    Thread.Identity.ProcessId := 42;
    Thread.Identity.CreateTime := 100;
    Thread.ThreadId := 77;
    Thread.CreateTime := 101;
    Coordinator.Threads.Reconcile([Thread]);
    Pipeline := TNativeProcessTracePipeline.Create(Coordinator, False, 8);
    try
      Require(not Pipeline.Consume(Fixture(8, 98)), 'Performance enabled by default');
    finally Pipeline.Free; end;
    Pipeline := TNativeProcessTracePipeline.Create(Coordinator, False, 8, False, True);
    try
      Require(Pipeline.Consume(Fixture(8, 32)), 'Hard fault not delivered');
      Require(Pipeline.Consume(Fixture(8, 46)), 'Sample not delivered');
      Require(Pipeline.Consume(Fixture(8, 98)), 'Alloc not delivered');
      Require(Pipeline.Consume(Fixture(8, 99)), 'Free not delivered');
      Items := Pipeline.DrainObservations;
      Require(Length(Items) = 4, 'Observation fanout mismatch');
      Require((Items[0].Identity.ProcessId = 42) and
        (Items[0].Attribution = TNativeObservationAttribution.SnapshotThreadId), 'Emitter attribution leaked');
      Require(Items[1].SampleCount = 3, 'Sample weight lost');
      Intervals := Coordinator.Io.Flush(1000);
      Require((Length(Intervals) = 1) and (Intervals[0].HardFaults = 1) and
        (Intervals[0].DiskReadBytes = 0), 'Fault double counted as disk IO');
      Event := Fixture(8, 46);
      Event.UserData[14] := 1;
      Require(not Pipeline.Consume(Event), 'DPC sample charged to process');
      Event.UserData[14] := 2;
      Require(not Pipeline.Consume(Event), 'ISR sample charged to process');
      Event := Fixture(8, 46);
      FillChar(Event.UserData[8], 4, 0);
      Require(not Pipeline.Consume(Event), 'Idle sample charged to process');
      Info.CreateTime := 200;
      Coordinator.StartProcess(Info, Change);
      Require(not Pipeline.Consume(Fixture(8, 32)), 'Stale thread generation accepted');
      Event := Fixture(8, 98);
      Event.UserData[16] := 0;
      Event.UserData[17] := 0;
      Require(not Pipeline.Consume(Event), 'Zero payload PID fell back to header');
      for I := 1 to 100000 do Require(Pipeline.Consume(Fixture(8, 98)), 'Bounded burst failed');
      Stats := Pipeline.Diagnostics;
      Require((Stats.DecodeCalls = 0) and (Stats.Performance.InvalidPayloads = 1) and
        (Stats.Performance.NonProcessSamples = 3) and (Stats.Performance.Unattributed >= 1) and
        (Stats.Observations.Pending = 8) and (Stats.Observations.Dropped = 99992), 'Telemetry/bounds mismatch');
    finally Pipeline.Free; end;
  finally Coordinator.Free; end;
end;

procedure CheckOptional;
const
  Errors: array[0..6] of Cardinal = (0, 5, 50, 87, 120, 1314, 4200);
var
  Reply: TNativeOptionalProviderResult;
  Error: Cardinal;
  Session: TNativeTraceSession;
  Raised: Boolean;
begin
  for Error in Errors do
  begin
    Reply := TNativeTraceOptionalProvider.Attempt(
      function(const AId: TGUID; AMask: UInt64; ALevel: Byte): Cardinal
      begin
        Require(IsEqualGUID(AId, NativeTraceThreatIntelligenceGuid) and
          (AMask = 4) and (ALevel = 4), 'Optional enable arguments changed');
        Result := Error;
      end, NativeTraceThreatIntelligenceGuid, 4, 4);
    Require(Reply.ErrorCode = Error, 'Original error lost');
    case Error of
      0: Require(Reply.State = TNativeOptionalProviderState.Enabled, 'Enable state');
      5, 1314: Require(Reply.State = TNativeOptionalProviderState.AccessDenied, 'Denied state');
      50, 120, 4200: Require(Reply.State = TNativeOptionalProviderState.Unsupported, 'Unsupported state');
      87: Require(Reply.State = TNativeOptionalProviderState.Failed, 'Invalid parameter hidden');
    end;
  end;
  Raised := False;
  try
    TNativeTraceOptionalProvider.Attempt(
      function(const AId: TGUID; AMask: UInt64; ALevel: Byte): Cardinal
      begin
        Result := 0;
        raise EAbort.Create('Fixture callback failure');
      end, NativeTraceThreatIntelligenceGuid, 4);
  except on EAbort do Raised := True; end;
  Require(Raised, 'Unexpected enable exception was swallowed');
  Session := TNativeTraceSession.Create('NativeStack_Unstarted_PerformanceFixture');
  try
    Raised := False;
    try TNativeTraceOptionalProvider.TryEnable(Session, NativeTraceThreatIntelligenceGuid, 4);
    except on ENativeTraceState do Raised := True; end;
    Require(Raised, 'Session misuse hidden as provider unavailability');
  finally Session.Free; end;
end;

begin
  try
    CheckLayouts;
    CheckAdapter;
    CheckOptional;
    Writeln('PASS: performance v2 widths/bounds, payload attribution, ISR/DPC, generations, 100k bounded fanout and optional provider states');
  except on E: Exception do begin Writeln(E.Message); ExitCode := 1; end; end;
end.
