// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program PerformanceTrace;

{$APPTYPE CONSOLE}

uses
  Winapi.Windows, System.SysUtils, System.SyncObjs, System.TypInfo,
  NativeTrace.Events, NativeTrace.Records, NativeTrace.Session, NativeTrace.Consumer,
  NativeTrace.Performance, NativeTrace.OptionalProviders, NativeTrace.SystemProviders,
  NativeProcesses.NtApi.Ntdll, NativeProcesses.Snapshots,
  NativeProcesses.Monitoring.Coordinator, NativeProcesses.Monitoring.Pipeline,
  NativeProcesses.Monitoring.Observations;

const
  QueueCapacity = 32768;

function AcquireProfilePrivilege(out AToken: THandle; out APrevious: TTokenPrivileges): Cardinal;
var
  Requested: TTokenPrivileges;
  Returned: DWORD;
begin
  AToken := 0;
  APrevious := Default(TTokenPrivileges);
  Requested := Default(TTokenPrivileges);
  if not OpenProcessToken(GetCurrentProcess, TOKEN_ADJUST_PRIVILEGES or TOKEN_QUERY, AToken) then
    Exit(GetLastError);
  Requested.PrivilegeCount := 1;
  if not LookupPrivilegeValue(nil, 'SeSystemProfilePrivilege', Requested.Privileges[0].Luid) then
    Result := GetLastError
  else
  begin
    Requested.Privileges[0].Attributes := SE_PRIVILEGE_ENABLED;
    Returned := 0;
    SetLastError(ERROR_SUCCESS);
    if not AdjustTokenPrivileges(AToken, False, Requested, SizeOf(APrevious), APrevious, Returned) then
      Result := GetLastError
    else Result := GetLastError;
  end;
  if Result <> ERROR_SUCCESS then
  begin
    CloseHandle(AToken);
    AToken := 0;
  end;
end;

procedure Run;
var
  Coordinator: TNativeProcessCoordinator;
  Pipeline: TNativeProcessTracePipeline;
  Session: TNativeTraceSession;
  Consumer: TNativeTraceConsumer;
  MemoryStatus, ProfileStatus, ThreatStatus: TNativeOptionalProviderResult;
  Batch: TNativeMonitorBatch;
  Counts: array[TNativeObservationKind] of UInt64;
  Deadline, NextReport, NextWork, StopDeadline, SpinUntil, Checksum, WorkCycles: UInt64;
  Seconds, I, Stopping: Integer;
  WantProfile, WantThreat: Boolean;
  ThreatEvents: Int64;
  Token: THandle;
  Previous: TTokenPrivileges;
  PrivilegeError, RestoreError, RestoreReturned: Cardinal;
  Region: Pointer;

  procedure Drain;
  var
    Item: TNativeProcessObservation;
  begin
    for Item in Pipeline.DrainObservations(8192) do
      if Item.Identity.ProcessId = GetCurrentProcessId then Inc(Counts[Item.Kind]);
  end;

  procedure Report;
  var
    Stats: TNativePipelineDiagnostics;
    Transport: TNativeTraceConsumerStats;
  begin
    Stats := Pipeline.Diagnostics(Consumer, Session);
    Transport := Consumer.Snapshot;
    Writeln('performance decoded=', Stats.Performance.Decoded,
      ' invalidPayloads=', Stats.Performance.InvalidPayloads,
      ' unattributed=', Stats.Performance.Unattributed,
      ' nonProcessSamples=', Stats.Performance.NonProcessSamples,
      ' ownHardFaults=', Counts[TNativeObservationKind.HardFault],
      ' ownCpuSamples=', Counts[TNativeObservationKind.CpuSample],
      ' ownVirtualAlloc=', Counts[TNativeObservationKind.VirtualAlloc],
      ' ownVirtualFree=', Counts[TNativeObservationKind.VirtualFree],
      ' workCycles=', WorkCycles, ' checksum=', Checksum,
      ' consumerDrops=', Transport.Queue.Dropped,
      ' observationDrops=', Stats.Observations.Dropped,
      ' pending=', Stats.Observations.Pending, ' consumerPending=', Transport.Queue.Pending,
      ' ETWLost=', Stats.Trace.EventsLost, ' realTimeBuffersLost=', Stats.Trace.RealTimeBuffersLost,
      ' invalidEvents=', Transport.InvalidEvents, ' handlerFailures=', Transport.HandlerFailures,
      ' processTraceError=', Transport.ProcessTraceError, ' decodeCalls=', Stats.DecodeCalls);
    Writeln('threatIntelligence state=', GetEnumName(TypeInfo(TNativeOptionalProviderState), Ord(ThreatStatus.State)),
      ' error=', ThreatStatus.ErrorCode,
      ' events=', TInterlocked.CompareExchange(ThreatEvents, Int64(0), Int64(0)));
    Writeln('sessionStopped=', not Session.Running, ' finalSessionStatistics=', Session.HasFinalStatistics);
    Flush(Output);
  end;

  procedure PrintStatus(const AName: string; const AStatus: TNativeOptionalProviderResult);
  begin
    Writeln(AName, ' state=', GetEnumName(TypeInfo(TNativeOptionalProviderState), Ord(AStatus.State)),
      ' error=', AStatus.ErrorCode);
  end;

begin
  Seconds := 10;
  WantProfile := False;
  WantThreat := False;
  for I := 1 to ParamCount do
    if SameText(ParamStr(I), '--profile') then WantProfile := True
    else if SameText(ParamStr(I), '--threat-intelligence') then WantThreat := True
    else if (I = 1) and TryStrToInt(ParamStr(I), Seconds) then begin end
    else raise EArgumentException.Create('Usage: PerformanceTrace [1..60 seconds] [--profile] [--threat-intelligence]');
  if (Seconds < 1) or (Seconds > 60) then raise EArgumentOutOfRangeException.Create('seconds');
  FillChar(Counts, SizeOf(Counts), 0);
  MemoryStatus := Default(TNativeOptionalProviderResult);
  ProfileStatus := Default(TNativeOptionalProviderResult);
  ThreatStatus := Default(TNativeOptionalProviderResult);
  ThreatEvents := 0;
  Stopping := 0;
  Token := 0;
  PrivilegeError := 0;
  Checksum := 0;
  WorkCycles := 0;
  if WantProfile then PrivilegeError := AcquireProfilePrivilege(Token, Previous);
  try
    Coordinator := TNativeProcessCoordinator.Create(
      TNativeProcessSnapshotSource.Create(TNtdllSystemInformation.Create), 1);
    try
      Pipeline := TNativeProcessTracePipeline.Create(Coordinator, False, QueueCapacity, False, True);
      try
        Session := TNativeTraceSession.Create('NativeStackPerformance_' + IntToStr(GetCurrentProcessId),
          TNativeTraceSessionKind.SystemProvider);
        try
          Session.Start;
          Session.EnableProvider(NativeTraceSystemProcessProviderGuid,
            NativeTraceSystemProcessKwGeneral or NativeTraceSystemProcessKwThread);
          MemoryStatus := TNativeTraceOptionalProvider.TryEnable(Session, NativeTraceSystemMemoryProviderGuid,
            NativeTraceSystemMemoryKwHardFaults or NativeTraceSystemMemoryKwVirtualAlloc);
          if WantProfile and (PrivilegeError = 0) then
            ProfileStatus := TNativeTraceOptionalProvider.TryEnable(Session, NativeTraceSystemProfileProviderGuid,
              NativeTraceSystemProfileKwGeneral);
          // Explicit opt-in; no driver, protection-level changes or persistent configuration.
          if WantThreat then ThreatStatus := TNativeTraceOptionalProvider.TryEnable(Session,
            NativeTraceThreatIntelligenceGuid, UInt64($54), 4);
          PrintStatus('memory', MemoryStatus);
          PrintStatus('profile', ProfileStatus);
          Writeln('profilePrivilegeError=', PrivilegeError);
          Consumer := TNativeTraceConsumer.Create(Session.SessionName, QueueCapacity);
          try
            Consumer.HeaderFilter := function(const AHeader: TTraceEventHeader): Boolean
            var Event: TNativeTraceEvent;
            begin
              Event := Default(TNativeTraceEvent);
              Event.ProviderId := AHeader.ProviderId;
              Event.Descriptor := AHeader.Descriptor;
              Result := TNativeTracePerformance.IsCandidate(Event) or
                (IsEqualGUID(AHeader.ProviderId, NativeTraceThreatIntelligenceGuid) and WantThreat) or
                TNativeProcessTracePipeline.IsResourceTraceCandidate(AHeader);
              if Result and (TInterlocked.CompareExchange(Stopping, 0, 0) <> 0) then
                while (Consumer.Snapshot.Queue.Pending >= QueueCapacity - 1) and
                  (GetTickCount64 < StopDeadline) do Sleep(1);
            end;
            Consumer.OnEvent := procedure(const AEvent: TNativeTraceEvent)
            begin
              if IsEqualGUID(AEvent.ProviderId, NativeTraceThreatIntelligenceGuid) then
                TInterlocked.Increment(ThreatEvents)
              else Pipeline.Consume(AEvent);
            end;
            Batch := Coordinator.Reconcile;
            Consumer.Start;
            try
              Writeln('READY PerformanceTrace PID=', GetCurrentProcessId);
              Flush(Output);
              Deadline := GetTickCount64 + UInt64(Seconds) * 1000;
              NextReport := GetTickCount64 + 1000;
              NextWork := GetTickCount64;
              while GetTickCount64 < Deadline do
              begin
                Drain;
                if GetTickCount64 >= NextWork then
                begin
                  Region := VirtualAlloc(nil, 1024 * 1024, MEM_RESERVE or MEM_COMMIT, PAGE_READWRITE);
                  if Region = nil then RaiseLastOSError;
                  try
                    for I := 0 to 255 do PByte(NativeUInt(Region) + NativeUInt(I) * 4096)^ := Byte(I);
                    SpinUntil := GetTickCount64 + 20;
                    repeat Checksum := (Checksum shl 1) xor GetTickCount64;
                    until GetTickCount64 >= SpinUntil;
                  finally
                    if not VirtualFree(Region, 0, MEM_RELEASE) then RaiseLastOSError;
                  end;
                  Inc(WorkCycles);
                  NextWork := GetTickCount64 + 80;
                end;
                if GetTickCount64 >= NextReport then
                begin
                  Batch := Pipeline.Poll(Consumer, Session);
                  Report;
                  NextReport := GetTickCount64 + 1000;
                end;
                Sleep(5);
              end;
            finally
              try
                StopDeadline := GetTickCount64 + 10000;
                TInterlocked.Exchange(Stopping, 1);
                Session.Stop;
                while not Consumer.Snapshot.ProcessThreadExited and (GetTickCount64 < StopDeadline) do
                begin Drain; Sleep(5); end;
                if not Consumer.Snapshot.ProcessThreadExited then
                  raise Exception.Create('Performance receive worker did not finish after stop');
              finally Consumer.Stop; end;
            end;
            while Pipeline.ObservationStats.Pending <> 0 do Drain;
            Report;
          finally Consumer.Free; end;
        finally Session.Free; end;
      finally Pipeline.Free; end;
    finally Coordinator.Free; end;
  finally
    if Token <> 0 then
    begin
      SetLastError(ERROR_SUCCESS);
      RestoreReturned := 0;
      if not AdjustTokenPrivileges(Token, False, Previous, 0, nil, RestoreReturned) then RestoreError := GetLastError
      else RestoreError := GetLastError;
      CloseHandle(Token);
      if RestoreError <> ERROR_SUCCESS then
        raise Exception.CreateFmt('Profile privilege restore failed: %d', [RestoreError]);
      Writeln('profilePrivilegeRestored=TRUE');
    end;
  end;
end;

begin
  try Run;
  except on E: Exception do begin Writeln(ErrOutput, E.ClassName, ': ', E.Message); ExitCode := 1; end; end;
end.
