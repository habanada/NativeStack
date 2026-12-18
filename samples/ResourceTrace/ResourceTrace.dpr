// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program ResourceTrace;

{$APPTYPE CONSOLE}

uses
  Winapi.Windows, System.SysUtils, System.Classes, System.TypInfo, System.SyncObjs, NativeProcesses.Snapshots, NativeProcesses.NtApi.Ntdll,
  NativeProcesses.Monitoring.Coordinator, NativeProcesses.Monitoring.Pipeline,
  NativeProcesses.Monitoring.Observations, NativeTrace.Session, NativeTrace.Consumer,
  NativeTrace.SystemProviders, NativeTrace.Events, NativeTrace.Records;

function ActiveProcessorCount(AGroup: Word): Cardinal; stdcall;
  external 'kernel32.dll' name 'GetActiveProcessorCount';

const
  ResourceQueueCapacity = 32768;

procedure Run;
var
  Coordinator: TNativeProcessCoordinator;
  Pipeline: TNativeProcessTracePipeline;
  Session: TNativeTraceSession;
  Consumer: TNativeTraceConsumer;
  Batch: TNativeMonitorBatch;
  Stats: TNativePipelineDiagnostics;
  Seconds: Integer;
  Deadline, NextReport, NowTick, ShutdownDeadline: UInt64;
  Seen: array[TNativeObservationKind] of UInt64;
  Printed: array[TNativeObservationKind] of Integer;
  TotalSeen, DetailOmitted, LastFailureSequence, LastSlowHandlers: UInt64;
  SelfReadBytes: UInt64;
  SelfReadObserved, SelfReadNamed, SelfReadObjectNamed: UInt64;
  SelfRead: TFileStream;
  SelfReadBuffer: TBytes;
  ReadSelf: Boolean;
  BytesRead: Integer;
  StoppingSession: Integer;

  procedure DrainAvailable;
  var
    Item: TNativeProcessObservation;
  begin
    for Item in Pipeline.DrainObservations(8192) do
    begin
      Inc(TotalSeen);
      Inc(Seen[Item.Kind]);
      if ReadSelf and (Item.Kind = TNativeObservationKind.FileRead) and
        (Item.Identity.ProcessId = GetCurrentProcessId) and (Item.ThreadId = GetCurrentThreadId) then
      begin
        Inc(SelfReadObserved);
        if SameText(ExtractFileName(Item.Description), ExtractFileName(ParamStr(0))) then
        begin
          Inc(SelfReadNamed);
          if Item.NameFromObjectCache then Inc(SelfReadObjectNamed);
        end;
      end;
      // Limit console work, not collection. Every dequeued item is counted.
      if Printed[Item.Kind] >= 2 then
      begin
        Inc(DetailOmitted);
        Continue;
      end;
      Inc(Printed[Item.Kind]);
      Write('kind=', GetEnumName(TypeInfo(TNativeObservationKind), Ord(Item.Kind)),
        ' PID=', Item.Identity.ProcessId,
        ' attribution=', GetEnumName(TypeInfo(TNativeObservationAttribution), Ord(Item.Attribution)));
      if (Item.ThreadId <> 0) and (Item.ThreadId <> High(Cardinal)) then Write(' TID=', Item.ThreadId);
      if Item.Description <> '' then Write(' name=', Item.Description);
      if Item.Kind in [TNativeObservationKind.FileRead, TNativeObservationKind.FileWrite] then
      begin
        if Item.NameFromObjectCache then Write(' nameSource=FileObject')
        else if Item.NameFromCache then Write(' nameSource=FileKey')
        else Write(' nameSource=Unknown');
      end;
      if Item.Size <> 0 then Write(' size=', Item.Size);
      if Item.HasResourceStatus then Write(' opcode=', Item.ResourceOpcode,
        ' status=0x', IntToHex(Item.ResourceStatus, 8));
      if Item.Kind in [TNativeObservationKind.NetworkSend, TNativeObservationKind.NetworkReceive,
        TNativeObservationKind.NetworkConnect, TNativeObservationKind.NetworkDisconnect,
        TNativeObservationKind.NetworkAccept, TNativeObservationKind.NetworkReconnect,
        TNativeObservationKind.NetworkRetransmit] then
        Write(' sourcePort=', Item.SourcePort, ' destinationPort=', Item.DestinationPort,
          ' UDP=', Item.IsUdp, ' IPv6=', Item.IPv6);
      Writeln;
    end;
  end;

  procedure Report;
  var
    Kind: TNativeObservationKind;
    ConsumerStats: TNativeTraceConsumerStats;
  begin
    Stats := Pipeline.Diagnostics(Consumer, Session);
    ConsumerStats := Consumer.Snapshot;
    Writeln('observed=', TotalSeen, ' detailOmitted=', DetailOmitted,
      ' pending=', Stats.Observations.Pending, ' observationDrops=', Stats.Observations.Dropped,
      ' consumerDrops=', Stats.Trace.QueueDropped, ' ETWLost=', Stats.Trace.EventsLost,
      ' realTimeBuffersLost=', Stats.Trace.RealTimeBuffersLost,
      ' invalidEvents=', Stats.Trace.InvalidEvents, ' handlerFailures=', Stats.Trace.HandlerFailures,
      ' schemaFailures=', Stats.SchemaFailures, ' propertyFailures=', Stats.PropertyFailures,
      ' decodeCalls=', Stats.DecodeCalls, ' schemaCacheHits=', Stats.SchemaCache.Hits,
      ' schemaCacheMisses=', Stats.SchemaCache.Misses,
      ' consumerPending=', ConsumerStats.Queue.Pending, ' delivered=', ConsumerStats.Delivered,
      ' consumerPeakPending=', ConsumerStats.Queue.HighWaterMark, ' consumerCapacity=', ResourceQueueCapacity,
      ' processTraceError=', ConsumerStats.ProcessTraceError,
      ' filteredEvents=', ConsumerStats.FilteredEvents,
      ' registryFastPath=', Stats.RegistryFastPathEvents,
      ' networkFastPath=', Stats.NetworkFastPathEvents, ' activityFastPath=', Stats.ActivityFastPathEvents,
      ' fileNameFastPath=', Stats.FileNameFastPathEvents, ' processFastPath=', Stats.ProcessFastPathEvents,
      ' fileIoFastPath=', Stats.FileIoFastPathEvents,
      ' fileLifecycleFastPath=', Stats.FileLifecycleFastPathEvents,
      ' fileMutationFastPath=', Stats.FileMutationFastPathEvents,
      ' selfReadBytes=', SelfReadBytes,
      ' selfReadObserved=', SelfReadObserved, ' selfReadNamed=', SelfReadNamed,
      ' selfReadObjectNamed=', SelfReadObjectNamed,
      ' slowHandlers=', ConsumerStats.DeliveryTimings.SlowHandlers,
      ' maxSlowHandlerMs=', ConsumerStats.DeliveryTimings.MaxDurationMs,
      ' nameCacheMisses=', Stats.ResourceNames.Misses, ' nameCacheResets=', Stats.ResourceNames.Resets,
      ' nameKeyHits=', Stats.ResourceNames.KeyHits, ' nameObjectHits=', Stats.ResourceNames.ObjectHits,
      ' objectNameEntries=', Stats.ResourceNames.ObjectEntries,
      ' nameInvalidations=', Stats.ResourceNames.MutationEvents,
      ' nameTombstones=', Stats.ResourceNames.InvalidatedEntries,
      ' nameRundownSeen=', Stats.ResourceNames.RundownNames,
      ' nameIgnoredOlderUpdates=', Stats.ResourceNames.IgnoredOlderUpdates);
    Writeln('sessionStopped=', not Session.Running, ' finalSessionStatistics=', Session.HasFinalStatistics);
    if Stats.LastPropertyFailure.Sequence > LastFailureSequence then
    begin
      Writeln('  propertyFailure provider=', GUIDToString(Stats.LastPropertyFailure.ProviderId),
        ' eventId=', Stats.LastPropertyFailure.EventId, ' version=', Stats.LastPropertyFailure.Version,
        ' opcode=', Stats.LastPropertyFailure.Opcode, ' property=', Stats.LastPropertyFailure.PropertyName,
        ' operation=', Stats.LastPropertyFailure.Operation, ' status=', Stats.LastPropertyFailure.Status);
      LastFailureSequence := Stats.LastPropertyFailure.Sequence;
    end;
    if ConsumerStats.DeliveryTimings.SlowHandlers > LastSlowHandlers then
    begin
      Writeln('  slowDelivery provider=', GUIDToString(ConsumerStats.DeliveryTimings.ProviderId),
        ' eventId=', ConsumerStats.DeliveryTimings.EventId, ' version=', ConsumerStats.DeliveryTimings.Version,
        ' opcode=', ConsumerStats.DeliveryTimings.Opcode, ' durationMs=', ConsumerStats.DeliveryTimings.LastDurationMs);
      LastSlowHandlers := ConsumerStats.DeliveryTimings.SlowHandlers;
    end;
    for Kind := Low(TNativeObservationKind) to High(TNativeObservationKind) do
      if Seen[Kind] <> 0 then
        Writeln('  ', GetEnumName(TypeInfo(TNativeObservationKind), Ord(Kind)), '=', Seen[Kind]);
    FillChar(Printed, SizeOf(Printed), 0);
  end;
begin
  FillChar(Seen, SizeOf(Seen), 0);
  FillChar(Printed, SizeOf(Printed), 0);
  TotalSeen := 0;
  DetailOmitted := 0;
  LastFailureSequence := 0;
  LastSlowHandlers := 0;
  SelfReadBytes := 0;
  SelfReadObserved := 0;
  SelfReadNamed := 0;
  SelfReadObjectNamed := 0;
  SelfRead := nil;
  StoppingSession := 0;
  ReadSelf := (ParamCount = 2) and SameText(ParamStr(2), '--read-self');
  Seconds := 5;
  if ParamCount > 0 then Seconds := StrToInt(ParamStr(1));
  if (Seconds < 1) or (Seconds > 60) or (ParamCount > 2) or
    ((ParamCount = 2) and not ReadSelf) then
    raise EArgumentException.Create('Usage: ResourceTrace [1..60 seconds] [--read-self]');
  Coordinator := TNativeProcessCoordinator.Create(
    TNativeProcessSnapshotSource.Create(TNtdllSystemInformation.Create), ActiveProcessorCount($FFFF));
  try
    // Registry events use emitter PIDs. Keep their attribution explicitly provisional.
    Pipeline := TNativeProcessTracePipeline.Create(Coordinator, True, ResourceQueueCapacity, True);
    try
      Session := TNativeTraceSession.Create('NativeStackResources_' + IntToStr(GetCurrentProcessId),
        TNativeTraceSessionKind.SystemProvider);
      try
        Session.Start;
        Session.EnableProvider(NativeTraceSystemProcessProviderGuid, NativeTraceSystemProcessKwGeneral or
          NativeTraceSystemProcessKwThread or NativeTraceSystemProcessKwLoader);
        Session.EnableProvider(NativeTraceSystemIoProviderGuid, NativeTraceSystemIoKwFileName or
          NativeTraceSystemIoKwFile or NativeTraceSystemIoKwFileInit or NativeTraceSystemIoKwNetwork);
        Session.EnableProvider(NativeTraceSystemRegistryProviderGuid, NativeTraceSystemRegistryKwGeneral);
        Consumer := TNativeTraceConsumer.Create(Session.SessionName, ResourceQueueCapacity);
        try
          Consumer.MeasureDelivery := True;
          Consumer.HeaderFilter := function(const AHeader: TTraceEventHeader): Boolean
            begin
              Result := TNativeProcessTracePipeline.IsResourceTraceCandidate(AHeader);
              // Stop can emit a large finite rundown burst. Apply bounded backpressure
              // on this sample's single receive worker while delivery stays active.
              // Normal real-time capture remains nonblocking and reports overload.
              if Result and (TInterlocked.CompareExchange(StoppingSession, 0, 0) <> 0) then
                while (Consumer.Snapshot.Queue.Pending >= ResourceQueueCapacity - 1) and
                  (GetTickCount64 < ShutdownDeadline) do Sleep(1);
            end;
          Consumer.OnEvent := procedure(const AEvent: TNativeTraceEvent)
            begin Pipeline.Consume(AEvent); end;
          Batch := Coordinator.Reconcile;
          Consumer.Start;
          try
            if ReadSelf then
            begin
              SetLength(SelfReadBuffer, 65536);
              SelfRead := TFileStream.Create(ParamStr(0), fmOpenRead or fmShareDenyNone);
            end;
            NowTick := GetTickCount64;
            Writeln('READY ResourceTrace PID=', GetCurrentProcessId);
            Flush(Output);
            Deadline := NowTick + UInt64(Seconds) * 1000;
            NextReport := NowTick + 1000;
            while GetTickCount64 < Deadline do
            begin
              DrainAvailable;
              NowTick := GetTickCount64;
              if NowTick >= NextReport then
              begin
                if SelfRead <> nil then
                begin
                  SelfRead.Position := 0;
                  BytesRead := SelfRead.Read(SelfReadBuffer[0], Length(SelfReadBuffer));
                  if BytesRead < 0 then raise EReadError.Create('Cannot read sample executable');
                  Inc(SelfReadBytes, UInt64(BytesRead));
                end;
                Batch := Pipeline.Poll(Consumer, Session);
                Report;
                NextReport := GetTickCount64 + 1000;
              end;
              Sleep(10);
            end;
          finally
            try SelfRead.Free;
            finally
              try
                ShutdownDeadline := GetTickCount64 + 10000;
                TInterlocked.Exchange(StoppingSession, 1);
                Session.Stop;
                while not Consumer.Snapshot.ProcessThreadExited and (GetTickCount64 < ShutdownDeadline) do
                begin
                  DrainAvailable;
                  Sleep(10);
                end;
                if not Consumer.Snapshot.ProcessThreadExited then
                  raise Exception.Create('ETW receive thread did not finish after session stop');
              finally Consumer.Stop; end;
            end;
          end;
          DrainAvailable;
          Report;
        finally Consumer.Free; end;
      finally Session.Free; end;
    finally Pipeline.Free; end;
  finally Coordinator.Free; end;
end;

begin
  try Run;
  except
    on E: Exception do begin Writeln(ErrOutput, E.ClassName, ': ', E.Message); ExitCode := 1; end;
  end;
end.
