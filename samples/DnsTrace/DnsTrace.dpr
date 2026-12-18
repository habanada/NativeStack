// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program DnsTrace;

{$APPTYPE CONSOLE}
{$B-}

uses
  Winapi.Windows, Winapi.WinSock2, System.SysUtils, System.Generics.Collections,
  NativeTrace.Events, NativeTrace.Records, NativeTrace.Session, NativeTrace.Consumer,
  NativeTrace.Dns, NativeTrace.OptionalProviders, NativeTrace.SystemProviders,
  NativeProcesses.NtApi.Ntdll, NativeProcesses.Snapshots,
  NativeProcesses.Monitoring.Coordinator, NativeProcesses.Monitoring.Pipeline,
  NativeProcesses.Monitoring.Observations, NativeProcesses.Monitoring.Dns,
  NativeProcesses.Monitoring.EtwDns, NativeProcesses.Monitoring.TraceHealth,
  NativeTrace.Archive, NativeTrace.Properties, NativeProcesses.Monitoring.TraceArchive;

function QueryLocalDns(AName: PWideChar; AType: Word; AOptions: Cardinal;
  AExtra: Pointer; out ARecords: Pointer; AReserved: Pointer): Cardinal; stdcall;
  external 'dnsapi.dll' name 'DnsQuery_W';
procedure FreeLocalDns(ARecords: Pointer; AType: Integer); stdcall;
  external 'dnsapi.dll' name 'DnsFree';

procedure Check(AValue: Boolean; const AMessage: string);
begin if not AValue then raise Exception.Create(AMessage); end;

procedure Run;
var
  Coordinator: TNativeProcessCoordinator; Pipeline: TNativeProcessTracePipeline;
  History: TNativeDnsHistory; Adapter: TNativeProcessEtwDnsAdapter;
  Session: TNativeTraceSession; Consumer: TNativeTraceConsumer;
  Networks: TList<TNativeProcessObservation>;
  Provider: TNativeOptionalProviderResult; Wsa: TWSAData;
  Udp: TSocket; Address: TSockAddrIn; AddressSize: Integer; Packet: Byte;
  Records: Pointer; LastQueryError: Cardinal;
  Deadline, NextWork, NextPoll, StopDeadline, LastSequence: UInt64;
  QueryCalls, QueryFailures, Sends, OwnCompleted, OwnAddresses, TemporalMatches, DetailsPrinted: UInt64;
  Seconds, I: Integer; SelfTest, WsaReady: Boolean;
  RecordPath: string;
  RecordStream: TNativeArchiveFileStream;
  Recorder: TNativeArchiveWriter;
  RecordQueue: TNativeArchiveQueue;
  RecordDecoder: TNativeTraceDnsDecoder;

  procedure Save(const AItem: TNativeRecordedItem);
  begin if Recorder <> nil then TNativeMonitoringArchive.Append(Recorder, AItem); end;

  procedure DrainRecording;
  var Frame: TNativeArchiveFrame; Count: Integer; Bytes: UInt64;
  begin
    if RecordQueue = nil then Exit;
    Count := 0; Bytes := 0;
    while (Count < 256) and (Bytes < 4194304) and RecordQueue.TryPop(Frame) do
    begin
      Recorder.Append(Frame.Kind, Frame.Timestamp, Frame.Payload);
      Inc(Count); Inc(Bytes, UInt64(Length(Frame.Payload)) + 32);
    end;
  end;

  procedure SaveContext;
  var Item: TNativeRecordedItem; Time: TFileTime;
  begin
    if Recorder = nil then Exit;
    GetSystemTimeAsFileTime(Time);
    Item := Default(TNativeRecordedItem); Move(Time, Item.Timestamp, 8);
    Item.Kind := NativeArchiveProcesses; Item.Processes := Coordinator.Registry.Snapshot; Save(Item);
    Item.Kind := NativeArchiveHealth;
    Item.Health := ReadTraceHealth(Consumer, Session, Pipeline.ObservationStats.Dropped); Save(Item);
  end;

  procedure FinishRecording;
  var Item: TNativeRecordedItem;
  begin
    if Recorder = nil then Exit;
    while RecordQueue.Stats.Pending > 0 do DrainRecording;
    Item := Default(TNativeRecordedItem); Item.Kind := NativeArchiveCaptureLoss;
    Item.CaptureDropped := RecordQueue.Stats.Dropped; Save(Item); Recorder.Finish;
    Writeln('recording complete=', Recorder.Finished, ' dropped=', RecordQueue.Stats.Dropped, ' pending=', RecordQueue.Stats.Pending);
  end;

  procedure Drain;
  var Item: TNativeProcessObservation; Dns: TNativeDnsObservation; Saved: TNativeRecordedItem;
  begin
    DrainRecording;
    for Item in Pipeline.DrainObservations(8192) do
    begin
      if Recorder <> nil then
      begin Saved := Default(TNativeRecordedItem); Saved.Kind := NativeArchiveObservation;
        Saved.Timestamp := Item.Timestamp; Saved.Observation := Item; Save(Saved); end;
      if (Item.Identity.ProcessId = GetCurrentProcessId) and
        (Item.Kind in [TNativeObservationKind.NetworkSend, TNativeObservationKind.NetworkConnect,
          TNativeObservationKind.NetworkReconnect]) then
      begin if Networks.Count < 256 then Networks.Add(Item); end;
    end;
    for Dns in History.Snapshot do
    begin
      if Dns.Sequence <= LastSequence then Continue;
      LastSequence := Dns.Sequence;
      if Recorder <> nil then
      begin Saved := Default(TNativeRecordedItem); Saved.Kind := NativeArchiveDns;
        Saved.Timestamp := Dns.Timestamp; Saved.Dns := Dns; Save(Saved); end;
      if not SelfTest and (DetailsPrinted < 8) then
      begin
        Writeln('dnsObserved emitterPID=', Dns.EmitterProcessId, ' query=', Dns.QueryName,
          ' completed=', Dns.Kind = TNativeDnsObservationKind.Completed, ' hasStatus=', Dns.HasStatus,
          ' status=', Dns.QueryStatus, ' addresses=', Length(Dns.Addresses),
          ' snapshotIdentity=', Dns.SnapshotIdentityAvailable, ' requesterProven=FALSE');
        Inc(DetailsPrinted);
      end;
      if (Dns.EmitterProcessId = GetCurrentProcessId) and (Dns.Kind = TNativeDnsObservationKind.Completed) and
        Dns.HasStatus and (Dns.QueryStatus = 0) and SameText(Dns.QueryName, 'localhost') then
      begin
        Inc(OwnCompleted); Inc(OwnAddresses, UInt64(Length(Dns.Addresses)));
        if OwnCompleted <= 2 then
          Writeln('dnsObserved emitterPID=', Dns.EmitterProcessId, ' query=localhost type=', Dns.QueryType,
            ' status=', Dns.QueryStatus, ' addresses=', Length(Dns.Addresses),
            ' snapshotIdentity=', Dns.SnapshotIdentityAvailable, ' requesterProven=FALSE');
      end;
    end;
  end;

  procedure CountCorrelations;
  var Item: TNativeProcessObservation; Match: TNativeDnsCorrelation;
  begin
    TemporalMatches := 0;
    for Item in Networks do
    begin
      Match := History.Correlate(Item);
      if Match.State = TNativeDnsCorrelationState.TemporalCandidates then Inc(TemporalMatches);
    end;
  end;

  procedure Report;
  var DnsStats: TNativeDnsAdapterStats; Transport: TNativeTraceConsumerStats;
    PipelineStats: TNativePipelineDiagnostics; RecordStats: TNativeTraceDecoderStats;
  begin
    Drain; CountCorrelations;
    DnsStats := Adapter.Stats; Transport := Consumer.Snapshot;
    if RecordDecoder <> nil then
    begin RecordStats := RecordDecoder.Stats; Inc(DnsStats.Decoder.SchemaFailures, RecordStats.SchemaFailures);
      Inc(DnsStats.Decoder.PropertyFailures, RecordStats.PropertyFailures); end;
    PipelineStats := Pipeline.Diagnostics(Consumer, Session);
    Writeln('dns decoded=', DnsStats.Decoded, ' ownCompleted=', OwnCompleted, ' ownAddresses=', OwnAddresses,
      ' queryCalls=', QueryCalls, ' queryError=', LastQueryError, ' queryFailures=', QueryFailures, ' udpSends=', Sends,
      ' ownNetwork=', Networks.Count, ' temporalMatches=', TemporalMatches,
      ' malformed=', DnsStats.Malformed, ' unsupported=', DnsStats.Unsupported,
      ' unbound=', DnsStats.UnboundIdentity, ' historyEntries=', History.Stats.Entries,
      ' historyEvicted=', History.Stats.Evicted, ' historyResets=', History.Stats.Resets,
      ' consumerDrops=', Transport.Queue.Dropped, ' observationDrops=', PipelineStats.Observations.Dropped,
      ' pending=', PipelineStats.Observations.Pending, ' consumerPending=', Transport.Queue.Pending,
      ' ETWLost=', PipelineStats.Trace.EventsLost, ' realTimeBuffersLost=', PipelineStats.Trace.RealTimeBuffersLost,
      ' invalidEvents=', Transport.InvalidEvents, ' handlerFailures=', Transport.HandlerFailures,
      ' schemaFailures=', DnsStats.Decoder.SchemaFailures + PipelineStats.SchemaFailures,
      ' propertyFailures=', DnsStats.Decoder.PropertyFailures + PipelineStats.PropertyFailures,
      ' processTraceError=', Transport.ProcessTraceError);
    Writeln('correlationMode=TemporalOnly causalityProven=FALSE sessionStopped=', not Session.Running,
      ' finalSessionStatistics=', Session.HasFinalStatistics);
    Flush(Output);
  end;

  procedure Work;
  begin
    Records := nil;
    try
      // NO_WIRE_QUERY: inspect local resolver data without an external DNS request.
      LastQueryError := QueryLocalDns('localhost', 1, $10, nil, Records, nil);
      Inc(QueryCalls);
      if LastQueryError <> 0 then Inc(QueryFailures);
    finally if Records <> nil then FreeLocalDns(Records, 1); end;
    Packet := 1;
    Check(sendto(Udp, Packet, 1, 0, PSockAddr(@Address), SizeOf(Address)) = 1, 'Loopback UDP send failed');
    Inc(Sends);
  end;

begin
  Seconds := 10; SelfTest := False; I := 1;
  while I <= ParamCount do
  begin
    if ParamStr(I) = '--self-test' then SelfTest := True
    else if (ParamStr(I) = '--record') and (I < ParamCount) then
    begin Inc(I); RecordPath := ParamStr(I); Check(RecordPath <> '', 'Recording path is empty'); end
    else if (I = 1) and TryStrToInt(ParamStr(I), Seconds) then begin end
    else raise EArgumentException.Create('Usage: DnsTrace [1..60 seconds] [--self-test] [--record NEWFILE.nstr]');
    Inc(I);
  end;
  Check((Seconds >= 1) and (Seconds <= 60), 'DNS trace duration');
  LastSequence := 0; QueryCalls := 0; Sends := 0; OwnCompleted := 0; OwnAddresses := 0;
  QueryFailures := 0; DetailsPrinted := 0;
  LastQueryError := 0; TemporalMatches := 0; WsaReady := False; Udp := INVALID_SOCKET;
  RecordStream := nil; Recorder := nil; RecordQueue := nil; RecordDecoder := nil;
  try
  if RecordPath <> '' then
  begin
    RecordStream := TNativeArchiveFileStream.Create(RecordPath, True);
    Recorder := TNativeArchiveWriter.Create(RecordStream, TNativeArchiveHeader.Default, TNativeArchiveLimits.Default);
    RecordQueue := TNativeArchiveQueue.Create; RecordDecoder := TNativeTraceDnsDecoder.Create;
  end;
  Coordinator := TNativeProcessCoordinator.Create(TNativeProcessSnapshotSource.Create(TNtdllSystemInformation.Create), 1);
  try
    Pipeline := TNativeProcessTracePipeline.Create(Coordinator, True, 32768, True);
    try
      History := TNativeDnsHistory.Create;
      try
        Adapter := TNativeProcessEtwDnsAdapter.Create(Coordinator.Registry, History);
        try
          Networks := TList<TNativeProcessObservation>.Create;
          try
            Session := TNativeTraceSession.Create('NativeStackDns_' + IntToStr(GetCurrentProcessId), TNativeTraceSessionKind.SystemProvider);
            try
              Session.Start;
              Session.EnableProvider(NativeTraceSystemProcessProviderGuid, NativeTraceSystemProcessKwGeneral);
              Session.EnableProvider(NativeTraceSystemIoProviderGuid, NativeTraceSystemIoKwNetwork);
              Provider := TNativeTraceOptionalProvider.TryEnable(Session, NativeTraceDnsClientGuid, High(UInt64));
              Writeln('dnsProvider enabled=', Provider.State = TNativeOptionalProviderState.Enabled, ' error=', Provider.ErrorCode);
              Check(Provider.State = TNativeOptionalProviderState.Enabled, 'DNS provider enable failed');
              Consumer := TNativeTraceConsumer.Create(Session.SessionName, 32768);
              try
                Consumer.HeaderFilter := function(const AHeader: TTraceEventHeader): Boolean
                begin
                  Result := (IsEqualGUID(AHeader.ProviderId, NativeTraceDnsClientGuid) and
                    ((AHeader.Descriptor.Id = 3006) or (AHeader.Descriptor.Id = 3008))) or
                    TNativeProcessTracePipeline.IsResourceTraceCandidate(AHeader);
                end;
                Consumer.OnEvent := procedure(const AEvent: TNativeTraceEvent)
                var Properties: TNativeTracePropertyResult; Empty: TNativeTracePropertyResult; Payload: TBytes;
                begin
                  if TNativeTraceDnsDecoder.IsCandidate(AEvent) then
                  begin
                    if RecordDecoder <> nil then
                    begin
                      Properties := RecordDecoder.DecodeProperties(AEvent);
                      Payload := NativeArchiveEncodeEvent(AEvent, Properties, True);
                      RecordQueue.TryAdd(NativeArchiveTraceRecord, AEvent.TimeStamp, Payload);
                      Adapter.ConsumeDecoded(AEvent, Properties);
                    end
                    else Adapter.Consume(AEvent);
                  end
                  else
                  begin
                    if RecordQueue <> nil then
                    begin Empty := Default(TNativeTracePropertyResult);
                      RecordQueue.TryAdd(NativeArchiveTraceRecord, AEvent.TimeStamp, NativeArchiveEncodeEvent(AEvent, Empty, False)); end;
                    Pipeline.Consume(AEvent);
                  end;
                end;
                Coordinator.Reconcile;
                Consumer.Start;
                try
                  SaveContext;
                  if SelfTest then
                  begin
                    Check(WSAStartup($0202, Wsa) = 0, 'WSAStartup failed'); WsaReady := True;
                    Udp := socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
                    Check(Udp <> INVALID_SOCKET, 'Loopback UDP socket');
                    Address := Default(TSockAddrIn); Address.sin_family := AF_INET;
                    Address.sin_addr.S_addr := $0100007F;
                    Check(bind(Udp, PSockAddr(@Address)^, SizeOf(Address)) = 0, 'Loopback bind failed');
                    AddressSize := SizeOf(Address);
                    Check(getsockname(Udp, PSockAddr(@Address)^, AddressSize) = 0, 'Loopback endpoint failed');
                  end;
                  Deadline := GetTickCount64 + UInt64(Seconds) * 1000;
                  NextWork := GetTickCount64 + 500; NextPoll := GetTickCount64 + 1000;
                  while GetTickCount64 < Deadline do
                  begin
                    Drain;
                    if SelfTest and (GetTickCount64 >= NextWork) then begin Work; NextWork := GetTickCount64 + 1000; end;
                    if GetTickCount64 >= NextPoll then
                    begin
                      Pipeline.Poll(Consumer, Session);
                      Adapter.ObserveHealth(ReadTraceHealth(Consumer, Session, Pipeline.ObservationStats.Dropped));
                      SaveContext;
                      Report; NextPoll := GetTickCount64 + 1000;
                    end;
                    Sleep(10);
                  end;
                finally
                  if Udp <> INVALID_SOCKET then begin closesocket(Udp); Udp := INVALID_SOCKET; end;
                  if WsaReady then begin WSACleanup; WsaReady := False; end;
                  try
                    StopDeadline := GetTickCount64 + 10000; Session.Stop;
                    while not Consumer.Snapshot.ProcessThreadExited and (GetTickCount64 < StopDeadline) do
                    begin Drain; Sleep(10); end;
                    Check(Consumer.Snapshot.ProcessThreadExited, 'DNS receive thread did not stop');
                  finally Consumer.Stop; end;
                end;
                while Pipeline.ObservationStats.Pending > 0 do Drain;
                Adapter.ObserveHealth(ReadTraceHealth(Consumer, Session, Pipeline.ObservationStats.Dropped));
                Report;
                if Recorder <> nil then
                begin
                  SaveContext;
                  FinishRecording;
                  if SelfTest then Check(RecordQueue.Stats.Dropped = 0, 'Recording queue lost events');
                end;
                if SelfTest then
                begin
                  Check((OwnCompleted > 0) and (OwnAddresses > 0) and (TemporalMatches > 0) and
                    (QueryFailures = 0), 'Controlled DNS/loopback observations incomplete');
                  Writeln('PASS: observed local DNS completion and temporal loopback candidates; causality is not established');
                end;
              finally Consumer.Free; end;
            finally Session.Free; end;
          finally Networks.Free; end;
        finally Adapter.Free; end;
      finally History.Free; end;
    finally Pipeline.Free; end;
  finally Coordinator.Free; end;
  finally RecordDecoder.Free; RecordQueue.Free; Recorder.Free; RecordStream.Free; end;
end;

begin
  try SetTextCodePage(Output, CP_UTF8); Run;
  except on E: Exception do begin Writeln(ErrOutput, 'FAIL: ', E.Message); ExitCode := 1; end; end;
end.
