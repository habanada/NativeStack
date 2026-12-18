// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program RecordReplay;

{$APPTYPE CONSOLE}
{$B-}

uses
  System.SysUtils, System.Classes, System.Generics.Collections,
  NativeTrace.Archive, NativeProcesses.Processes,
  NativeProcesses.Monitoring.TraceArchive, NativeProcesses.Monitoring.Dns,
  NativeProcesses.Monitoring.Observations, NativeProcesses.Monitoring.Health;

procedure Check(AValue: Boolean; const AMessage: string);
begin if not AValue then raise Exception.Create(AMessage); end;

procedure MakeFixture(const APath: string);
var Stream: TNativeArchiveFileStream; Writer: TNativeArchiveWriter; Item: TNativeRecordedItem;
begin
  Stream := TNativeArchiveFileStream.Create(APath, True);
  try
    Writer := TNativeArchiveWriter.Create(Stream, TNativeArchiveHeader.Default, TNativeArchiveLimits.Default);
    try
      Item := Default(TNativeRecordedItem); Item.Kind := NativeArchiveProcesses; Item.Timestamp := 200000000;
      SetLength(Item.Processes, 1); Item.Processes[0].ProcessId := 42; Item.Processes[0].CreateTime := 100000000;
      Item.Processes[0].ImageName := 'offline-fixture-' + #$00C4 + '.exe'; TNativeMonitoringArchive.Append(Writer, Item);
      Item := Default(TNativeRecordedItem); Item.Kind := NativeArchiveDns; Item.Timestamp := 200000000;
      Item.Dns.Identity.ProcessId := 42; Item.Dns.Identity.CreateTime := 100000000;
      Item.Dns.EmitterProcessId := 42; Item.Dns.SnapshotIdentityAvailable := True;
      Item.Dns.Timestamp := Item.Timestamp; Item.Dns.QueryName := 'example.invalid';
      Item.Dns.QueryType := 1; Item.Dns.QueryOptions := High(UInt64); Item.Dns.HasStatus := True;
      Item.Dns.Kind := TNativeDnsObservationKind.Completed;
      SetLength(Item.Dns.Addresses, 1); Item.Dns.Addresses[0] := TBytes.Create(192,0,2,1);
      TNativeMonitoringArchive.Append(Writer, Item);
      Item := Default(TNativeRecordedItem); Item.Kind := NativeArchiveObservation; Item.Timestamp := 200000100;
      Item.Observation.Identity.ProcessId := 42; Item.Observation.Identity.CreateTime := 100000000;
      Item.Observation.Kind := TNativeObservationKind.NetworkConnect; Item.Observation.Timestamp := Item.Timestamp;
      Item.Observation.DestinationAddress := TBytes.Create(192,0,2,1); Item.Observation.DestinationPort := 443;
      TNativeMonitoringArchive.Append(Writer, Item);
      Item := Default(TNativeRecordedItem); Item.Kind := NativeArchiveHealth; Item.Health.SessionGeneration := 1;
      Item.Health.ConsumerGeneration := 1; TNativeMonitoringArchive.Append(Writer, Item);
      Item := Default(TNativeRecordedItem); Item.Kind := NativeArchiveCaptureLoss; TNativeMonitoringArchive.Append(Writer, Item);
      Writer.Finish;
    finally Writer.Free; end;
  finally Stream.Free; end;
end;

procedure Inspect(const APath: string; AExpectFixture: Boolean);
var Stream: TNativeArchiveFileStream; History: TNativeDnsHistory; Health: TNativeTraceHealthTracker;
  Networks: TList<TNativeProcessObservation>; Count, Events, Properties, Dns, Observations,
  ProcessSnapshots, HealthFrames, CaptureDropped, Matches: UInt64;
  Item: TNativeProcessObservation; Correlation: TNativeDnsCorrelation; HasLoss: Boolean;
begin
  Count := 0; Events := 0; Properties := 0; Dns := 0; Observations := 0;
  ProcessSnapshots := 0; HealthFrames := 0; CaptureDropped := 0; Matches := 0; HasLoss := False;
  Stream := TNativeArchiveFileStream.Create(APath, False);
  try
    History := TNativeDnsHistory.Create;
    try
      Health := TNativeTraceHealthTracker.Create;
      try
        Networks := TList<TNativeProcessObservation>.Create;
        try
          Count := TNativeMonitoringArchive.Replay(Stream, TNativeArchiveLimits.Default,
            procedure(const AHeader: TNativeArchiveHeader; const AItem: TNativeRecordedItem)
            begin
              case AItem.Kind of
                NativeArchiveTraceRecord: begin Inc(Events); if AItem.HasProperties then Inc(Properties); end;
                NativeArchiveProcesses: Inc(ProcessSnapshots);
                NativeArchiveDns: begin Inc(Dns); Check(History.Add(AItem.Dns), 'Recorded DNS observation is ineligible for history storage'); end;
                NativeArchiveObservation:
                begin
                  Inc(Observations);
                  if AItem.Observation.Kind in [TNativeObservationKind.NetworkSend, TNativeObservationKind.NetworkConnect,
                    TNativeObservationKind.NetworkReconnect] then
                  begin Check(Networks.Count < 100000, 'Replay network capacity'); Networks.Add(AItem.Observation); end;
                end;
                NativeArchiveHealth:
                begin
                  Inc(HealthFrames);
                  if Health.Observe(AItem.Health) then begin History.Reset; Networks.Clear; end;
                  HasLoss := HasLoss or (AItem.Health.QueueDropped <> 0) or (AItem.Health.ObservationDropped <> 0) or
                    (AItem.Health.EventsLost <> 0) or (AItem.Health.RealTimeBuffersLost <> 0) or
                    (AItem.Health.LogBuffersLost <> 0) or (AItem.Health.InvalidEvents <> 0) or
                    (AItem.Health.HandlerFailures <> 0) or (AItem.Health.ProcessTraceError <> 0);
                end;
                NativeArchiveCaptureLoss:
                begin
                  if AItem.CaptureDropped > CaptureDropped then CaptureDropped := AItem.CaptureDropped;
                  HasLoss := HasLoss or (AItem.CaptureDropped <> 0);
                end;
              end;
            end);
          for Item in Networks do
          begin Correlation := History.Correlate(Item); if Correlation.State = TNativeDnsCorrelationState.TemporalCandidates then Inc(Matches); end;
          Writeln('replay complete=TRUE records=', Count, ' rawEvents=', Events, ' decodedProperties=', Properties,
            ' processSnapshots=', ProcessSnapshots, ' dns=', Dns, ' observations=', Observations,
            ' health=', HealthFrames, ' captureDropped=', CaptureDropped, ' hasLoss=', HasLoss,
            ' temporalMatches=', Matches, ' liveSessionsStarted=0');
          Writeln('correlationMode=TemporalOnly causalityProven=FALSE');
          if AExpectFixture then
          begin
            Check((Count = 5) and (Dns = 1) and (Observations = 1) and (ProcessSnapshots = 1) and
              (HealthFrames = 1) and (Matches = 1) and not HasLoss, 'Offline fixture replay mismatch');
            Writeln('PASS: new-file export, complete validation and deterministic offline DNS/network replay');
          end;
        finally Networks.Free; end;
      finally Health.Free; end;
    finally History.Free; end;
  finally Stream.Free; end;
end;

procedure Run;
var Folder, Path, Name: string; Id: TGUID;
begin
  if (ParamCount = 3) and (ParamStr(1) = '--self-test') and (ParamStr(2) = '--output') then
  begin
    Folder := ExpandFileName(ParamStr(3)); Check(DirectoryExists(Folder), 'Self-test output directory must exist');
    Check(CreateGUID(Id) = 0, 'Fixture ID'); Name := GUIDToString(Id);
    Path := IncludeTrailingPathDelimiter(Folder) + 'NativeStackReplay-' + Name + '.nstr';
    MakeFixture(Path); Inspect(Path, True); Writeln('archive=', Path);
  end
  else if ParamCount = 1 then Inspect(ParamStr(1), False)
  else raise EArgumentException.Create('Usage: RecordReplay FILE.nstr | --self-test --output EXISTING_DIRECTORY');
end;

begin
  try Run;
  except on E: Exception do begin Writeln(ErrOutput, 'FAIL: ', E.Message); ExitCode := 1; end; end;
end.
