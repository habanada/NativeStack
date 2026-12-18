// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program DnsEventTests;

{$APPTYPE CONSOLE}
{$B-}

uses
  Winapi.Windows, System.SysUtils, NativeTrace.Events, NativeTrace.Properties, NativeTrace.Dns,
  NativeProcesses.Processes, NativeProcesses.Monitoring.Dns, NativeProcesses.Monitoring.EtwDns,
  NativeProcesses.Monitoring.Observations, NativeProcesses.Monitoring.State, NativeProcesses.Monitoring.Health;

procedure Check(AValue: Boolean; const AMessage: string);
begin if not AValue then raise Exception.Create(AMessage); end;

function TextProp(const AName, AValue: string): TNativeTraceProperty;
var Text: string;
begin
  Result := Default(TNativeTraceProperty); Result.Name := AName; Result.InType := 1;
  Text := AValue + #0; SetLength(Result.Data, Length(Text) * 2);
  Move(PWideChar(Text)^, Result.Data[0], Length(Result.Data));
end;
function UIntProp(const AName: string; AValue: UInt64; AType: Word = 8): TNativeTraceProperty;
var Size: Integer;
begin
  Result := Default(TNativeTraceProperty); Result.Name := AName; Result.InType := AType;
  Size := 4; if AType = 10 then Size := 8;
  SetLength(Result.Data, Size); Move(AValue, Result.Data[0], Size);
end;
function Properties: TNativeTracePropertyResult;
begin
  Result := Default(TNativeTracePropertyResult); SetLength(Result.Properties, 5);
  Result.Properties[0] := TextProp('QueryName', 'example.invalid');
  Result.Properties[1] := UIntProp('QueryType', 1);
  Result.Properties[2] := UIntProp('QueryOptions', UInt64($8000000000000001), 10);
  Result.Properties[3] := UIntProp('QueryStatus', 0);
  Result.Properties[4] := TextProp('QueryResults', 'type: 5 alias.invalid;192.0.2.1;2001:db8::1;192.0.2.1;');
end;
function Event: TNativeTraceEvent;
begin
  Result := Default(TNativeTraceEvent); Result.ProviderId := NativeTraceDnsClientGuid;
  Result.Descriptor.Id := 3008; Result.ProcessId := 42; Result.ThreadId := 84;
  Result.TimeStamp := 200000000;
end;
function Observation: TNativeDnsObservation;
var Address: TBytes;
begin
  Result := Default(TNativeDnsObservation);
  Result.Kind := TNativeDnsObservationKind.Completed;
  Result.Identity.ProcessId := 42; Result.Identity.CreateTime := 100000000;
  Result.SnapshotIdentityAvailable := True; Result.EmitterProcessId := 42;
  Result.Timestamp := 200000000; Result.QueryName := 'example.invalid';
  Result.QueryType := 1; Result.HasStatus := True;
  Check(NativeDnsTryAddress('192.0.2.1', Address), 'IP parser fixture');
  SetLength(Result.Addresses, 1); Result.Addresses[0] := Address;
end;
function Network: TNativeProcessObservation;
begin
  Result := Default(TNativeProcessObservation);
  Result.Kind := TNativeObservationKind.NetworkConnect;
  Result.Identity.ProcessId := 42; Result.Identity.CreateTime := 100000000;
  Result.Timestamp := 200000100;
  Check(NativeDnsTryAddress('192.0.2.1', Result.DestinationAddress), 'Network address fixture');
end;

procedure TestDecoder;
var E: TNativeTraceEvent; P: TNativeTracePropertyResult; Signal: TNativeDnsSignal;
  Decoder: TNativeTraceDnsDecoder; Text: string; I: Integer; Address: TBytes;
begin
  E := Event; P := Properties;
  Check(TNativeTraceDnsDecoder.Parse(E, P, Signal) = TNativeDnsDecodeState.Decoded, 'Completion decode');
  Check((Signal.QueryOptions = UInt64($8000000000000001)) and Signal.HasStatus and
    (Length(Signal.Addresses) = 2) and (Length(Signal.Addresses[0]) = 4) and
    (Length(Signal.Addresses[1]) = 16) and (Signal.EmitterProcessId = 42), 'Typed values/address dedup');
  E.Descriptor.Id := 3006; SetLength(P.Properties, 3);
  Check((TNativeTraceDnsDecoder.Parse(E, P, Signal) = TNativeDnsDecodeState.Decoded) and
    (Signal.Kind = TNativeDnsEventKind.Started) and not Signal.HasStatus and (Length(Signal.Addresses) = 0), 'Start schema');
  E := Event; P := Properties; P.Properties[3] := UIntProp('QueryStatus', 9003);
  Check((TNativeTraceDnsDecoder.Parse(E, P, Signal) = TNativeDnsDecodeState.Decoded) and
    (Signal.QueryStatus = 9003), 'DNS failure status lost');
  P := Properties; P.Properties[0] := TextProp('QueryName', 'unicode-' + #$00C4 + #$4E2D + '.invalid');
  Check(TNativeTraceDnsDecoder.Parse(E, P, Signal) = TNativeDnsDecodeState.Decoded, 'Unicode query name');
  P.Properties[0] := TextProp('QueryName', 'bad' + #0 + '.invalid');
  Check(TNativeTraceDnsDecoder.Parse(E, P, Signal) = TNativeDnsDecodeState.Malformed, 'Embedded NUL accepted');
  P := Properties; P.Properties[1] := UIntProp('QueryType', 65536);
  Check(TNativeTraceDnsDecoder.Parse(E, P, Signal) = TNativeDnsDecodeState.Malformed, 'Query type overflow');
  P.Properties[1] := UIntProp('QueryType', 1, 7);
  Check(TNativeTraceDnsDecoder.Parse(E, P, Signal) = TNativeDnsDecodeState.Malformed, 'Signed property accepted');
  P := Properties; SetLength(P.Properties[2].Data, 4);
  Check(TNativeTraceDnsDecoder.Parse(E, P, Signal) = TNativeDnsDecodeState.Malformed, 'Wrong integer width');
  P := Properties; SetLength(P.Properties[0].Data, 3);
  Check(TNativeTraceDnsDecoder.Parse(E, P, Signal) = TNativeDnsDecodeState.Malformed, 'Odd UTF16 accepted');
  P := Properties; P.Status := 5;
  Check(TNativeTraceDnsDecoder.Parse(E, P, Signal) = TNativeDnsDecodeState.Malformed, 'Failed schema accepted');
  P := Properties; E.Descriptor.Version := 1;
  Decoder := TNativeTraceDnsDecoder.Create;
  try
    Check((Decoder.Decode(E, Signal) = TNativeDnsDecodeState.Unsupported) and
      (Decoder.Stats.DecodeCalls = 0), 'Unsupported version sent to TDH');
  finally Decoder.Free; end;
  E := Event; E.HeaderFlags := $100;
  Check(TNativeTraceDnsDecoder.Parse(E, P, Signal) = TNativeDnsDecodeState.Unsupported, 'Classic DNS format accepted');
  E := Event; E.Descriptor.Id := 9999;
  Check(TNativeTraceDnsDecoder.Parse(E, P, Signal) = TNativeDnsDecodeState.NotCandidate, 'Other DNS event accepted');
  E := Event; P := Properties; Text := '';
  for I := 1 to 40 do Text := Text + '192.0.2.' + IntToStr(I) + ';';
  P.Properties[4] := TextProp('QueryResults', Text);
  Check((TNativeTraceDnsDecoder.Parse(E, P, Signal) = TNativeDnsDecodeState.Decoded) and
    (Length(Signal.Addresses) = 32) and Signal.AddressesTruncated, 'Address count bound');
  P.Properties[4] := TextProp('QueryResults', StringOfChar('a', NativeDnsMaxResultsChars + 1));
  Check(TNativeTraceDnsDecoder.Parse(E, P, Signal) = TNativeDnsDecodeState.Malformed, 'Oversized result accepted');
  Check(not NativeDnsTryAddress('192.0.2.1:443', Address), 'Port token parsed as address');
end;

procedure TestHistory;
var History: TNativeDnsHistory; D: TNativeDnsObservation; N: TNativeProcessObservation;
  R: TNativeDnsCorrelation; Rows: TArray<TNativeDnsObservation>; I: Integer; Stats: TNativeDnsHistoryStats;
begin
  History := TNativeDnsHistory.Create(4, 1000);
  try
    D := Observation; N := Network; Check(History.Add(D), 'History add');
    D.Addresses[0][0] := 1;
    Rows := History.Snapshot; Rows[0].Addresses[0][0] := 2;
    R := History.Correlate(N);
    Check((R.State = TNativeDnsCorrelationState.TemporalCandidates) and (R.TotalCandidates = 1), 'History copy isolation');
    N.Timestamp := D.Timestamp - 1;
    Check(History.Correlate(N).State = TNativeDnsCorrelationState.NoCandidates, 'Future DNS matched');
    N.Timestamp := D.Timestamp + 10000000;
    Check(History.Correlate(N).State = TNativeDnsCorrelationState.TemporalCandidates, 'Window boundary rejected');
    Inc(N.Timestamp);
    Check(History.Correlate(N).State = TNativeDnsCorrelationState.NoCandidates, 'Expired DNS matched');
    N := Network; Inc(N.Identity.CreateTime);
    Check(History.Correlate(N).State = TNativeDnsCorrelationState.NoCandidates, 'PID reuse matched');
    N := Network; N.Kind := TNativeObservationKind.NetworkReceive;
    Check(History.Correlate(N).State = TNativeDnsCorrelationState.Ineligible, 'Inbound destination correlated');
    N := Network; N.Identity.CreateTime := 0;
    Check(History.Correlate(N).State = TNativeDnsCorrelationState.Ineligible, 'PID-only connection matched');
    N := Network; Check(NativeDnsTryAddress('::ffff:192.0.2.1', N.DestinationAddress), 'Mapped IPv6 fixture');
    Check(History.Correlate(N).State = TNativeDnsCorrelationState.TemporalCandidates, 'Mapped IPv6 mismatch');
    Check(NativeDnsTryAddress('::192.0.2.1', N.DestinationAddress), 'Compatible IPv6 fixture');
    Check(History.Correlate(N).State = TNativeDnsCorrelationState.NoCandidates, 'Compatible IPv6 confused with mapped');
    N := Network; D := Observation; D.QueryName := 'second.invalid'; Check(History.Add(D), 'Second query');
    R := History.Correlate(N, 1);
    Check((R.State = TNativeDnsCorrelationState.TemporalCandidates) and (R.TotalCandidates = 2) and
      R.Truncated and (Length(R.Candidates) = 1), 'Ambiguity or candidate bound lost');
    History.RetireProcess(N.Identity);
    Check(History.Stats.Entries = 0, 'Retired generation retained');
    D := Observation; D.QueryStatus := 9003; History.Add(D);
    Check(History.Correlate(N).State = TNativeDnsCorrelationState.NoCandidates, 'Failed DNS matched');
    History.Reset; D := Observation; D.SnapshotIdentityAvailable := False; History.Add(D);
    Check(History.Correlate(N).State = TNativeDnsCorrelationState.NoCandidates, 'Unbound DNS matched');
    History.Reset; D := Observation; D.Kind := TNativeDnsObservationKind.Started; History.Add(D);
    Check(History.Correlate(N).State = TNativeDnsCorrelationState.NoCandidates, 'Started query inferred an answer');
    History.Reset; D := Observation;
    for I := 1 to 100000 do Check(History.Add(D), 'Bounded burst admission');
    Stats := History.Stats;
    Check((Stats.Entries = 4) and (Stats.Evicted = 99996) and
      (Length(History.Snapshot) = 4), '100k ring did not remain bounded');
  finally History.Free; end;
end;

procedure TestAdapter;
var Registry: TNativeProcessRegistry; History: TNativeDnsHistory; Adapter: TNativeProcessEtwDnsAdapter;
  Info: TNativeProcessInfo; Change: TNativeProcessChange; E: TNativeTraceEvent;
  P: TNativeTracePropertyResult; Health: TNativeTraceHealthSnapshot; Rows: TArray<TNativeDnsObservation>;
begin
  Registry := TNativeProcessRegistry.Create; History := TNativeDnsHistory.Create;
  try
    Adapter := TNativeProcessEtwDnsAdapter.Create(Registry, History);
    try
      Info := Default(TNativeProcessInfo); Info.ProcessId := 42; Info.CreateTime := 100000000;
      Registry.ApplyStart(Info, Change); E := Event; P := Properties;
      Check(Adapter.ConsumeDecoded(E, P), 'DNS adapter admission');
      Rows := History.Snapshot;
      Check(Rows[0].SnapshotIdentityAvailable and (Rows[0].Identity.CreateTime = Info.CreateTime), 'Emitter snapshot identity');
      Check(History.Correlate(Network).State = TNativeDnsCorrelationState.TemporalCandidates, 'Adapter/correlation composition');
      Health := Default(TNativeTraceHealthSnapshot); Health.SessionGeneration := 1; Health.ConsumerGeneration := 1;
      Adapter.ObserveHealth(Health); Health.QueueDropped := 1; Adapter.ObserveHealth(Health);
      Check((History.Stats.Entries = 0) and (History.Stats.Resets = 1), 'Loss did not invalidate history');
      Check(Adapter.ConsumeDecoded(E, P), 'Post-loss observation');
      Inc(Health.ConsumerGeneration); Adapter.ObserveHealth(Health);
      Check(History.Stats.Entries = 0, 'Restart did not invalidate history');
      E.TimeStamp := Info.CreateTime - 1;
      Check(Adapter.ConsumeDecoded(E, P), 'Unbound old DNS was discarded');
      Rows := History.Snapshot;
      Check(not Rows[0].SnapshotIdentityAvailable and (Rows[0].Identity.CreateTime = 0), 'Old DNS rebound to newer process');
      Check(Adapter.Stats.UnboundIdentity = 1, 'Unbound counter');
    finally Adapter.Free; end;
  finally History.Free; Registry.Free; end;
end;

begin
  try
    TestDecoder; TestHistory; TestAdapter;
    Writeln('PASS: DNS schemas, bounded addresses/history, temporal ambiguity, identity, copy isolation, loss and restart');
  except on E: Exception do begin Writeln(ErrOutput, 'FAIL: ', E.Message); ExitCode := 1; end; end;
end.
