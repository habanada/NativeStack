// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeProcesses.Monitoring.Dns;

interface

{$SCOPEDENUMS ON}
{$B-}

uses
  System.SysUtils, System.SyncObjs, NativeProcesses.Processes, NativeProcesses.Monitoring.Observations;

type
  TNativeDnsObservationKind = (Started, Completed);
  TNativeDnsObservation = record
    Sequence: UInt64;
    Kind: TNativeDnsObservationKind;
    Identity: TNativeProcessIdentity;
    SnapshotIdentityAvailable: Boolean;
    EmitterProcessId, ThreadId: Cardinal;
    Timestamp: Int64;
    ActivityId: TGUID;
    QueryName: string;
    QueryType: Word;
    QueryOptions: UInt64;
    HasStatus: Boolean;
    QueryStatus: Cardinal;
    RawResults: string;
    Addresses: TArray<TBytes>;
    AddressesTruncated: Boolean;
  end;
  TNativeDnsCorrelationState = (Ineligible, NoCandidates, TemporalCandidates);
  TNativeDnsCandidate = record
    Sequence: UInt64;
    QueryName: string;
    QueryType: Word;
    DnsTimestamp: Int64;
    Age100ns: UInt64;
  end;
  TNativeDnsCorrelation = record
    State: TNativeDnsCorrelationState;
    TotalCandidates: Integer;
    Truncated: Boolean;
    Candidates: TArray<TNativeDnsCandidate>;
  end;
  TNativeDnsHistoryStats = record
    Entries, Capacity: Integer;
    Accepted, Invalid, Evicted, Retired, Resets: UInt64;
  end;
  TNativeDnsHistory = class
  private
    FLock: TCriticalSection;
    FItems: TArray<TNativeDnsObservation>;
    FHead, FCount, FCapacity: Integer;
    FWindow100ns: UInt64;
    FAccepted, FInvalid, FEvicted, FRetired, FResets: UInt64;
  public
    constructor Create(ACapacity: Integer = 1024; AWindowMs: Cardinal = 10000);
    destructor Destroy; override;
    function Add(const AObservation: TNativeDnsObservation): Boolean;
    function Snapshot: TArray<TNativeDnsObservation>;
    function Correlate(const ANetwork: TNativeProcessObservation; AMaxCandidates: Integer = 8): TNativeDnsCorrelation;
    procedure RetireProcess(const AIdentity: TNativeProcessIdentity);
    procedure Reset;
    function Stats: TNativeDnsHistoryStats;
  end;

implementation

function Clone(const AValue: TNativeDnsObservation): TNativeDnsObservation;
var I: Integer;
begin
  Result := AValue;
  Result.Addresses := Copy(AValue.Addresses);
  for I := 0 to High(AValue.Addresses) do Result.Addresses[I] := Copy(AValue.Addresses[I]);
end;

function AddressEqual(const A, B: TBytes): Boolean;
var X, Y, I, OffsetA, OffsetB: Integer;
begin
  X := Length(A); Y := Length(B); OffsetA := 0; OffsetB := 0;
  if not (X in [4, 16]) or not (Y in [4, 16]) then Exit(False);
  if X = Y then Exit(CompareMem(@A[0], @B[0], X));
  if X = 16 then
  begin
    for I := 0 to 9 do if A[I] <> 0 then Exit(False);
    if (A[10] <> $FF) or (A[11] <> $FF) then Exit(False);
    OffsetA := 12;
  end
  else
  begin
    for I := 0 to 9 do if B[I] <> 0 then Exit(False);
    if (B[10] <> $FF) or (B[11] <> $FF) then Exit(False);
    OffsetB := 12;
  end;
  Result := CompareMem(@A[OffsetA], @B[OffsetB], 4);
end;

constructor TNativeDnsHistory.Create(ACapacity: Integer; AWindowMs: Cardinal);
begin
  inherited Create;
  if (ACapacity < 1) or (ACapacity > 8192) or (AWindowMs < 1) or (AWindowMs > 60000) then
    raise EArgumentOutOfRangeException.Create('DNS history capacity/window');
  FCapacity := ACapacity; FWindow100ns := UInt64(AWindowMs) * 10000;
  FLock := TCriticalSection.Create; SetLength(FItems, FCapacity);
end;
destructor TNativeDnsHistory.Destroy;
begin FLock.Free; inherited; end;

function TNativeDnsHistory.Add(const AObservation: TNativeDnsObservation): Boolean;
var Address: TBytes; Ch: Char; Index: Integer;
begin
  Result := (AObservation.Timestamp > 0) and (AObservation.QueryName <> '') and
    (Length(AObservation.QueryName) <= 1024) and (Length(AObservation.RawResults) <= 8192) and
    (Length(AObservation.Addresses) <= 32) and (AObservation.Identity.CreateTime >= 0);
  if Result then
  begin
    for Ch in AObservation.QueryName do if Ord(Ch) < 32 then Result := False;
    for Address in AObservation.Addresses do if not (Length(Address) in [4, 16]) then Result := False;
  end;
  if AObservation.SnapshotIdentityAvailable then
    Result := Result and (AObservation.Identity.ProcessId <> 0) and
      (AObservation.Identity.ProcessId = AObservation.EmitterProcessId) and
      (AObservation.Identity.CreateTime > 0) and (AObservation.Timestamp >= AObservation.Identity.CreateTime);
  FLock.Acquire;
  try
    if not Result then begin Inc(FInvalid); Exit; end;
    Index := (FHead + FCount) mod FCapacity;
    FItems[Index] := Clone(AObservation);
    Inc(FAccepted); FItems[Index].Sequence := FAccepted;
    if FCount = FCapacity then begin FHead := (FHead + 1) mod FCapacity; Inc(FEvicted); end
    else Inc(FCount);
  finally FLock.Release; end;
end;

function TNativeDnsHistory.Snapshot: TArray<TNativeDnsObservation>;
var I: Integer;
begin
  FLock.Acquire;
  try
    SetLength(Result, FCount);
    for I := 0 to FCount - 1 do Result[I] := Clone(FItems[(FHead + I) mod FCapacity]);
  finally FLock.Release; end;
end;

function TNativeDnsHistory.Correlate(const ANetwork: TNativeProcessObservation;
  AMaxCandidates: Integer): TNativeDnsCorrelation;
var I, Count: Integer; Item: TNativeDnsObservation; Address: TBytes; Match: Boolean; Age: UInt64;
begin
  if (AMaxCandidates < 1) or (AMaxCandidates > 32) then raise EArgumentOutOfRangeException.Create('DNS candidates');
  Result := Default(TNativeDnsCorrelation);
  if not (ANetwork.Kind in [TNativeObservationKind.NetworkSend, TNativeObservationKind.NetworkConnect,
    TNativeObservationKind.NetworkReconnect]) or (ANetwork.Identity.ProcessId = 0) or
    (ANetwork.Identity.CreateTime <= 0) or (ANetwork.Timestamp < ANetwork.Identity.CreateTime) or
    not (Length(ANetwork.DestinationAddress) in [4, 16]) then Exit;
  Result.State := TNativeDnsCorrelationState.NoCandidates;
  FLock.Acquire;
  try
    SetLength(Result.Candidates, AMaxCandidates); Count := 0;
    for I := FCount - 1 downto 0 do
    begin
      Item := FItems[(FHead + I) mod FCapacity];
      if (Item.Kind <> TNativeDnsObservationKind.Completed) or not Item.HasStatus or
        (Item.QueryStatus <> 0) or not Item.SnapshotIdentityAvailable or
        (Item.Identity.ProcessId <> ANetwork.Identity.ProcessId) or
        (Item.Identity.CreateTime <> ANetwork.Identity.CreateTime) or
        (Item.Timestamp > ANetwork.Timestamp) or not (Item.QueryType in [1, 28]) then Continue;
      Age := UInt64(ANetwork.Timestamp) - UInt64(Item.Timestamp);
      if Age > FWindow100ns then Continue;
      Match := False;
      for Address in Item.Addresses do if AddressEqual(Address, ANetwork.DestinationAddress) then begin Match := True; Break; end;
      if not Match then Continue;
      Inc(Result.TotalCandidates);
      if Count = AMaxCandidates then Continue;
      Result.Candidates[Count].Sequence := Item.Sequence;
      Result.Candidates[Count].QueryName := Item.QueryName;
      Result.Candidates[Count].QueryType := Item.QueryType;
      Result.Candidates[Count].DnsTimestamp := Item.Timestamp;
      Result.Candidates[Count].Age100ns := Age;
      Inc(Count);
    end;
    SetLength(Result.Candidates, Count);
    Result.Truncated := Result.TotalCandidates > Count;
    if Count > 0 then Result.State := TNativeDnsCorrelationState.TemporalCandidates;
  finally FLock.Release; end;
end;

procedure TNativeDnsHistory.RetireProcess(const AIdentity: TNativeProcessIdentity);
var Items: TArray<TNativeDnsObservation>; I, Count: Integer; Item: TNativeDnsObservation;
begin
  FLock.Acquire;
  try
    SetLength(Items, FCapacity); Count := 0;
    for I := 0 to FCount - 1 do
    begin
      Item := FItems[(FHead + I) mod FCapacity];
      if (Item.Identity.ProcessId = AIdentity.ProcessId) and (Item.Identity.CreateTime = AIdentity.CreateTime) then Inc(FRetired)
      else begin Items[Count] := Item; Inc(Count); end;
    end;
    FItems := Items; FHead := 0; FCount := Count;
  finally FLock.Release; end;
end;

procedure TNativeDnsHistory.Reset;
begin
  FLock.Acquire;
  try FItems := nil; SetLength(FItems, FCapacity); FHead := 0; FCount := 0; Inc(FResets);
  finally FLock.Release; end;
end;
function TNativeDnsHistory.Stats: TNativeDnsHistoryStats;
begin
  FLock.Acquire;
  try
    Result.Entries := FCount; Result.Capacity := FCapacity; Result.Accepted := FAccepted;
    Result.Invalid := FInvalid; Result.Evicted := FEvicted; Result.Retired := FRetired; Result.Resets := FResets;
  finally FLock.Release; end;
end;

end.
