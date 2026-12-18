// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeProcesses.Monitoring.Threads;

interface

{$SCOPEDENUMS ON}

uses
  System.SysUtils, System.SyncObjs, System.Generics.Collections,
  NativeProcesses.Processes, NativeProcesses.Snapshots,
  NativeProcesses.Monitoring.Observations;

type
  TNativeThreadChangeKind = (Discovered, Exited, Replaced, Updated);

  TNativeThreadChange = record
    Kind: TNativeThreadChangeKind;
    Previous: TNativeThreadInfo;
    Current: TNativeThreadInfo;
  end;

  TNativeThreadRegistryStats = record
    ActiveThreads: Integer;
    PendingEventKeys: Integer;
    ReceivedHints: UInt64;
    DroppedHints: UInt64;
    RequiresReconcile: Boolean;
  end;

  TNativeThreadKey = record
    ProcessId: NativeUInt;
    ProcessCreateTime: Int64;
    ThreadId: NativeUInt;
    class function FromInfo(const AInfo: TNativeThreadInfo): TNativeThreadKey; static;
    class function FromObservation(const AInfo: TNativeProcessObservation): TNativeThreadKey; static;
  end;

  TNativeThreadRegistry = class
  private type
    TOwnerEntry = record
      Info: TNativeThreadInfo;
      Count: Integer;
    end;
  private
    FLock: TCriticalSection;
    FThreads: TDictionary<TNativeThreadKey, TNativeThreadInfo>;
    FOwners: TDictionary<NativeUInt, TOwnerEntry>;
    FOwnersValid: Boolean;
    FEventRevisions: TDictionary<TNativeThreadKey, UInt64>;
    FRevision: UInt64;
    FReceivedHints: UInt64;
    FDroppedHints: UInt64;
    FMaxPendingKeys: Integer;
    FRequiresReconcile: Boolean;
    procedure RebuildOwnersLocked;
  public
    constructor Create(AMaxPendingKeys: Integer = 8192);
    destructor Destroy; override;
    function NoteObservation(const AObservation: TNativeProcessObservation): Boolean;
    function BeginSnapshot: UInt64;
    function ReconcileAt(const AThreads: TArray<TNativeThreadInfo>; ABarrier: UInt64): TArray<TNativeThreadChange>;
    function Reconcile(const AThreads: TArray<TNativeThreadInfo>): TArray<TNativeThreadChange>;
    procedure RetireProcess(const AIdentity: TNativeProcessIdentity);
    function TryGet(const AIdentity: TNativeProcessIdentity; AThreadId: NativeUInt; out AInfo: TNativeThreadInfo): Boolean;
    function TryFindByThreadId(AThreadId: NativeUInt; out AInfo: TNativeThreadInfo): Boolean;
    function Snapshot: TArray<TNativeThreadInfo>;
    function Stats: TNativeThreadRegistryStats;
  end;

implementation

class function TNativeThreadKey.FromInfo(const AInfo: TNativeThreadInfo): TNativeThreadKey;
begin
  Result := Default(TNativeThreadKey);
  Result.ProcessId := AInfo.Identity.ProcessId;
  Result.ProcessCreateTime := AInfo.Identity.CreateTime;
  Result.ThreadId := AInfo.ThreadId;
end;

class function TNativeThreadKey.FromObservation(const AInfo: TNativeProcessObservation): TNativeThreadKey;
begin
  Result := Default(TNativeThreadKey);
  Result.ProcessId := AInfo.Identity.ProcessId;
  Result.ProcessCreateTime := AInfo.Identity.CreateTime;
  Result.ThreadId := AInfo.ThreadId;
end;

constructor TNativeThreadRegistry.Create(AMaxPendingKeys: Integer);
begin
  inherited Create;
  if AMaxPendingKeys < 1 then raise EArgumentOutOfRangeException.Create('AMaxPendingKeys');
  FMaxPendingKeys := AMaxPendingKeys;
  FLock := TCriticalSection.Create;
  FThreads := TDictionary<TNativeThreadKey, TNativeThreadInfo>.Create;
  FOwners := TDictionary<NativeUInt, TOwnerEntry>.Create;
  FEventRevisions := TDictionary<TNativeThreadKey, UInt64>.Create;
end;

destructor TNativeThreadRegistry.Destroy;
begin
  FEventRevisions.Free;
  FOwners.Free;
  FThreads.Free;
  FLock.Free;
  inherited;
end;

function TNativeThreadRegistry.NoteObservation(const AObservation: TNativeProcessObservation): Boolean;
var
  Key: TNativeThreadKey;
begin
  Result := False;
  if not (AObservation.Kind in [TNativeObservationKind.ThreadStart, TNativeObservationKind.ThreadStop]) then Exit;
  if (AObservation.Identity.ProcessId = 0) or (AObservation.Identity.CreateTime = 0) or (AObservation.ThreadId = 0) then Exit;
  Key := TNativeThreadKey.FromObservation(AObservation);
  FLock.Acquire;
  try
    Inc(FReceivedHints);
    Inc(FRevision);
    Result := FEventRevisions.ContainsKey(Key) or (FEventRevisions.Count < FMaxPendingKeys);
    if Result then FEventRevisions.AddOrSetValue(Key, FRevision)
    else
    begin
      Inc(FDroppedHints);
      FRequiresReconcile := True;
    end;
  finally
    FLock.Release;
  end;
end;

function TNativeThreadRegistry.BeginSnapshot: UInt64;
begin
  FLock.Acquire;
  try
    Result := FRevision;
  finally
    FLock.Release;
  end;
end;

function TNativeThreadRegistry.Reconcile(const AThreads: TArray<TNativeThreadInfo>): TArray<TNativeThreadChange>;
begin
  Result := ReconcileAt(AThreads, BeginSnapshot);
end;

function TNativeThreadRegistry.ReconcileAt(const AThreads: TArray<TNativeThreadInfo>; ABarrier: UInt64): TArray<TNativeThreadChange>;
var
  Seen: TDictionary<TNativeThreadKey, Byte>;
  Changes: TList<TNativeThreadChange>;
  RemoveKeys: TList<TNativeThreadKey>;
  Key: TNativeThreadKey;
  Item, Old: TNativeThreadInfo;
  Pair: TPair<TNativeThreadKey, TNativeThreadInfo>;
  RevisionPair: TPair<TNativeThreadKey, UInt64>;
  Revision: UInt64;
  Change: TNativeThreadChange;
begin
  Seen := TDictionary<TNativeThreadKey, Byte>.Create;
  try
    for Item in AThreads do
    begin
      if (Item.Identity.ProcessId = 0) or (Item.ThreadId = 0) then raise EArgumentException.Create('Invalid thread identity');
      Key := TNativeThreadKey.FromInfo(Item);
      if Seen.ContainsKey(Key) then raise EArgumentException.Create('Duplicate thread identity in snapshot');
      Seen.Add(Key, 1);
    end;
    Changes := TList<TNativeThreadChange>.Create;
    try
      RemoveKeys := TList<TNativeThreadKey>.Create;
      try
        FLock.Acquire;
        try
          FOwnersValid := False;
          for Item in AThreads do
          begin
            Key := TNativeThreadKey.FromInfo(Item);
            if FEventRevisions.TryGetValue(Key, Revision) and (Revision > ABarrier) then Continue;
            Change := Default(TNativeThreadChange);
            if FThreads.TryGetValue(Key, Old) and (Old.CreateTime <> 0) and (Item.CreateTime = 0) then Continue;
            if not FThreads.TryGetValue(Key, Old) then Change.Kind := TNativeThreadChangeKind.Discovered
            else if (Old.CreateTime <> 0) and (Item.CreateTime <> 0) and (Old.CreateTime <> Item.CreateTime) then
            begin
              Change.Kind := TNativeThreadChangeKind.Replaced;
              Change.Previous := Old;
            end
            else if (Old.CreateTime <> Item.CreateTime) or (Old.StartAddress <> Item.StartAddress) or
              (Old.State <> Item.State) or (Old.WaitReason <> Item.WaitReason) or
              (Old.Priority <> Item.Priority) or (Old.BasePriority <> Item.BasePriority) then
            begin
              Change.Kind := TNativeThreadChangeKind.Updated;
              Change.Previous := Old;
            end
            else
            begin
              FThreads.AddOrSetValue(Key, Item);
              Continue;
            end;
            Change.Current := Item;
            FThreads.AddOrSetValue(Key, Item);
            Changes.Add(Change);
          end;
          for Pair in FThreads do
            if not Seen.ContainsKey(Pair.Key) and
              (not FEventRevisions.TryGetValue(Pair.Key, Revision) or (Revision <= ABarrier)) then
            begin
              Change := Default(TNativeThreadChange);
              Change.Kind := TNativeThreadChangeKind.Exited;
              Change.Previous := Pair.Value;
              Changes.Add(Change);
              RemoveKeys.Add(Pair.Key);
            end;
          for Key in RemoveKeys do FThreads.Remove(Key);
          RemoveKeys.Clear;
          for RevisionPair in FEventRevisions do
            if RevisionPair.Value <= ABarrier then RemoveKeys.Add(RevisionPair.Key);
          for Key in RemoveKeys do FEventRevisions.Remove(Key);
          if ABarrier >= FRevision then FRequiresReconcile := False;
        finally
          FLock.Release;
        end;
        Result := Changes.ToArray;
      finally
        RemoveKeys.Free;
      end;
    finally
      Changes.Free;
    end;
  finally
    Seen.Free;
  end;
end;

procedure TNativeThreadRegistry.RetireProcess(const AIdentity: TNativeProcessIdentity);
var
  Pair: TPair<TNativeThreadKey, TNativeThreadInfo>;
  RevisionPair: TPair<TNativeThreadKey, UInt64>;
  Keys: TList<TNativeThreadKey>;
  Key: TNativeThreadKey;
begin
  Keys := TList<TNativeThreadKey>.Create;
  try
    FLock.Acquire;
    try
      FOwnersValid := False;
      for Pair in FThreads do
        if (Pair.Key.ProcessId = AIdentity.ProcessId) and (Pair.Key.ProcessCreateTime = AIdentity.CreateTime) then Keys.Add(Pair.Key);
      for Key in Keys do FThreads.Remove(Key);
      Keys.Clear;
      for RevisionPair in FEventRevisions do
        if (RevisionPair.Key.ProcessId = AIdentity.ProcessId) and
          (RevisionPair.Key.ProcessCreateTime = AIdentity.CreateTime) then Keys.Add(RevisionPair.Key);
      for Key in Keys do FEventRevisions.Remove(Key);
    finally
      FLock.Release;
    end;
  finally
    Keys.Free;
  end;
end;

function TNativeThreadRegistry.TryGet(const AIdentity: TNativeProcessIdentity; AThreadId: NativeUInt; out AInfo: TNativeThreadInfo): Boolean;
var
  Key: TNativeThreadKey;
begin
  Key := Default(TNativeThreadKey);
  Key.ProcessId := AIdentity.ProcessId;
  Key.ProcessCreateTime := AIdentity.CreateTime;
  Key.ThreadId := AThreadId;
  FLock.Acquire;
  try
    Result := FThreads.TryGetValue(Key, AInfo);
  finally
    FLock.Release;
  end;
end;

procedure TNativeThreadRegistry.RebuildOwnersLocked;
var
  Pair: TPair<TNativeThreadKey, TNativeThreadInfo>;
  Entry: TOwnerEntry;
begin
  FOwners.Clear;
  for Pair in FThreads do
  begin
    if FOwners.TryGetValue(Pair.Value.ThreadId, Entry) then
    begin
      Inc(Entry.Count);
      Entry.Info := Default(TNativeThreadInfo);
    end
    else
    begin
      Entry := Default(TOwnerEntry);
      Entry.Count := 1;
      Entry.Info := Pair.Value;
    end;
    FOwners.AddOrSetValue(Pair.Value.ThreadId, Entry);
  end;
  FOwnersValid := True;
end;

function TNativeThreadRegistry.TryFindByThreadId(AThreadId: NativeUInt; out AInfo: TNativeThreadInfo): Boolean;
var
  Entry: TOwnerEntry;
begin
  AInfo := Default(TNativeThreadInfo);
  Result := False;
  if AThreadId = 0 then Exit;
  FLock.Acquire;
  try
    if not FOwnersValid then RebuildOwnersLocked;
    Result := FOwners.TryGetValue(AThreadId, Entry) and (Entry.Count = 1);
    if Result then AInfo := Entry.Info;
  finally FLock.Release; end;
end;

function TNativeThreadRegistry.Snapshot: TArray<TNativeThreadInfo>;
var
  Pair: TPair<TNativeThreadKey, TNativeThreadInfo>;
  Index: Integer;
begin
  FLock.Acquire;
  try
    SetLength(Result, FThreads.Count);
    Index := 0;
    for Pair in FThreads do
    begin
      Result[Index] := Pair.Value;
      Inc(Index);
    end;
  finally
    FLock.Release;
  end;
end;

function TNativeThreadRegistry.Stats: TNativeThreadRegistryStats;
begin
  FLock.Acquire;
  try
    Result.ActiveThreads := FThreads.Count;
    Result.PendingEventKeys := FEventRevisions.Count;
    Result.ReceivedHints := FReceivedHints;
    Result.DroppedHints := FDroppedHints;
    Result.RequiresReconcile := FRequiresReconcile or (FEventRevisions.Count <> 0);
  finally
    FLock.Release;
  end;
end;

end.
