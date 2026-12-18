// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeProcesses.Monitoring.State;

interface

{$SCOPEDENUMS ON}

uses
  System.SysUtils, System.SyncObjs, System.Generics.Collections,
  NativeProcesses.Processes;

type
  TNativeProcessChangeKind = (Discovered, Started, Exited, Replaced, Updated);
  TNativeProcessChangeOrigin = (Snapshot, TraceEvent);

  TNativeProcessChange = record
    Kind: TNativeProcessChangeKind;
    Origin: TNativeProcessChangeOrigin;
    Previous: TNativeProcessInfo;
    Current: TNativeProcessInfo;
  end;

  TNativeProcessRegistry = class
  private
    FLock: TCriticalSection;
    FProcesses: TDictionary<NativeUInt, TNativeProcessInfo>;
    FEventRevisions: TDictionary<NativeUInt, UInt64>;
    FRevision: UInt64;
    function ApplyStartLocked(const AInfo: TNativeProcessInfo; AOrigin: TNativeProcessChangeOrigin; out AChange: TNativeProcessChange): Boolean;
  public
    constructor Create;
    destructor Destroy; override;
    function ApplyStart(const AInfo: TNativeProcessInfo; out AChange: TNativeProcessChange): Boolean;
    function ApplyStop(AProcessId: NativeUInt; ACreateTime: Int64; out AChange: TNativeProcessChange): Boolean;
    function BeginSnapshot: UInt64;
    function ReconcileAt(const AProcesses: TArray<TNativeProcessInfo>; ABarrier: UInt64): TArray<TNativeProcessChange>;
    function Reconcile(const AProcesses: TArray<TNativeProcessInfo>): TArray<TNativeProcessChange>;
    function TryGet(AProcessId: NativeUInt; out AInfo: TNativeProcessInfo): Boolean;
    function Snapshot: TArray<TNativeProcessInfo>;
    function Count: Integer;
  end;

implementation

constructor TNativeProcessRegistry.Create;
begin
  inherited;
  FLock := TCriticalSection.Create;
  try
    FProcesses := TDictionary<NativeUInt, TNativeProcessInfo>.Create;
    try
      FEventRevisions := TDictionary<NativeUInt, UInt64>.Create;
    except
      FProcesses.Free;
      raise;
    end;
  except
    FLock.Free;
    raise;
  end;
end;

destructor TNativeProcessRegistry.Destroy;
begin
  FEventRevisions.Free;
  FProcesses.Free;
  FLock.Free;
  inherited;
end;

function TNativeProcessRegistry.ApplyStartLocked(const AInfo: TNativeProcessInfo; AOrigin: TNativeProcessChangeOrigin; out AChange: TNativeProcessChange): Boolean;
var
  OldInfo, NewInfo: TNativeProcessInfo;
begin
  AChange := Default(TNativeProcessChange);
  AChange.Origin := AOrigin;
  Result := False;
  if not FProcesses.TryGetValue(AInfo.ProcessId, OldInfo) then
  begin
    FProcesses.Add(AInfo.ProcessId, AInfo);
    AChange.Kind := TNativeProcessChangeKind.Discovered;
    if AOrigin = TNativeProcessChangeOrigin.TraceEvent then AChange.Kind := TNativeProcessChangeKind.Started;
    AChange.Current := AInfo;
    Exit(True);
  end;
  if (OldInfo.CreateTime <> 0) and (AInfo.CreateTime = 0) then Exit;
  AChange.Previous := OldInfo;
  if (OldInfo.CreateTime <> 0) and (AInfo.CreateTime <> 0) and (OldInfo.CreateTime <> AInfo.CreateTime) then
  begin
    FProcesses.AddOrSetValue(AInfo.ProcessId, AInfo);
    AChange.Kind := TNativeProcessChangeKind.Replaced;
    AChange.Current := AInfo;
    Exit(True);
  end;
  NewInfo := OldInfo;
  if AInfo.CreateTime <> 0 then NewInfo.CreateTime := AInfo.CreateTime;
  if AInfo.ImageName <> '' then NewInfo.ImageName := AInfo.ImageName;
  if AInfo.ParentProcessId <> 0 then NewInfo.ParentProcessId := AInfo.ParentProcessId;
  if AOrigin = TNativeProcessChangeOrigin.Snapshot then
  begin
    NewInfo.ThreadCount := AInfo.ThreadCount;
    NewInfo.HandleCount := AInfo.HandleCount;
    NewInfo.SessionId := AInfo.SessionId;
  end;
  Result := (NewInfo.CreateTime <> OldInfo.CreateTime) or (NewInfo.ImageName <> OldInfo.ImageName) or
    (NewInfo.ParentProcessId <> OldInfo.ParentProcessId) or (NewInfo.ThreadCount <> OldInfo.ThreadCount) or
    (NewInfo.HandleCount <> OldInfo.HandleCount) or (NewInfo.SessionId <> OldInfo.SessionId);
  if Result then
  begin
    FProcesses.AddOrSetValue(AInfo.ProcessId, NewInfo);
    AChange.Kind := TNativeProcessChangeKind.Updated;
    AChange.Current := NewInfo;
  end;
end;

function TNativeProcessRegistry.ApplyStart(const AInfo: TNativeProcessInfo; out AChange: TNativeProcessChange): Boolean;
begin
  FLock.Acquire;
  try
    Result := ApplyStartLocked(AInfo, TNativeProcessChangeOrigin.TraceEvent, AChange);
    if Result then
    begin
      Inc(FRevision);
      FEventRevisions.AddOrSetValue(AInfo.ProcessId, FRevision);
    end;
  finally
    FLock.Release;
  end;
end;

function TNativeProcessRegistry.ApplyStop(AProcessId: NativeUInt; ACreateTime: Int64; out AChange: TNativeProcessChange): Boolean;
var
  OldInfo: TNativeProcessInfo;
begin
  AChange := Default(TNativeProcessChange);
  Result := False;
  FLock.Acquire;
  try
    if not FProcesses.TryGetValue(AProcessId, OldInfo) then
    begin
      if ACreateTime <> 0 then
      begin
        Inc(FRevision);
        FEventRevisions.AddOrSetValue(AProcessId, FRevision);
      end;
      Exit;
    end;
    if (OldInfo.CreateTime <> 0) and ((ACreateTime = 0) or (ACreateTime <> OldInfo.CreateTime)) then Exit;
    FProcesses.Remove(AProcessId);
    Inc(FRevision);
    FEventRevisions.AddOrSetValue(AProcessId, FRevision);
    AChange.Kind := TNativeProcessChangeKind.Exited;
    AChange.Origin := TNativeProcessChangeOrigin.TraceEvent;
    AChange.Previous := OldInfo;
    Result := True;
  finally
    FLock.Release;
  end;
end;

function TNativeProcessRegistry.BeginSnapshot: UInt64;
begin
  FLock.Acquire;
  try
    Result := FRevision;
  finally
    FLock.Release;
  end;
end;

function TNativeProcessRegistry.Reconcile(const AProcesses: TArray<TNativeProcessInfo>): TArray<TNativeProcessChange>;
begin
  Result := ReconcileAt(AProcesses, High(UInt64));
end;

function TNativeProcessRegistry.ReconcileAt(const AProcesses: TArray<TNativeProcessInfo>; ABarrier: UInt64): TArray<TNativeProcessChange>;
var
  Present: TDictionary<NativeUInt, Byte>;
  Changes: TList<TNativeProcessChange>;
  Item, OldInfo: TNativeProcessInfo;
  Change: TNativeProcessChange;
  Pair: TPair<NativeUInt, TNativeProcessInfo>;
  RevisionPair: TPair<NativeUInt, UInt64>;
  Revision: UInt64;
  RetiredPid: NativeUInt;
  Retired: TList<NativeUInt>;
begin
  Present := TDictionary<NativeUInt, Byte>.Create;
  try
    for Item in AProcesses do
    begin
      if Present.ContainsKey(Item.ProcessId) then
        raise EArgumentException.Create('Invalid or duplicate PID in process snapshot');
      Present.Add(Item.ProcessId, 1);
    end;
    Changes := TList<TNativeProcessChange>.Create;
    try
      FLock.Acquire;
      try
        for Item in AProcesses do
          if (not FEventRevisions.TryGetValue(Item.ProcessId, Revision) or (Revision <= ABarrier)) and
            ApplyStartLocked(Item, TNativeProcessChangeOrigin.Snapshot, Change) then Changes.Add(Change);
        for Pair in FProcesses do
          if not Present.ContainsKey(Pair.Key) and
            (not FEventRevisions.TryGetValue(Pair.Key, Revision) or (Revision <= ABarrier)) then
          begin
            OldInfo := Pair.Value;
            Change := Default(TNativeProcessChange);
            Change.Kind := TNativeProcessChangeKind.Exited;
            Change.Origin := TNativeProcessChangeOrigin.Snapshot;
            Change.Previous := OldInfo;
            Changes.Add(Change);
          end;
        for Change in Changes do
          if (Change.Kind = TNativeProcessChangeKind.Exited) and (Change.Origin = TNativeProcessChangeOrigin.Snapshot) then
            FProcesses.Remove(Change.Previous.ProcessId);
        Retired := TList<NativeUInt>.Create;
        try
          for RevisionPair in FEventRevisions do
            if (RevisionPair.Value <= ABarrier) and not FProcesses.ContainsKey(RevisionPair.Key) then
              Retired.Add(RevisionPair.Key);
          for RetiredPid in Retired do FEventRevisions.Remove(RetiredPid);
        finally
          Retired.Free;
        end;
      finally
        FLock.Release;
      end;
      Result := Changes.ToArray;
    finally
      Changes.Free;
    end;
  finally
    Present.Free;
  end;
end;

function TNativeProcessRegistry.TryGet(AProcessId: NativeUInt; out AInfo: TNativeProcessInfo): Boolean;
begin
  FLock.Acquire;
  try
    Result := FProcesses.TryGetValue(AProcessId, AInfo);
  finally
    FLock.Release;
  end;
end;

function TNativeProcessRegistry.Snapshot: TArray<TNativeProcessInfo>;
var
  Pair: TPair<NativeUInt, TNativeProcessInfo>;
  Index: Integer;
begin
  FLock.Acquire;
  try
    SetLength(Result, FProcesses.Count);
    Index := 0;
    for Pair in FProcesses do
    begin
      Result[Index] := Pair.Value;
      Inc(Index);
    end;
  finally
    FLock.Release;
  end;
end;

function TNativeProcessRegistry.Count: Integer;
begin
  FLock.Acquire;
  try
    Result := FProcesses.Count;
  finally
    FLock.Release;
  end;
end;

end.
