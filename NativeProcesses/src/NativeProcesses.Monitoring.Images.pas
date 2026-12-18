// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeProcesses.Monitoring.Images;

interface

{$SCOPEDENUMS ON}

uses
  System.SysUtils, System.SyncObjs, System.Generics.Collections,
  NativeProcesses.Processes, NativeProcesses.Monitoring.Observations;

type
  TNativeImageConfidence = (Observed, Confirmed, UnloadPending);
  TNativeImageChangeKind = (ObservedLoad, ObservedUnload, Discovered, Confirmed, Updated, Removed);

  TNativeImageInfo = record
    Identity: TNativeProcessIdentity;
    BaseAddress: UInt64;
    ImageSize: UInt64;
    ImageName: string;
    Confidence: TNativeImageConfidence;
    LastEventTime: Int64;
  end;

  TNativeImageChange = record
    Kind: TNativeImageChangeKind;
    Previous: TNativeImageInfo;
    Current: TNativeImageInfo;
  end;

  TNativeImageKey = record
    ProcessId: NativeUInt;
    ProcessCreateTime: Int64;
    BaseAddress: UInt64;
    class function FromInfo(const AInfo: TNativeImageInfo): TNativeImageKey; static;
  end;

  TNativeImageRegistryStats = record
    Images: Integer;
    PendingHints: Integer;
    RequiresReconcile: Boolean;
    DroppedHints: UInt64;
  end;

  INativeImageSnapshotSource = interface
    ['{89E1A384-A14F-4383-AD41-67EAA271CF3F}']
    function TryCaptureProcess(const AIdentity: TNativeProcessIdentity; out AImages: TArray<TNativeImageInfo>): Boolean;
  end;

  TNativeImageRegistry = class
  private
    FLock: TCriticalSection;
    FImages: TDictionary<TNativeImageKey, TNativeImageInfo>;
    FRevisions: TDictionary<TNativeImageKey, UInt64>;
    FRevision: UInt64;
    FMaxPending: Integer;
    FDroppedHints: UInt64;
    FRequiresReconcile: Boolean;
  public
    constructor Create(AMaxPendingHints: Integer = 8192);
    destructor Destroy; override;
    function NoteObservation(const AObservation: TNativeProcessObservation; out AChange: TNativeImageChange): Boolean;
    function BeginSnapshot: UInt64;
    function ReconcileAt(const AIdentity: TNativeProcessIdentity; const AImages: TArray<TNativeImageInfo>; ABarrier: UInt64): TArray<TNativeImageChange>;
    function Reconcile(const AIdentity: TNativeProcessIdentity; const AImages: TArray<TNativeImageInfo>): TArray<TNativeImageChange>;
    procedure RetireProcess(const AIdentity: TNativeProcessIdentity);
    function Snapshot(const AIdentity: TNativeProcessIdentity): TArray<TNativeImageInfo>;
    function Stats: TNativeImageRegistryStats;
  end;

implementation

class function TNativeImageKey.FromInfo(const AInfo: TNativeImageInfo): TNativeImageKey;
begin
  Result := Default(TNativeImageKey);
  Result.ProcessId := AInfo.Identity.ProcessId;
  Result.ProcessCreateTime := AInfo.Identity.CreateTime;
  Result.BaseAddress := AInfo.BaseAddress;
end;

constructor TNativeImageRegistry.Create(AMaxPendingHints: Integer);
begin
  inherited Create;
  if AMaxPendingHints < 1 then raise EArgumentOutOfRangeException.Create('AMaxPendingHints');
  FMaxPending := AMaxPendingHints;
  FLock := TCriticalSection.Create;
  FImages := TDictionary<TNativeImageKey, TNativeImageInfo>.Create;
  FRevisions := TDictionary<TNativeImageKey, UInt64>.Create;
end;

destructor TNativeImageRegistry.Destroy;
begin
  FRevisions.Free;
  FImages.Free;
  FLock.Free;
  inherited;
end;

function TNativeImageRegistry.NoteObservation(const AObservation: TNativeProcessObservation; out AChange: TNativeImageChange): Boolean;
var
  Key: TNativeImageKey;
  Info, Previous: TNativeImageInfo;
begin
  AChange := Default(TNativeImageChange);
  Result := False;
  if not (AObservation.Kind in [TNativeObservationKind.ImageLoad, TNativeObservationKind.ImageUnload]) or
    (AObservation.Identity.ProcessId = 0) or (AObservation.Identity.CreateTime = 0) or
    (AObservation.Address = 0) then Exit;
  Info := Default(TNativeImageInfo);
  Info.Identity := AObservation.Identity;
  Info.BaseAddress := AObservation.Address;
  Info.ImageSize := AObservation.Size;
  Info.ImageName := AObservation.Description;
  Info.LastEventTime := AObservation.Timestamp;
  Key := TNativeImageKey.FromInfo(Info);
  FLock.Acquire;
  try
    if not FRevisions.ContainsKey(Key) and (FRevisions.Count >= FMaxPending) then
    begin
      Inc(FDroppedHints);
      FRequiresReconcile := True;
      Exit;
    end;
    if FImages.TryGetValue(Key, Previous) then
    begin
      if (Info.LastEventTime <> 0) and (Previous.LastEventTime <> 0) and
        (Info.LastEventTime < Previous.LastEventTime) then Exit;
      AChange.Previous := Previous;
      if Info.ImageSize = 0 then Info.ImageSize := Previous.ImageSize;
      if Info.ImageName = '' then Info.ImageName := Previous.ImageName;
    end;
    if AObservation.Kind = TNativeObservationKind.ImageLoad then
    begin
      Info.Confidence := TNativeImageConfidence.Observed;
      AChange.Kind := TNativeImageChangeKind.ObservedLoad;
    end
    else
    begin
      if not FImages.ContainsKey(Key) then Exit;
      Info.Confidence := TNativeImageConfidence.UnloadPending;
      AChange.Kind := TNativeImageChangeKind.ObservedUnload;
    end;
    Inc(FRevision);
    FImages.AddOrSetValue(Key, Info);
    FRevisions.AddOrSetValue(Key, FRevision);
    FRequiresReconcile := True;
    AChange.Current := Info;
    Result := True;
  finally
    FLock.Release;
  end;
end;

function TNativeImageRegistry.BeginSnapshot: UInt64;
begin
  FLock.Acquire;
  try
    Result := FRevision;
  finally
    FLock.Release;
  end;
end;

function TNativeImageRegistry.Reconcile(const AIdentity: TNativeProcessIdentity; const AImages: TArray<TNativeImageInfo>): TArray<TNativeImageChange>;
begin
  Result := ReconcileAt(AIdentity, AImages, BeginSnapshot);
end;

function TNativeImageRegistry.ReconcileAt(const AIdentity: TNativeProcessIdentity; const AImages: TArray<TNativeImageInfo>; ABarrier: UInt64): TArray<TNativeImageChange>;
var
  Seen: TDictionary<TNativeImageKey, Byte>;
  Changes: TList<TNativeImageChange>;
  Removed: TList<TNativeImageKey>;
  Key: TNativeImageKey;
  Info, Old: TNativeImageInfo;
  Pair: TPair<TNativeImageKey, TNativeImageInfo>;
  RevisionPair: TPair<TNativeImageKey, UInt64>;
  Revision: UInt64;
  Change: TNativeImageChange;
begin
  if (AIdentity.ProcessId = 0) or (AIdentity.CreateTime = 0) then
    raise EArgumentException.Create('AIdentity must identify a process generation');
  Seen := TDictionary<TNativeImageKey, Byte>.Create;
  try
    for Info in AImages do
    begin
      if (Info.Identity.ProcessId <> AIdentity.ProcessId) or
        (Info.Identity.CreateTime <> AIdentity.CreateTime) or (Info.BaseAddress = 0) then
        raise EArgumentException.Create('Invalid image snapshot identity');
      Key := TNativeImageKey.FromInfo(Info);
      if Seen.ContainsKey(Key) then raise EArgumentException.Create('Duplicate image base');
      Seen.Add(Key, 1);
    end;
    Changes := TList<TNativeImageChange>.Create;
    try
      Removed := TList<TNativeImageKey>.Create;
      try
        FLock.Acquire;
        try
          for Info in AImages do
          begin
            Key := TNativeImageKey.FromInfo(Info);
            if FRevisions.TryGetValue(Key, Revision) and (Revision > ABarrier) then Continue;
            Change := Default(TNativeImageChange);
            Change.Current := Info;
            Change.Current.Confidence := TNativeImageConfidence.Confirmed;
            if not FImages.TryGetValue(Key, Old) then Change.Kind := TNativeImageChangeKind.Discovered
            else
            begin
              Change.Previous := Old;
              if (Old.Confidence <> TNativeImageConfidence.Confirmed) then Change.Kind := TNativeImageChangeKind.Confirmed
              else if (Old.ImageSize <> Info.ImageSize) or (Old.ImageName <> Info.ImageName) then
                Change.Kind := TNativeImageChangeKind.Updated
              else
              begin
                FImages.AddOrSetValue(Key, Change.Current);
                Continue;
              end;
            end;
            FImages.AddOrSetValue(Key, Change.Current);
            Changes.Add(Change);
          end;
          for Pair in FImages do
            if (Pair.Key.ProcessId = AIdentity.ProcessId) and
              (Pair.Key.ProcessCreateTime = AIdentity.CreateTime) and
              not Seen.ContainsKey(Pair.Key) and
              (not FRevisions.TryGetValue(Pair.Key, Revision) or (Revision <= ABarrier)) then
            begin
              Change := Default(TNativeImageChange);
              Change.Kind := TNativeImageChangeKind.Removed;
              Change.Previous := Pair.Value;
              Changes.Add(Change);
              Removed.Add(Pair.Key);
            end;
          for Key in Removed do FImages.Remove(Key);
          Removed.Clear;
          for RevisionPair in FRevisions do
            if (RevisionPair.Key.ProcessId = AIdentity.ProcessId) and
              (RevisionPair.Key.ProcessCreateTime = AIdentity.CreateTime) and
              (RevisionPair.Value <= ABarrier) then Removed.Add(RevisionPair.Key);
          for Key in Removed do FRevisions.Remove(Key);
          FRequiresReconcile := FRevisions.Count <> 0;
        finally
          FLock.Release;
        end;
        Result := Changes.ToArray;
      finally
        Removed.Free;
      end;
    finally
      Changes.Free;
    end;
  finally
    Seen.Free;
  end;
end;

procedure TNativeImageRegistry.RetireProcess(const AIdentity: TNativeProcessIdentity);
var
  Pair: TPair<TNativeImageKey, TNativeImageInfo>;
  RevisionPair: TPair<TNativeImageKey, UInt64>;
  Keys: TList<TNativeImageKey>;
  Key: TNativeImageKey;
begin
  Keys := TList<TNativeImageKey>.Create;
  try
    FLock.Acquire;
    try
      for Pair in FImages do
        if (Pair.Key.ProcessId = AIdentity.ProcessId) and
          (Pair.Key.ProcessCreateTime = AIdentity.CreateTime) then Keys.Add(Pair.Key);
      for Key in Keys do FImages.Remove(Key);
      Keys.Clear;
      for RevisionPair in FRevisions do
        if (RevisionPair.Key.ProcessId = AIdentity.ProcessId) and
          (RevisionPair.Key.ProcessCreateTime = AIdentity.CreateTime) then Keys.Add(RevisionPair.Key);
      for Key in Keys do FRevisions.Remove(Key);
      FRequiresReconcile := FRevisions.Count <> 0;
    finally
      FLock.Release;
    end;
  finally
    Keys.Free;
  end;
end;

function TNativeImageRegistry.Snapshot(const AIdentity: TNativeProcessIdentity): TArray<TNativeImageInfo>;
var
  Pair: TPair<TNativeImageKey, TNativeImageInfo>;
  Items: TList<TNativeImageInfo>;
begin
  Items := TList<TNativeImageInfo>.Create;
  try
    FLock.Acquire;
    try
      for Pair in FImages do
        if (Pair.Key.ProcessId = AIdentity.ProcessId) and
          (Pair.Key.ProcessCreateTime = AIdentity.CreateTime) then Items.Add(Pair.Value);
    finally
      FLock.Release;
    end;
    Result := Items.ToArray;
  finally
    Items.Free;
  end;
end;

function TNativeImageRegistry.Stats: TNativeImageRegistryStats;
begin
  FLock.Acquire;
  try
    Result.Images := FImages.Count;
    Result.PendingHints := FRevisions.Count;
    Result.RequiresReconcile := FRequiresReconcile or (FRevisions.Count <> 0);
    Result.DroppedHints := FDroppedHints;
  finally
    FLock.Release;
  end;
end;

end.
