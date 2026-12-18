// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeProcesses.Monitoring.History;

interface

uses
  System.SysUtils, System.SyncObjs, System.Generics.Collections,
  NativeProcesses.Processes;

{$SCOPEDENUMS ON}

type
  TNativeProcessActivityKind = (ProcessStart, ProcessStop, ImageLoad, MemoryAlloc, MemoryFree, JitCompile, DiskRead, DiskWrite, NetworkSend, NetworkReceive, Unknown, ThreadStart, ThreadStop, ImageUnload);

  TNativeProcessActivity = record
    Kind: TNativeProcessActivityKind;
    Timestamp: Int64;
    ThreadId: Cardinal;
    Address: UInt64;
    Size: UInt64;
    Description: string;
  end;

  TNativeProcessHistoryStats = record
    Identities: Integer;
    Accepted: Int64;
    Dropped: Int64;
  end;

  TNativeProcessHistory = class
  private
    FLock: TCriticalSection;
    FEntries: TObjectDictionary<TNativeProcessIdentity, TQueue<TNativeProcessActivity>>;
    FCapacity: Integer;
    FMaxIdentities: Integer;
    FAccepted: Int64;
    FDropped: Int64;
  public
    constructor Create(ACapacityPerProcess: Integer = 200; AMaxIdentities: Integer = 4096);
    destructor Destroy; override;
    function Append(const AIdentity: TNativeProcessIdentity; const AActivity: TNativeProcessActivity): Boolean;
    function Events(const AIdentity: TNativeProcessIdentity): TArray<TNativeProcessActivity>;
    procedure Remove(const AIdentity: TNativeProcessIdentity);
    procedure Clear;
    function Stats: TNativeProcessHistoryStats;
  end;

implementation

uses
  System.Generics.Defaults;

constructor TNativeProcessHistory.Create(ACapacityPerProcess, AMaxIdentities: Integer);
begin
  inherited Create;
  if (ACapacityPerProcess < 1) or (AMaxIdentities < 1) then
    raise EArgumentOutOfRangeException.Create('History capacity');
  FCapacity := ACapacityPerProcess;
  FMaxIdentities := AMaxIdentities;
  FLock := TCriticalSection.Create;
  try
    FEntries := TObjectDictionary<TNativeProcessIdentity, TQueue<TNativeProcessActivity>>.Create([doOwnsValues]);
  except
    FLock.Free;
    raise;
  end;
end;

destructor TNativeProcessHistory.Destroy;
begin
  FEntries.Free;
  FLock.Free;
  inherited;
end;

function TNativeProcessHistory.Append(const AIdentity: TNativeProcessIdentity; const AActivity: TNativeProcessActivity): Boolean;
var
  Queue: TQueue<TNativeProcessActivity>;
begin
  FLock.Acquire;
  try
    Result := FEntries.TryGetValue(AIdentity, Queue);
    if not Result then
    begin
      if FEntries.Count >= FMaxIdentities then
      begin
        Inc(FDropped);
        Exit(False);
      end;
      Queue := TQueue<TNativeProcessActivity>.Create;
      try
        FEntries.Add(AIdentity, Queue);
      except
        Queue.Free;
        raise;
      end;
    end;
    if Queue.Count >= FCapacity then Queue.Dequeue;
    Queue.Enqueue(AActivity);
    Inc(FAccepted);
    Result := True;
  finally
    FLock.Release;
  end;
end;

function TNativeProcessHistory.Events(const AIdentity: TNativeProcessIdentity): TArray<TNativeProcessActivity>;
var
  Queue: TQueue<TNativeProcessActivity>;
begin
  FLock.Acquire;
  try
    if FEntries.TryGetValue(AIdentity, Queue) then Result := Queue.ToArray
    else SetLength(Result, 0);
  finally
    FLock.Release;
  end;
end;

procedure TNativeProcessHistory.Remove(const AIdentity: TNativeProcessIdentity);
begin
  FLock.Acquire;
  try
    FEntries.Remove(AIdentity);
  finally
    FLock.Release;
  end;
end;

procedure TNativeProcessHistory.Clear;
begin
  FLock.Acquire;
  try
    FEntries.Clear;
  finally
    FLock.Release;
  end;
end;

function TNativeProcessHistory.Stats: TNativeProcessHistoryStats;
begin
  FLock.Acquire;
  try
    Result.Identities := FEntries.Count;
    Result.Accepted := FAccepted;
    Result.Dropped := FDropped;
  finally
    FLock.Release;
  end;
end;

end.
