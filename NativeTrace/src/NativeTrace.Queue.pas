// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeTrace.Queue;

interface

uses
  System.SysUtils, System.Classes, System.SyncObjs, System.Generics.Collections, NativeTrace.Events;

type
  TNativeTraceQueueStats = record
    Accepted: Int64;
    Dropped: Int64;
    Pending: Integer;
    HighWaterMark: Integer;
  end;

  TNativeTraceQueue = class
  private
    FLock: TCriticalSection;
    FSignal: TEvent;
    FItems: TQueue<TNativeTraceEvent>;
    FCapacity: Integer;
    FStopped: Boolean;
    FAccepted: Int64;
    FDropped: Int64;
    FHighWaterMark: Integer;
  public
    constructor Create(ACapacity: Integer = 4096);
    destructor Destroy; override;
    function TryPush(const AEvent: TNativeTraceEvent): Boolean;
    function TryPop(out AEvent: TNativeTraceEvent): Boolean;
    function WaitForItem(ATimeoutMs: Cardinal): TWaitResult;
    procedure StopAccepting;
    procedure Reset;
    function Snapshot: TNativeTraceQueueStats;
  end;

implementation

constructor TNativeTraceQueue.Create(ACapacity: Integer);
begin
  inherited Create;
  if ACapacity < 1 then raise EArgumentOutOfRangeException.Create('ACapacity');
  FCapacity := ACapacity;
  FLock := TCriticalSection.Create;
  try
    FSignal := TEvent.Create(nil, False, False, '');
    try
      FItems := TQueue<TNativeTraceEvent>.Create;
    except
      FSignal.Free;
      raise;
    end;
  except
    FLock.Free;
    raise;
  end;
end;

destructor TNativeTraceQueue.Destroy;
begin
  FItems.Free;
  FSignal.Free;
  FLock.Free;
  inherited;
end;

function TNativeTraceQueue.TryPush(const AEvent: TNativeTraceEvent): Boolean;
var
  LNotify: Boolean;
begin
  LNotify := False;
  FLock.Acquire;
  try
    Result := not FStopped and (FItems.Count < FCapacity);
    if Result then
    begin
      LNotify := FItems.Count = 0;
      FItems.Enqueue(AEvent);
      if FItems.Count > FHighWaterMark then FHighWaterMark := FItems.Count;
      Inc(FAccepted);
    end
    else
      Inc(FDropped);
  finally
    FLock.Release;
  end;
  if LNotify then FSignal.SetEvent;
end;

function TNativeTraceQueue.TryPop(out AEvent: TNativeTraceEvent): Boolean;
begin
  FLock.Acquire;
  try
    Result := FItems.Count > 0;
    if Result then AEvent := FItems.Dequeue else AEvent := Default(TNativeTraceEvent);
  finally
    FLock.Release;
  end;
end;

function TNativeTraceQueue.WaitForItem(ATimeoutMs: Cardinal): TWaitResult;
begin
  Result := FSignal.WaitFor(ATimeoutMs);
end;

procedure TNativeTraceQueue.StopAccepting;
begin
  FLock.Acquire;
  try
    FStopped := True;
  finally
    FLock.Release;
  end;
  FSignal.SetEvent;
end;

procedure TNativeTraceQueue.Reset;
begin
  FLock.Acquire;
  try
    FItems.Clear;
    FStopped := False;
    FAccepted := 0;
    FDropped := 0;
    FHighWaterMark := 0;
  finally
    FLock.Release;
  end;
  FSignal.ResetEvent;
end;

function TNativeTraceQueue.Snapshot: TNativeTraceQueueStats;
begin
  FLock.Acquire;
  try
    Result.Accepted := FAccepted;
    Result.Dropped := FDropped;
    Result.Pending := FItems.Count;
    Result.HighWaterMark := FHighWaterMark;
  finally
    FLock.Release;
  end;
end;

end.
