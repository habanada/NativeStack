// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeProcesses.Monitoring.Io;

interface

{$SCOPEDENUMS ON}

uses
  System.SysUtils, System.SyncObjs, System.Generics.Collections,
  NativeProcesses.Processes;

type
  TNativeIoKind = (DiskRead, DiskWrite, NetworkSend, NetworkReceive, HardFault);

  TNativeIoInterval = record
    Identity: TNativeProcessIdentity;
    DurationMs: Cardinal;
    DiskReadBytes: UInt64;
    DiskWriteBytes: UInt64;
    DiskReadOps: UInt64;
    DiskWriteOps: UInt64;
    NetworkSendBytes: UInt64;
    NetworkReceiveBytes: UInt64;
    HardFaults: UInt64;
    function ReadBytesPerSecond: Double;
    function WriteBytesPerSecond: Double;
  end;

  TNativeProcessIoAggregator = class
  private
    FLock: TCriticalSection;
    FCounters: TDictionary<TNativeProcessIdentity, TNativeIoInterval>;
    FCapacity: Integer;
    FDropped: UInt64;
  public
    constructor Create(AMaxProcessGenerations: Integer = 4096);
    destructor Destroy; override;
    function Add(const AIdentity: TNativeProcessIdentity; AKind: TNativeIoKind; ABytes: UInt64 = 0): Boolean;
    function Flush(ADurationMs: Cardinal): TArray<TNativeIoInterval>;
    procedure Remove(const AIdentity: TNativeProcessIdentity);
    function Dropped: UInt64;
  end;

implementation

function TNativeIoInterval.ReadBytesPerSecond: Double;
begin
  Result := 0;
  if DurationMs > 0 then Result := DiskReadBytes * 1000.0 / DurationMs;
end;

function TNativeIoInterval.WriteBytesPerSecond: Double;
begin
  Result := 0;
  if DurationMs > 0 then Result := DiskWriteBytes * 1000.0 / DurationMs;
end;

procedure SaturatingAdd(var ATarget: UInt64; ADelta: UInt64);
begin
  if ADelta > High(UInt64) - ATarget then ATarget := High(UInt64)
  else Inc(ATarget, ADelta);
end;

constructor TNativeProcessIoAggregator.Create(AMaxProcessGenerations: Integer);
begin
  inherited Create;
  if AMaxProcessGenerations < 1 then raise EArgumentOutOfRangeException.Create('AMaxProcessGenerations');
  FCapacity := AMaxProcessGenerations;
  FLock := TCriticalSection.Create;
  try
    FCounters := TDictionary<TNativeProcessIdentity, TNativeIoInterval>.Create;
  except
    FLock.Free;
    raise;
  end;
end;

destructor TNativeProcessIoAggregator.Destroy;
begin
  FCounters.Free;
  FLock.Free;
  inherited;
end;

function TNativeProcessIoAggregator.Add(const AIdentity: TNativeProcessIdentity; AKind: TNativeIoKind; ABytes: UInt64): Boolean;
var
  Counters: TNativeIoInterval;
begin
  FLock.Acquire;
  try
    Result := FCounters.TryGetValue(AIdentity, Counters);
    if not Result then
    begin
      if FCounters.Count >= FCapacity then
      begin
        Inc(FDropped);
        Exit(False);
      end;
      Counters := Default(TNativeIoInterval);
      Counters.Identity := AIdentity;
    end;
    case AKind of
      TNativeIoKind.DiskRead:
        begin SaturatingAdd(Counters.DiskReadBytes, ABytes); SaturatingAdd(Counters.DiskReadOps, 1); end;
      TNativeIoKind.DiskWrite:
        begin SaturatingAdd(Counters.DiskWriteBytes, ABytes); SaturatingAdd(Counters.DiskWriteOps, 1); end;
      TNativeIoKind.NetworkSend: SaturatingAdd(Counters.NetworkSendBytes, ABytes);
      TNativeIoKind.NetworkReceive: SaturatingAdd(Counters.NetworkReceiveBytes, ABytes);
      TNativeIoKind.HardFault: SaturatingAdd(Counters.HardFaults, 1);
    end;
    FCounters.AddOrSetValue(AIdentity, Counters);
    Result := True;
  finally
    FLock.Release;
  end;
end;

function TNativeProcessIoAggregator.Flush(ADurationMs: Cardinal): TArray<TNativeIoInterval>;
var
  Pair: TPair<TNativeProcessIdentity, TNativeIoInterval>;
  I: Integer;
begin
  if ADurationMs = 0 then raise EArgumentOutOfRangeException.Create('ADurationMs');
  FLock.Acquire;
  try
    SetLength(Result, FCounters.Count);
    I := 0;
    for Pair in FCounters do
    begin
      Result[I] := Pair.Value;
      Result[I].DurationMs := ADurationMs;
      Inc(I);
    end;
    FCounters.Clear;
  finally
    FLock.Release;
  end;
end;

procedure TNativeProcessIoAggregator.Remove(const AIdentity: TNativeProcessIdentity);
begin
  FLock.Acquire;
  try
    FCounters.Remove(AIdentity);
  finally
    FLock.Release;
  end;
end;

function TNativeProcessIoAggregator.Dropped: UInt64;
begin
  FLock.Acquire;
  try
    Result := FDropped;
  finally
    FLock.Release;
  end;
end;

end.
