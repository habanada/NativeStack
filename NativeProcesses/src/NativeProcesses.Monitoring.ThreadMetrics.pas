// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeProcesses.Monitoring.ThreadMetrics;

interface

uses
  System.SysUtils, System.SyncObjs, System.Generics.Collections,
  NativeProcesses.Processes, NativeProcesses.Snapshots;

type
  TNativeThreadMetricKey = record
    ProcessId: NativeUInt;
    ProcessCreateTime: Int64;
    ThreadId: NativeUInt;
    ThreadCreateTime: Int64;
    class function FromInfo(const AInfo: TNativeThreadInfo): TNativeThreadMetricKey; static;
  end;

  TNativeThreadMetric = record
    Identity: TNativeProcessIdentity;
    ThreadId: NativeUInt;
    ThreadCreateTime: Int64;
    TimestampMs: UInt64;
    CpuCores: Double;
    CpuPercent: Double;
    CpuValid: Boolean;
    ContextSwitchesPerSecond: Double;
    ContextSwitchesValid: Boolean;
    ContextSwitchesTotal: Cardinal;
    StartAddress: NativeUInt;
    State: Cardinal;
    WaitReason: Cardinal;
  end;

  TNativeThreadMetricSampler = class
  private
    FLock: TCriticalSection;
    FPrevious: TDictionary<TNativeThreadMetricKey, TNativeThreadInfo>;
    FTicks: TDictionary<TNativeThreadMetricKey, UInt64>;
    FProcessorCount: Cardinal;
  public
    constructor Create(AProcessorCount: Cardinal);
    destructor Destroy; override;
    function Update(const AInfo: TNativeThreadInfo; ATickMs: UInt64): TNativeThreadMetric;
    procedure Remove(const AInfo: TNativeThreadInfo);
    procedure RetireProcess(const AIdentity: TNativeProcessIdentity);
    procedure Clear;
    function Count: Integer;
  end;

implementation

class function TNativeThreadMetricKey.FromInfo(const AInfo: TNativeThreadInfo): TNativeThreadMetricKey;
begin
  Result := Default(TNativeThreadMetricKey);
  Result.ProcessId := AInfo.Identity.ProcessId;
  Result.ProcessCreateTime := AInfo.Identity.CreateTime;
  Result.ThreadId := AInfo.ThreadId;
  Result.ThreadCreateTime := AInfo.CreateTime;
end;

constructor TNativeThreadMetricSampler.Create(AProcessorCount: Cardinal);
begin
  inherited Create;
  if AProcessorCount = 0 then raise EArgumentOutOfRangeException.Create('AProcessorCount');
  FProcessorCount := AProcessorCount;
  FLock := TCriticalSection.Create;
  FPrevious := TDictionary<TNativeThreadMetricKey, TNativeThreadInfo>.Create;
  FTicks := TDictionary<TNativeThreadMetricKey, UInt64>.Create;
end;

destructor TNativeThreadMetricSampler.Destroy;
begin
  FTicks.Free;
  FPrevious.Free;
  FLock.Free;
  inherited;
end;

function TNativeThreadMetricSampler.Update(const AInfo: TNativeThreadInfo; ATickMs: UInt64): TNativeThreadMetric;
var
  Key: TNativeThreadMetricKey;
  Previous: TNativeThreadInfo;
  PreviousTick, DeltaMs, CurrentCpu, OldCpu: UInt64;
  HasPrevious: Boolean;
begin
  Result := Default(TNativeThreadMetric);
  Result.Identity := AInfo.Identity;
  Result.ThreadId := AInfo.ThreadId;
  Result.ThreadCreateTime := AInfo.CreateTime;
  Result.TimestampMs := ATickMs;
  Result.ContextSwitchesTotal := AInfo.ContextSwitches;
  Result.StartAddress := AInfo.StartAddress;
  Result.State := AInfo.State;
  Result.WaitReason := AInfo.WaitReason;
  if (AInfo.Identity.ProcessId = 0) or (AInfo.Identity.CreateTime = 0) or
    (AInfo.ThreadId = 0) or (AInfo.CreateTime = 0) then Exit;
  Key := TNativeThreadMetricKey.FromInfo(AInfo);
  FLock.Acquire;
  try
    HasPrevious := FPrevious.TryGetValue(Key, Previous);
    if HasPrevious and FTicks.TryGetValue(Key, PreviousTick) then
    begin
      if ATickMs <= PreviousTick then Exit;
      DeltaMs := ATickMs - PreviousTick;
      if (AInfo.KernelTime >= 0) and (AInfo.UserTime >= 0) and
        (Previous.KernelTime >= 0) and (Previous.UserTime >= 0) then
      begin
        CurrentCpu := UInt64(AInfo.KernelTime) + UInt64(AInfo.UserTime);
        OldCpu := UInt64(Previous.KernelTime) + UInt64(Previous.UserTime);
        if CurrentCpu >= OldCpu then
        begin
          Result.CpuCores := (CurrentCpu - OldCpu) / (DeltaMs * 10000.0);
          Result.CpuPercent := Result.CpuCores / FProcessorCount * 100.0;
          Result.CpuValid := True;
        end;
      end;
      if AInfo.ContextSwitches >= Previous.ContextSwitches then
      begin
        Result.ContextSwitchesPerSecond := (AInfo.ContextSwitches - Previous.ContextSwitches) * 1000.0 / DeltaMs;
        Result.ContextSwitchesValid := True;
      end;
    end;
    FPrevious.AddOrSetValue(Key, AInfo);
    FTicks.AddOrSetValue(Key, ATickMs);
  finally
    FLock.Release;
  end;
end;

procedure TNativeThreadMetricSampler.Remove(const AInfo: TNativeThreadInfo);
var
  Key: TNativeThreadMetricKey;
begin
  Key := TNativeThreadMetricKey.FromInfo(AInfo);
  FLock.Acquire;
  try
    FPrevious.Remove(Key);
    FTicks.Remove(Key);
  finally
    FLock.Release;
  end;
end;

procedure TNativeThreadMetricSampler.RetireProcess(const AIdentity: TNativeProcessIdentity);
var
  Pair: TPair<TNativeThreadMetricKey, TNativeThreadInfo>;
  Keys: TList<TNativeThreadMetricKey>;
  Key: TNativeThreadMetricKey;
begin
  Keys := TList<TNativeThreadMetricKey>.Create;
  try
    FLock.Acquire;
    try
      for Pair in FPrevious do
        if (Pair.Key.ProcessId = AIdentity.ProcessId) and
          (Pair.Key.ProcessCreateTime = AIdentity.CreateTime) then Keys.Add(Pair.Key);
      for Key in Keys do
      begin
        FPrevious.Remove(Key);
        FTicks.Remove(Key);
      end;
    finally
      FLock.Release;
    end;
  finally
    Keys.Free;
  end;
end;

procedure TNativeThreadMetricSampler.Clear;
begin
  FLock.Acquire;
  try
    FPrevious.Clear;
    FTicks.Clear;
  finally
    FLock.Release;
  end;
end;

function TNativeThreadMetricSampler.Count: Integer;
begin
  FLock.Acquire;
  try
    Result := FPrevious.Count;
  finally
    FLock.Release;
  end;
end;

end.
