// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeProcesses.Monitoring.Metrics;

interface

uses
  System.SysUtils, System.SyncObjs, System.Generics.Collections,
  NativeProcesses.Processes, NativeProcesses.Snapshots;

type
  TNativeProcessMetric = record
    Identity: TNativeProcessIdentity;
    TimestampMs: UInt64;
    CpuPercent: Double;
    CpuCores: Double;
    CpuValid: Boolean;
    ReadBytesPerSecond: Double;
    WriteBytesPerSecond: Double;
    ReadOperationsPerSecond: Double;
    WriteOperationsPerSecond: Double;
    IoRatesValid: Boolean;
    WorkingSetBytes: UInt64;
    PrivateBytes: UInt64;
    PagefileBytes: UInt64;
    ReadBytesTotal: UInt64;
    WriteBytesTotal: UInt64;
    ThreadCount: Cardinal;
    HandleCount: Cardinal;
    HardFaultCount: Cardinal;
  end;

  TNativeProcessMetricSampler = class
  private
    FLock: TCriticalSection;
    FPrevious: TDictionary<TNativeProcessIdentity, TNativeProcessSnapshotInfo>;
    FTicks: TDictionary<TNativeProcessIdentity, UInt64>;
    FProcessorCount: Cardinal;
  public
    constructor Create(AProcessorCount: Cardinal);
    destructor Destroy; override;
    function Update(const AInfo: TNativeProcessSnapshotInfo; ATickMs: UInt64): TNativeProcessMetric;
    procedure Remove(const AIdentity: TNativeProcessIdentity);
    procedure Clear;
    function Count: Integer;
  end;

implementation

constructor TNativeProcessMetricSampler.Create(AProcessorCount: Cardinal);
begin
  inherited Create;
  if AProcessorCount = 0 then raise EArgumentOutOfRangeException.Create('AProcessorCount');
  FProcessorCount := AProcessorCount;
  FLock := TCriticalSection.Create;
  try
    FPrevious := TDictionary<TNativeProcessIdentity, TNativeProcessSnapshotInfo>.Create;
    FTicks := TDictionary<TNativeProcessIdentity, UInt64>.Create;
  except
    FPrevious.Free;
    FLock.Free;
    raise;
  end;
end;

destructor TNativeProcessMetricSampler.Destroy;
begin
  FTicks.Free;
  FPrevious.Free;
  FLock.Free;
  inherited;
end;

function TNativeProcessMetricSampler.Update(const AInfo: TNativeProcessSnapshotInfo; ATickMs: UInt64): TNativeProcessMetric;
var
  Previous: TNativeProcessSnapshotInfo;
  PreviousTick, DeltaMs, NewCpu, OldCpu: UInt64;
begin
  Result := Default(TNativeProcessMetric);
  Result.Identity.ProcessId := AInfo.ProcessInfo.ProcessId;
  Result.Identity.CreateTime := AInfo.ProcessInfo.CreateTime;
  Result.TimestampMs := ATickMs;
  Result.WorkingSetBytes := AInfo.WorkingSetBytes;
  Result.PrivateBytes := AInfo.PrivateBytes;
  Result.PagefileBytes := AInfo.PagefileBytes;
  Result.ReadBytesTotal := AInfo.ReadBytes;
  Result.WriteBytesTotal := AInfo.WriteBytes;
  Result.ThreadCount := AInfo.ProcessInfo.ThreadCount;
  Result.HandleCount := AInfo.ProcessInfo.HandleCount;
  Result.HardFaultCount := AInfo.HardFaultCount;
  FLock.Acquire;
  try
    if FPrevious.TryGetValue(Result.Identity, Previous) and FTicks.TryGetValue(Result.Identity, PreviousTick) and
      (ATickMs > PreviousTick) then
    begin
      DeltaMs := ATickMs - PreviousTick;
      if (AInfo.KernelTime >= 0) and (AInfo.UserTime >= 0) and
        (Previous.KernelTime >= 0) and (Previous.UserTime >= 0) then
      begin
        NewCpu := UInt64(AInfo.KernelTime) + UInt64(AInfo.UserTime);
        OldCpu := UInt64(Previous.KernelTime) + UInt64(Previous.UserTime);
        if NewCpu >= OldCpu then
        begin
          Result.CpuCores := (NewCpu - OldCpu) / (DeltaMs * 10000.0);
          Result.CpuPercent := Result.CpuCores / FProcessorCount * 100.0;
          Result.CpuValid := True;
        end;
      end;
      if (AInfo.ReadBytes >= Previous.ReadBytes) and (AInfo.WriteBytes >= Previous.WriteBytes) and
        (AInfo.ReadOperations >= Previous.ReadOperations) and (AInfo.WriteOperations >= Previous.WriteOperations) then
      begin
        Result.ReadBytesPerSecond := (AInfo.ReadBytes - Previous.ReadBytes) * 1000.0 / DeltaMs;
        Result.WriteBytesPerSecond := (AInfo.WriteBytes - Previous.WriteBytes) * 1000.0 / DeltaMs;
        Result.ReadOperationsPerSecond := (AInfo.ReadOperations - Previous.ReadOperations) * 1000.0 / DeltaMs;
        Result.WriteOperationsPerSecond := (AInfo.WriteOperations - Previous.WriteOperations) * 1000.0 / DeltaMs;
        Result.IoRatesValid := True;
      end;
    end;
    FPrevious.AddOrSetValue(Result.Identity, AInfo);
    FTicks.AddOrSetValue(Result.Identity, ATickMs);
  finally
    FLock.Release;
  end;
end;

procedure TNativeProcessMetricSampler.Remove(const AIdentity: TNativeProcessIdentity);
begin
  FLock.Acquire;
  try
    FPrevious.Remove(AIdentity);
    FTicks.Remove(AIdentity);
  finally
    FLock.Release;
  end;
end;

procedure TNativeProcessMetricSampler.Clear;
begin
  FLock.Acquire;
  try
    FPrevious.Clear;
    FTicks.Clear;
  finally
    FLock.Release;
  end;
end;

function TNativeProcessMetricSampler.Count: Integer;
begin
  FLock.Acquire;
  try
    Result := FPrevious.Count;
  finally
    FLock.Release;
  end;
end;

end.
