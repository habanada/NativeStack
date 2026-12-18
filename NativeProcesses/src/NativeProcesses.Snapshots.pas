// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeProcesses.Snapshots;

interface

uses
  System.SysUtils, NativeProcesses.NtApi.Provider, NativeProcesses.Processes;

{$ALIGN 8}

type
  TNativeThreadInfo = record
    Identity: TNativeProcessIdentity;
    ThreadId: NativeUInt;
    CreateTime: Int64;
    StartAddress: NativeUInt;
    KernelTime: Int64;
    UserTime: Int64;
    WaitTimeMs: Cardinal;
    ContextSwitches: Cardinal;
    Priority: Integer;
    BasePriority: Integer;
    State: Cardinal;
    WaitReason: Cardinal;
  end;

  TNativeProcessSnapshotInfo = record
    ProcessInfo: TNativeProcessInfo;
    KernelTime: Int64;
    UserTime: Int64;
    CycleTime: UInt64;
    WorkingSetBytes: UInt64;
    PrivateBytes: UInt64;
    PagefileBytes: UInt64;
    HardFaultCount: Cardinal;
    ReadOperations: UInt64;
    WriteOperations: UInt64;
    ReadBytes: UInt64;
    WriteBytes: UInt64;
  end;

  TNativeSystemSnapshot = record
    Processes: TArray<TNativeProcessSnapshotInfo>;
    Threads: TArray<TNativeThreadInfo>;
    CapturedTickMs: UInt64;
  end;

  INativeProcessSnapshotSource = interface
    ['{C1DAEE67-9F10-4C96-A64A-5B4BD8314D0C}']
    function Capture: TNativeSystemSnapshot;
  end;

  TNativeProcessSnapshotSource = class(TInterfacedObject, INativeProcessSnapshotSource)
  private
    FProvider: INtSystemInformation;
  public
    constructor Create(const AProvider: INtSystemInformation);
    function Capture: TNativeSystemSnapshot;
    class function Parse(const ABuffer: TBytes; ACapturedTickMs: UInt64): TNativeSystemSnapshot; static;
  end;

implementation

uses
  Winapi.Windows, NativeProcesses.NtApi.Types, NativeProcesses.NtApi.Buffer;

type
  TSystemProcessInformationFull = record
    Header: TSystemProcessInformationHeader;
    Reserved3: Pointer;
    PeakVirtualSize: NativeUInt;
    VirtualSize: NativeUInt;
    PageFaultCount: Cardinal;
    PeakWorkingSetSize: NativeUInt;
    WorkingSetSize: NativeUInt;
    QuotaPeakPagedPoolUsage: NativeUInt;
    QuotaPagedPoolUsage: NativeUInt;
    QuotaPeakNonPagedPoolUsage: NativeUInt;
    QuotaNonPagedPoolUsage: NativeUInt;
    PagefileUsage: NativeUInt;
    PeakPagefileUsage: NativeUInt;
    PrivatePageCount: NativeUInt;
    ReadOperationCount: Int64;
    WriteOperationCount: Int64;
    OtherOperationCount: Int64;
    ReadTransferCount: Int64;
    WriteTransferCount: Int64;
    OtherTransferCount: Int64;
  end;
  PSystemProcessInformationFull = ^TSystemProcessInformationFull;

  TSystemThreadInformation = record
    KernelTime: Int64;
    UserTime: Int64;
    CreateTime: Int64;
    WaitTime: Cardinal;
    StartAddress: Pointer;
    ProcessId: NativeUInt;
    ThreadId: NativeUInt;
    Priority: Integer;
    BasePriority: Integer;
    ContextSwitches: Cardinal;
    ThreadState: Cardinal;
    WaitReason: Cardinal;
  end;
  PSystemThreadInformation = ^TSystemThreadInformation;

constructor TNativeProcessSnapshotSource.Create(const AProvider: INtSystemInformation);
begin
  inherited Create;
  if AProvider = nil then raise EArgumentNilException.Create('AProvider');
  FProvider := AProvider;
end;

function TNativeProcessSnapshotSource.Capture: TNativeSystemSnapshot;
var
  Buffer: TBytes;
begin
  Buffer := QueryNativeSystemBuffer(FProvider, NtSystemProcessInformation);
  Result := Parse(Buffer, GetTickCount64);
end;

class function TNativeProcessSnapshotSource.Parse(const ABuffer: TBytes; ACapturedTickMs: UInt64): TNativeSystemSnapshot;
var
  Base, Offset, EntryLength, NameAddr, NameBytes, ThreadOffset, ThreadBytes: NativeUInt;
  ProcessEntry: PSystemProcessInformationFull;
  ThreadEntry: PSystemThreadInformation;
  Info: TNativeProcessSnapshotInfo;
  Thread: TNativeThreadInfo;
  N, I, TotalSize: NativeUInt;
  ProcessCount, ThreadCount, NewCapacity: Integer;
begin
  if SizeOf(Pointer) <> 8 then raise Exception.Create('Detailed snapshot ABI currently requires Win64');
  if (SizeOf(TSystemProcessInformationFull) <> 256) or (SizeOf(TSystemThreadInformation) <> 80) then
    raise Exception.Create('Unexpected Windows process/thread ABI layout');
  Result := Default(TNativeSystemSnapshot);
  Result.CapturedTickMs := ACapturedTickMs;
  TotalSize := NativeUInt(Length(ABuffer));
  if TotalSize < SizeOf(TSystemProcessInformationFull) then raise EArgumentException.Create('Truncated process snapshot');
  Base := NativeUInt(@ABuffer[0]);
  Offset := 0;
  ProcessCount := 0;
  ThreadCount := 0;
  repeat
    if (Offset > TotalSize) or (TotalSize - Offset < SizeOf(TSystemProcessInformationFull)) then
      raise EArgumentException.Create('Truncated process entry');
    ProcessEntry := PSystemProcessInformationFull(Base + Offset);
    EntryLength := ProcessEntry^.Header.NextEntryOffset;
    if EntryLength = 0 then EntryLength := TotalSize - Offset;
    if (EntryLength < SizeOf(TSystemProcessInformationFull)) or (EntryLength > TotalSize - Offset) then
      raise EArgumentException.Create('Invalid process entry length');
    N := ProcessEntry^.Header.NumberOfThreads;
    if N > (EntryLength - SizeOf(TSystemProcessInformationFull)) div SizeOf(TSystemThreadInformation) then
      raise EArgumentException.Create('Thread list exceeds process entry');
    Info := Default(TNativeProcessSnapshotInfo);
    Info.ProcessInfo.ProcessId := ProcessEntry^.Header.UniqueProcessId;
    Info.ProcessInfo.ParentProcessId := ProcessEntry^.Header.InheritedFromUniqueProcessId;
    Info.ProcessInfo.CreateTime := ProcessEntry^.Header.CreateTime;
    Info.ProcessInfo.ThreadCount := ProcessEntry^.Header.NumberOfThreads;
    Info.ProcessInfo.HandleCount := ProcessEntry^.Header.HandleCount;
    Info.ProcessInfo.SessionId := ProcessEntry^.Header.SessionId;
    Info.KernelTime := ProcessEntry^.Header.KernelTime;
    Info.UserTime := ProcessEntry^.Header.UserTime;
    Info.CycleTime := ProcessEntry^.Header.CycleTime;
    Info.WorkingSetBytes := ProcessEntry^.WorkingSetSize;
    Info.PrivateBytes := ProcessEntry^.PrivatePageCount;
    Info.PagefileBytes := ProcessEntry^.PagefileUsage;
    Info.HardFaultCount := ProcessEntry^.Header.HardFaultCount;
    if ProcessEntry^.ReadOperationCount > 0 then Info.ReadOperations := UInt64(ProcessEntry^.ReadOperationCount);
    if ProcessEntry^.WriteOperationCount > 0 then Info.WriteOperations := UInt64(ProcessEntry^.WriteOperationCount);
    if ProcessEntry^.ReadTransferCount > 0 then Info.ReadBytes := UInt64(ProcessEntry^.ReadTransferCount);
    if ProcessEntry^.WriteTransferCount > 0 then Info.WriteBytes := UInt64(ProcessEntry^.WriteTransferCount);
    NameBytes := ProcessEntry^.Header.ImageName.Length;
    NameAddr := NativeUInt(ProcessEntry^.Header.ImageName.Buffer);
    if NameBytes > 0 then
    begin
      if ((NameBytes and 1) <> 0) or (NameBytes > TotalSize) or (NameAddr < Base) or
        (NameAddr - Base > TotalSize - NameBytes) then
        raise EArgumentException.Create('Invalid process image name');
      SetString(Info.ProcessInfo.ImageName, PWideChar(NameAddr), NameBytes div 2);
    end;
    if ProcessCount = Length(Result.Processes) then
    begin
      if ProcessCount = 0 then NewCapacity := 64 else NewCapacity := ProcessCount * 2;
      SetLength(Result.Processes, NewCapacity);
    end;
    Result.Processes[ProcessCount] := Info;
    Inc(ProcessCount);
    if N > 0 then
    begin
      NewCapacity := ThreadCount + Integer(N);
      if NewCapacity > Length(Result.Threads) then SetLength(Result.Threads, NewCapacity + 64);
    end;
    ThreadOffset := Offset + SizeOf(TSystemProcessInformationFull);
    if N > 0 then for I := 0 to N - 1 do
    begin
      ThreadBytes := ThreadOffset + I * SizeOf(TSystemThreadInformation);
      ThreadEntry := PSystemThreadInformation(Base + ThreadBytes);
      Thread := Default(TNativeThreadInfo);
      Thread.Identity.ProcessId := Info.ProcessInfo.ProcessId;
      Thread.Identity.CreateTime := Info.ProcessInfo.CreateTime;
      Thread.ThreadId := ThreadEntry^.ThreadId;
      Thread.CreateTime := ThreadEntry^.CreateTime;
      Thread.StartAddress := NativeUInt(ThreadEntry^.StartAddress);
      Thread.KernelTime := ThreadEntry^.KernelTime;
      Thread.UserTime := ThreadEntry^.UserTime;
      Thread.WaitTimeMs := ThreadEntry^.WaitTime;
      Thread.ContextSwitches := ThreadEntry^.ContextSwitches;
      Thread.Priority := ThreadEntry^.Priority;
      Thread.BasePriority := ThreadEntry^.BasePriority;
      Thread.State := ThreadEntry^.ThreadState;
      Thread.WaitReason := ThreadEntry^.WaitReason;
      Result.Threads[ThreadCount] := Thread;
      Inc(ThreadCount);
    end;
    if ProcessEntry^.Header.NextEntryOffset = 0 then Break;
    Inc(Offset, ProcessEntry^.Header.NextEntryOffset);
  until False;
  SetLength(Result.Processes, ProcessCount);
  SetLength(Result.Threads, ThreadCount);
end;

end.
