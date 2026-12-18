// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program ThreadRegistryTests;

{$APPTYPE CONSOLE}

uses
  NativeProcesses.NtApi.Buffer in '..\NativeProcesses\src\NativeProcesses.NtApi.Buffer.pas',
  NativeProcesses.NtApi.Provider in '..\NativeProcesses\src\NativeProcesses.NtApi.Provider.pas',
  NativeProcesses.NtApi.Types in '..\NativeProcesses\src\NativeProcesses.NtApi.Types.pas',
  System.SysUtils, NativeProcesses.Processes in '..\NativeProcesses\src\NativeProcesses.Processes.pas', NativeProcesses.Snapshots in '..\NativeProcesses\src\NativeProcesses.Snapshots.pas',
  NativeProcesses.Monitoring.Threads in '..\NativeProcesses\src\NativeProcesses.Monitoring.Threads.pas', NativeProcesses.Monitoring.Observations in '..\NativeProcesses\src\NativeProcesses.Monitoring.Observations.pas';

procedure Require(AValue: Boolean; const AMessage: string);
begin
  if not AValue then raise Exception.Create(AMessage);
end;

function ThreadInfo(APid: NativeUInt; AProcessCreated: Int64; ATid: NativeUInt; AThreadCreated: Int64; AState: Cardinal = 0): TNativeThreadInfo;
begin
  Result := Default(TNativeThreadInfo);
  Result.Identity.ProcessId := APid;
  Result.Identity.CreateTime := AProcessCreated;
  Result.ThreadId := ATid;
  Result.CreateTime := AThreadCreated;
  Result.State := AState;
end;

function Hint(APid: NativeUInt; AProcessCreated: Int64; ATid: Cardinal; AKind: TNativeObservationKind): TNativeProcessObservation;
begin
  Result := Default(TNativeProcessObservation);
  Result.Identity.ProcessId := APid;
  Result.Identity.CreateTime := AProcessCreated;
  Result.ThreadId := ATid;
  Result.Kind := AKind;
end;

procedure CheckOwnerIndex;
var
  Registry: TNativeThreadRegistry;
  Items: TArray<TNativeThreadInfo>;
  Info: TNativeThreadInfo;
  Identity: TNativeProcessIdentity;
  I: Integer;
begin
  Registry := TNativeThreadRegistry.Create;
  try
    SetLength(Items, 2048);
    for I := 0 to High(Items) do Items[I] := ThreadInfo(42, 100, I + 1, I + 1000);
    Registry.Reconcile(Items);
    for I := 0 to 99999 do
      Require(Registry.TryFindByThreadId((I mod Length(Items)) + 1, Info) and
        (Info.Identity.ProcessId = 42) and (Info.Identity.CreateTime = 100), 'Repeated indexed owner lookup');
    Items[0].CreateTime := 5000;
    Registry.Reconcile(Items);
    Require(Registry.TryFindByThreadId(1, Info) and (Info.CreateTime = 5000), 'Index retained old thread generation');
    SetLength(Items, 2);
    Items[0] := ThreadInfo(42, 100, 1, 5000);
    Items[1] := ThreadInfo(43, 200, 1, 6000);
    Registry.Reconcile(Items);
    Require(not Registry.TryFindByThreadId(1, Info) and (Info.ThreadId = 0), 'Ambiguous indexed owner exposed');
    Identity.ProcessId := 42;
    Identity.CreateTime := 100;
    Registry.RetireProcess(Identity);
    Require(Registry.TryFindByThreadId(1, Info) and (Info.Identity.ProcessId = 43), 'Index did not recover after retirement');
    Registry.Reconcile([]);
    Require(not Registry.TryFindByThreadId(1, Info) and (Info.ThreadId = 0), 'Empty snapshot retained indexed owner');
    Registry.Reconcile([ThreadInfo(44, 300, 1, 7000)]);
    Require(Registry.TryFindByThreadId(1, Info) and (Info.Identity.CreateTime = 300), 'Index retained reused TID owner');
    try
      Registry.Reconcile([ThreadInfo(44, 300, 1, 7000), ThreadInfo(44, 300, 1, 7000)]);
      raise Exception.Create('Duplicate indexed snapshot accepted');
    except
      on E: EArgumentException do ;
    end;
    Require(Registry.TryFindByThreadId(1, Info) and (Info.CreateTime = 7000), 'Rejected snapshot damaged owner index');
  finally Registry.Free; end;
end;

procedure Check;
var
  Registry: TNativeThreadRegistry;
  Changes: TArray<TNativeThreadChange>;
  Info: TNativeThreadInfo;
  ProcessIdentity: TNativeProcessIdentity;
  Barrier: UInt64;
begin
  Registry := TNativeThreadRegistry.Create(1);
  try
    Changes := Registry.Reconcile([ThreadInfo(42, 100, 77, 1001)]);
    Require((Length(Changes) = 1) and (Changes[0].Kind = TNativeThreadChangeKind.Discovered), 'Initial discovery');
    Require(Registry.TryFindByThreadId(77, Info) and (Info.Identity.ProcessId = 42), 'Thread owner lookup');
    Require(not Registry.TryFindByThreadId(0, Info), 'Zero thread owner accepted');
    Changes := Registry.Reconcile([ThreadInfo(42, 100, 77, 1001)]);
    Require(Length(Changes) = 0, 'Unchanged thread changed');
    Changes := Registry.Reconcile([ThreadInfo(42, 100, 77, 2002)]);
    Require((Length(Changes) = 1) and (Changes[0].Kind = TNativeThreadChangeKind.Replaced) and
      (Changes[0].Previous.CreateTime = 1001), 'Thread-ID reuse not detected');
    Barrier := Registry.BeginSnapshot;
    Require(Registry.NoteObservation(Hint(42, 100, 77, TNativeObservationKind.ThreadStop)), 'Hint rejected');
    Changes := Registry.ReconcileAt([ThreadInfo(42, 100, 77, 2002, 3)], Barrier);
    Require(Length(Changes) = 0, 'Concurrent ETW hint lost against old snapshot');
    ProcessIdentity.ProcessId := 42;
    ProcessIdentity.CreateTime := 100;
    Require(Registry.TryGet(ProcessIdentity, 77, Info) and (Info.State = 0), 'Old snapshot overwrote new hint');
    Require(Registry.Stats.RequiresReconcile, 'Pending hint not visible');
    Changes := Registry.Reconcile([ThreadInfo(42, 100, 77, 2002, 3)]);
    Require((Length(Changes) = 1) and (Changes[0].Kind = TNativeThreadChangeKind.Updated), 'New snapshot failed to confirm state');
    Require(not Registry.Stats.RequiresReconcile, 'Pending hint not cleared');
    Require(Registry.NoteObservation(Hint(42, 100, 88, TNativeObservationKind.ThreadStart)), 'First pending hint rejected');
    Require(not Registry.NoteObservation(Hint(42, 100, 89, TNativeObservationKind.ThreadStart)), 'Pending hint capacity not enforced');
    Require(Registry.Stats.DroppedHints = 1, 'Dropped hint counter');
    Changes := Registry.Reconcile([ThreadInfo(42, 100, 77, 2002, 3), ThreadInfo(42, 100, 88, 3003)]);
    Require((Length(Changes) = 1) and (Changes[0].Current.ThreadId = 88), 'Missing new thread from snapshot');
    Registry.RetireProcess(ProcessIdentity);
    Require(Length(Registry.Snapshot) = 0, 'Retired process retained thread');
    Changes := Registry.Reconcile([ThreadInfo(42, 200, 77, 4004)]);
    Require((Length(Changes) = 1) and (Changes[0].Kind = TNativeThreadChangeKind.Discovered), 'Process generation mixed');
    ProcessIdentity.CreateTime := 100;
    Require(not Registry.TryGet(ProcessIdentity, 77, Info), 'Old generation still accessible');
    ProcessIdentity.CreateTime := 200;
    Require(Registry.TryGet(ProcessIdentity, 77, Info) and (Info.CreateTime = 4004), 'New generation inaccessible');
    try
      Registry.Reconcile([ThreadInfo(42, 200, 77, 4004), ThreadInfo(42, 200, 77, 4004)]);
      raise Exception.Create('Duplicate snapshot accepted');
    except
      on E: EArgumentException do ;
    end;
    Registry.Reconcile([ThreadInfo(42, 200, 77, 4004), ThreadInfo(43, 300, 77, 5005)]);
    Require(not Registry.TryFindByThreadId(77, Info), 'Ambiguous thread owner accepted');
    Require(Info.Identity.ProcessId = 0, 'Ambiguous lookup exposed a partial owner');
  finally
    Registry.Free;
  end;
end;

begin
  try
    Check;
    CheckOwnerIndex;
    Writeln('PASS: thread generations, barriers, retirement, indexed owners and 100k lookups');
  except
    on E: Exception do begin Writeln(ErrOutput, 'FAIL: ', E.Message); ExitCode := 1; end;
  end;
end.
