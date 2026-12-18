// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program ProcessStateTests;

{$APPTYPE CONSOLE}

uses
  NativeProcesses.NtApi.Buffer in '..\NativeProcesses\src\NativeProcesses.NtApi.Buffer.pas',
  NativeProcesses.NtApi.Provider in '..\NativeProcesses\src\NativeProcesses.NtApi.Provider.pas',
  NativeProcesses.NtApi.Types in '..\NativeProcesses\src\NativeProcesses.NtApi.Types.pas',
  System.SysUtils, NativeProcesses.Processes in '..\NativeProcesses\src\NativeProcesses.Processes.pas', NativeProcesses.Monitoring.State in '..\NativeProcesses\src\NativeProcesses.Monitoring.State.pas';

procedure AssertTrue(AOk: Boolean; const ALabel: string);
begin
  if not AOk then raise Exception.Create(ALabel);
end;

function MakeProcess(APid: NativeUInt; ACreateTime: Int64; const AName: string): TNativeProcessInfo;
begin
  Result := Default(TNativeProcessInfo);
  Result.ProcessId := APid;
  Result.CreateTime := ACreateTime;
  Result.ImageName := AName;
end;

procedure CheckState;
var
  Registry: TNativeProcessRegistry;
  Change: TNativeProcessChange;
  Info: TNativeProcessInfo;
  Changes: TArray<TNativeProcessChange>;
  Threw: Boolean;
  Barrier: UInt64;
begin
  Registry := TNativeProcessRegistry.Create;
  try
    Changes := Registry.Reconcile([MakeProcess(0, 1, 'Idle'), MakeProcess(2000, 10, 'old.exe')]);
    AssertTrue((Length(Changes) = 2) and (Registry.Count = 2), 'Initial snapshot');
    AssertTrue(Registry.ApplyStart(MakeProcess(3000, 20, 'new.exe'), Change), 'ETW start missing');
    AssertTrue(Change.Kind = TNativeProcessChangeKind.Started, 'ETW start classified incorrectly');
    AssertTrue(Registry.ApplyStart(MakeProcess(2000, 30, 'replacement.exe'), Change), 'PID reuse not detected');
    AssertTrue((Change.Kind = TNativeProcessChangeKind.Replaced) and (Change.Previous.CreateTime = 10), 'Incorrect replacement');
    AssertTrue(not Registry.ApplyStop(2000, 10, Change), 'Stale ETW stop removed new process');
    AssertTrue(not Registry.ApplyStop(2000, 0, Change), 'Unknown-generation ETW stop removed process');
    AssertTrue(Registry.TryGet(2000, Info) and (Info.CreateTime = 30), 'Generation overwritten');
    AssertTrue(Registry.ApplyStop(2000, 30, Change), 'Matching stop failed');
    AssertTrue(not Registry.ApplyStop(2000, 30, Change), 'Duplicate stop produced change');
    AssertTrue(Registry.ApplyStart(MakeProcess(4000, 0, 'provisional'), Change), 'Provisional event not accepted');
    Changes := Registry.Reconcile([MakeProcess(0, 1, 'Idle'), MakeProcess(3000, 20, 'new.exe'), MakeProcess(4000, 40, 'confirmed')]);
    AssertTrue(Registry.TryGet(4000, Info) and (Info.CreateTime = 40), 'Provisional generation was not confirmed');
    AssertTrue(not Registry.ApplyStart(MakeProcess(4000, 0, 'late.exe'), Change), 'Unversioned event overwrote confirmed generation');
    AssertTrue(Registry.TryGet(4000, Info) and (Info.ImageName = 'confirmed'), 'Image replaced by stale event');
    Threw := False;
    try
      Registry.Reconcile([MakeProcess(7, 70, 'a'), MakeProcess(7, 80, 'b')]);
    except
      on EArgumentException do Threw := True;
    end;
    AssertTrue(Threw and (Registry.Count = 3), 'Duplicate snapshot was not rejected atomically');
    Barrier := Registry.BeginSnapshot;
    AssertTrue(Registry.ApplyStart(MakeProcess(5000, 50, 'late.exe'), Change), 'Late start missing');
    Changes := Registry.ReconcileAt([MakeProcess(0, 1, 'Idle'), MakeProcess(3000, 20, 'new.exe'), MakeProcess(4000, 40, 'confirmed')], Barrier);
    AssertTrue(Registry.TryGet(5000, Info) and (Info.CreateTime = 50), 'Stale snapshot deleted late ETW start');
    Barrier := Registry.BeginSnapshot;
    AssertTrue(Registry.ApplyStart(MakeProcess(5000, 60, 'reused.exe'), Change), 'Late replacement missing');
    Changes := Registry.ReconcileAt([MakeProcess(0, 1, 'Idle'), MakeProcess(3000, 20, 'new.exe'), MakeProcess(4000, 40, 'confirmed'), MakeProcess(5000, 50, 'stale.exe')], Barrier);
    AssertTrue(Registry.TryGet(5000, Info) and (Info.CreateTime = 60), 'Stale snapshot reverted PID reuse');
    Barrier := Registry.BeginSnapshot;
    AssertTrue(Registry.ApplyStop(5000, 60, Change), 'Late stop missing');
    Changes := Registry.ReconcileAt([MakeProcess(0, 1, 'Idle'), MakeProcess(3000, 20, 'new.exe'), MakeProcess(4000, 40, 'confirmed'), MakeProcess(5000, 60, 'stale.exe')], Barrier);
    AssertTrue(not Registry.TryGet(5000, Info), 'Stale snapshot resurrected stopped process');
    Barrier := Registry.BeginSnapshot;
    AssertTrue(not Registry.ApplyStop(6000, 60, Change), 'Unknown stop should not generate a change');
    Changes := Registry.ReconcileAt([MakeProcess(0, 1, 'Idle'), MakeProcess(3000, 20, 'new.exe'), MakeProcess(4000, 40, 'confirmed'), MakeProcess(6000, 60, 'stale.exe')], Barrier);
    AssertTrue(not Registry.TryGet(6000, Info), 'Unobserved ETW stop resurrected by snapshot');
    Changes := Registry.Reconcile([]);
    AssertTrue((Length(Changes) = 3) and (Registry.Count = 0), 'Reconciliation did not remove exited processes');
  finally
    Registry.Free;
  end;
end;

begin
  try
    CheckState;
    Writeln('PASS: initial snapshot, PID 0, PID reuse, stale stop, provisional identities, reconciliation');
  except
    on E: Exception do
    begin
      Writeln(ErrOutput, 'FAIL: ', E.Message);
      ExitCode := 1;
    end;
  end;
end.
