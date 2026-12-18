// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program ProcessHistoryTests;

{$APPTYPE CONSOLE}

uses
  NativeProcesses.NtApi.Buffer in '..\NativeProcesses\src\NativeProcesses.NtApi.Buffer.pas',
  NativeProcesses.NtApi.Provider in '..\NativeProcesses\src\NativeProcesses.NtApi.Provider.pas',
  NativeProcesses.NtApi.Types in '..\NativeProcesses\src\NativeProcesses.NtApi.Types.pas',
  System.SysUtils, NativeProcesses.Processes in '..\NativeProcesses\src\NativeProcesses.Processes.pas', NativeProcesses.Monitoring.History in '..\NativeProcesses\src\NativeProcesses.Monitoring.History.pas';

procedure AssertTrue(AOk: Boolean; const ALabel: string);
begin
  if not AOk then raise Exception.Create(ALabel);
end;

function Identity(APid: NativeUInt; ACreateTime: Int64): TNativeProcessIdentity;
begin
  Result := Default(TNativeProcessIdentity);
  Result.ProcessId := APid;
  Result.CreateTime := ACreateTime;
end;

procedure CheckHistory;
var
  History: TNativeProcessHistory;
  A, B, C: TNativeProcessIdentity;
  Activity: TNativeProcessActivity;
  Items: TArray<TNativeProcessActivity>;
  Stats: TNativeProcessHistoryStats;
begin
  History := TNativeProcessHistory.Create(2, 2);
  try
    A := Identity(4000, 10);
    B := Identity(4000, 20);
    C := Identity(5000, 30);
    Activity := Default(TNativeProcessActivity);
    Activity.Kind := TNativeProcessActivityKind.ImageLoad;
    Activity.Description := 'first';
    AssertTrue(History.Append(A, Activity), 'First event was not accepted');
    Activity.Description := 'second';
    AssertTrue(History.Append(A, Activity), 'Second event was not accepted');
    Activity.Description := 'third';
    AssertTrue(History.Append(A, Activity), 'Third event was not accepted');
    Items := History.Events(A);
    AssertTrue((Length(Items) = 2) and (Items[0].Description = 'second') and (Items[1].Description = 'third'), 'Ring buffer order/capacity');
    AssertTrue(History.Append(B, Activity), 'Second process generation not accepted');
    AssertTrue(not History.Append(C, Activity), 'Maximum identities was not respected');
    Items := History.Events(B);
    AssertTrue((Length(Items) = 1) and (Items[0].Description = 'third'), 'PID generations were mixed');
    History.Remove(A);
    AssertTrue(Length(History.Events(A)) = 0, 'Removed generation still has events');
    AssertTrue(Length(History.Events(B)) = 1, 'Removing old generation removed new one');
    AssertTrue(History.Append(C, Activity), 'Vacated identity slot was not reused');
    Stats := History.Stats;
    AssertTrue((Stats.Identities = 2) and (Stats.Accepted = 5) and (Stats.Dropped = 1), 'Stats mismatch');
  finally
    History.Free;
  end;
end;

begin
  try
    CheckHistory;
    Writeln('PASS: bounded history, immutable generations, ring order, max identities, eviction');
  except
    on E: Exception do
    begin
      Writeln(ErrOutput, 'FAIL: ', E.Message);
      ExitCode := 1;
    end;
  end;
end.
