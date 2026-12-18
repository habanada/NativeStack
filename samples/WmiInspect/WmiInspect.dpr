// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program WmiInspect;

{$APPTYPE CONSOLE}

uses
  Winapi.Windows, Winapi.ActiveX, Winapi.Wbem, System.SysUtils, NativeProcesses.Monitoring.Wmi,
  NativeProcesses.Snapshots, NativeProcesses.NtApi.Ntdll, NativeProcesses.Monitoring.Coordinator;

function ActiveProcessorCount(AGroup: Word): Cardinal; stdcall;
  external 'kernel32.dll' name 'GetActiveProcessorCount';

procedure Run;
var
  Source: TNativeWmiProcessSource;
  Processes: TArray<TNativeWmiProcessInfo>;
  Event: TNativeWmiProcessEvent;
  Status: HRESULT;
  I, Seconds: Integer;
  Deadline: UInt64;
  Coordinator: TNativeProcessCoordinator;
  Batch: TNativeMonitorBatch;
begin
  Seconds := 0;
  if ParamCount > 0 then
  begin
    if (ParamCount <> 2) or not SameText(ParamStr(1), '--watch') then
      raise EArgumentException.Create('Usage: WmiInspect [--watch 1..60]');
    Seconds := StrToInt(ParamStr(2));
    if (Seconds < 1) or (Seconds > 60) then raise EArgumentException.Create('Watch duration must be 1..60 seconds');
  end;
  Source := TNativeWmiProcessSource.Create;
  try
    if not Source.TryCapture(Processes, Status) then
      raise Exception.CreateFmt('WMI query failed: HRESULT %.8x', [Cardinal(Status)]);
    Writeln('WMI processes: ', Length(Processes));
    for I := 0 to Length(Processes) - 1 do
    begin
      if I >= 20 then Break;
      Writeln('PID=', Processes[I].ProcessId, ' parent=', Processes[I].ParentProcessId,
        ' name=', Processes[I].Name, ' pathAvailable=', Processes[I].ExecutablePath.Available);
    end;
    if Seconds = 0 then Exit;
    Coordinator := TNativeProcessCoordinator.Create(
      TNativeProcessSnapshotSource.Create(TNtdllSystemInformation.Create), ActiveProcessorCount($FFFF));
    try
      Status := Source.StartEvents;
      if Failed(Status) then raise Exception.CreateFmt('WMI subscription failed: HRESULT %.8x', [Cardinal(Status)]);
      try
        Batch := Coordinator.Reconcile;
        Writeln('READY WMI events PID=', GetCurrentProcessId);
        Flush(Output);
        Deadline := GetTickCount64 + UInt64(Seconds) * 1000;
        while GetTickCount64 < Deadline do
        begin
          if Source.NextEvent(250, Event, Status) then
          begin
            // A WMI event is a reconciliation hint, never a PID-only registry deletion.
            Batch := Coordinator.Reconcile;
            Writeln('kind=', Ord(Event.Kind), ' PID=', Event.ProcessId,
              ' name=', Event.ProcessName, ' snapshotChanges=', Length(Batch.Changes));
          end
          else if (Status <> WBEM_S_TIMEDOUT) and (Status <> S_FALSE) then
            raise Exception.CreateFmt('WMI event read failed: HRESULT %.8x', [Cardinal(Status)]);
        end;
      finally Source.StopEvents; end;
    finally Coordinator.Free; end;
  finally Source.Free; end;
end;

begin
  try Run;
  except
    on E: Exception do begin Writeln(ErrOutput, E.ClassName, ': ', E.Message); ExitCode := 1; end;
  end;
end.
