// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program MonitoringDemo;

{$APPTYPE CONSOLE}

uses
  NativeProcesses.Monitoring.Health in '..\..\NativeProcesses\src\NativeProcesses.Monitoring.Health.pas',
  NativeProcesses.Monitoring.Images in '..\..\NativeProcesses\src\NativeProcesses.Monitoring.Images.pas',
  NativeProcesses.Monitoring.Io in '..\..\NativeProcesses\src\NativeProcesses.Monitoring.Io.pas',
  NativeProcesses.Monitoring.Observations in '..\..\NativeProcesses\src\NativeProcesses.Monitoring.Observations.pas',
  NativeProcesses.Monitoring.State in '..\..\NativeProcesses\src\NativeProcesses.Monitoring.State.pas',
  NativeProcesses.Monitoring.Threads in '..\..\NativeProcesses\src\NativeProcesses.Monitoring.Threads.pas',
  NativeProcesses.NtApi.Buffer in '..\..\NativeProcesses\src\NativeProcesses.NtApi.Buffer.pas',
  NativeProcesses.NtApi.Provider in '..\..\NativeProcesses\src\NativeProcesses.NtApi.Provider.pas',
  NativeProcesses.NtApi.Types in '..\..\NativeProcesses\src\NativeProcesses.NtApi.Types.pas',
  NativeProcesses.Processes in '..\..\NativeProcesses\src\NativeProcesses.Processes.pas',
  Winapi.Windows, System.SysUtils,
  NativeProcesses.NtApi.Ntdll in '..\..\NativeProcesses\src\NativeProcesses.NtApi.Ntdll.pas', NativeProcesses.Snapshots in '..\..\NativeProcesses\src\NativeProcesses.Snapshots.pas',
  NativeProcesses.Monitoring.Coordinator in '..\..\NativeProcesses\src\NativeProcesses.Monitoring.Coordinator.pas', NativeProcesses.Monitoring.Metrics in '..\..\NativeProcesses\src\NativeProcesses.Monitoring.Metrics.pas', NativeProcesses.Monitoring.ThreadMetrics in '..\..\NativeProcesses\src\NativeProcesses.Monitoring.ThreadMetrics.pas';

function NativeActiveProcessorCount(AGroup: Word): Cardinal; stdcall; external 'kernel32.dll' name 'GetActiveProcessorCount';

var
  ProcessorCount: Cardinal;
  Coordinator: TNativeProcessCoordinator;
  Batch: TNativeMonitorBatch;
  Metric: TNativeProcessMetric;
  ThreadMetric: TNativeThreadMetric;
  I, Printed: Integer;
begin
  try
    ProcessorCount := NativeActiveProcessorCount($FFFF);
    if ProcessorCount = 0 then raise Exception.Create('Unable to query logical processor count');
    Coordinator := TNativeProcessCoordinator.Create(TNativeProcessSnapshotSource.Create(TNtdllSystemInformation.Create), ProcessorCount);
    try
      for I := 1 to 3 do
      begin
        Batch := Coordinator.Reconcile;
        Writeln('Sample ', I, ': processes=', Length(Batch.Metrics), ' threads=', Length(Batch.Threads), ' thread_metrics=', Length(Batch.ThreadMetrics), ' changes=', Length(Batch.Changes));
        Printed := 0;
        for Metric in Batch.Metrics do
          if Metric.CpuValid and (Metric.CpuPercent > 0.1) and (Printed < 8) then
          begin
            Writeln(' PID=', Metric.Identity.ProcessId, ' CPU=', FormatFloat('0.00', Metric.CpuPercent), '% RAM=', Metric.WorkingSetBytes);
            Inc(Printed);
          end;
        Printed := 0;
        for ThreadMetric in Batch.ThreadMetrics do
          if ThreadMetric.CpuValid and (ThreadMetric.CpuPercent > 0.1) and (Printed < 5) then
          begin
            Writeln('  TID=', ThreadMetric.ThreadId, ' PID=', ThreadMetric.Identity.ProcessId,
              ' CPU=', FormatFloat('0.00', ThreadMetric.CpuPercent), '% switches/s=',
              FormatFloat('0.0', ThreadMetric.ContextSwitchesPerSecond));
            Inc(Printed);
          end;
        if I < 3 then Sleep(1000);
      end;
    finally
      Coordinator.Free;
    end;
  except
    on E: Exception do begin Writeln(ErrOutput, 'ERROR: ', E.Message); ExitCode := 1; end;
  end;
end.
