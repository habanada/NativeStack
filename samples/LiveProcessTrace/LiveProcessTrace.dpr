// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program LiveProcessTrace;

{$APPTYPE CONSOLE}

uses
  NativeProcesses.Monitoring.Coordinator in '..\..\NativeProcesses\src\NativeProcesses.Monitoring.Coordinator.pas',
  NativeProcesses.Monitoring.Health in '..\..\NativeProcesses\src\NativeProcesses.Monitoring.Health.pas',
  NativeProcesses.Monitoring.Images in '..\..\NativeProcesses\src\NativeProcesses.Monitoring.Images.pas',
  NativeProcesses.Monitoring.Io in '..\..\NativeProcesses\src\NativeProcesses.Monitoring.Io.pas',
  NativeProcesses.Monitoring.Metrics in '..\..\NativeProcesses\src\NativeProcesses.Monitoring.Metrics.pas',
  NativeProcesses.Monitoring.Observations in '..\..\NativeProcesses\src\NativeProcesses.Monitoring.Observations.pas',
  NativeProcesses.Monitoring.ThreadMetrics in '..\..\NativeProcesses\src\NativeProcesses.Monitoring.ThreadMetrics.pas',
  NativeProcesses.Monitoring.Threads in '..\..\NativeProcesses\src\NativeProcesses.Monitoring.Threads.pas',
  NativeProcesses.NtApi.Buffer in '..\..\NativeProcesses\src\NativeProcesses.NtApi.Buffer.pas',
  NativeProcesses.NtApi.Provider in '..\..\NativeProcesses\src\NativeProcesses.NtApi.Provider.pas',
  NativeProcesses.NtApi.Types in '..\..\NativeProcesses\src\NativeProcesses.NtApi.Types.pas',
  NativeProcesses.Snapshots in '..\..\NativeProcesses\src\NativeProcesses.Snapshots.pas',
  NativeTrace.Properties in '..\..\NativeTrace\src\NativeTrace.Properties.pas',
  NativeTrace.Queue in '..\..\NativeTrace\src\NativeTrace.Queue.pas',
  NativeTrace.Records in '..\..\NativeTrace\src\NativeTrace.Records.pas',
  NativeTrace.RecordView in '..\..\NativeTrace\src\NativeTrace.RecordView.pas',
  NativeTrace.SchemaCache in '..\..\NativeTrace\src\NativeTrace.SchemaCache.pas',
  NativeTrace.Tdh in '..\..\NativeTrace\src\NativeTrace.Tdh.pas',
  NativeTrace.WinApi in '..\..\NativeTrace\src\NativeTrace.WinApi.pas',
  Winapi.Windows, System.SysUtils, NativeProcesses.NtApi.Ntdll in '..\..\NativeProcesses\src\NativeProcesses.NtApi.Ntdll.pas',
  NativeProcesses.Processes in '..\..\NativeProcesses\src\NativeProcesses.Processes.pas', NativeProcesses.Monitoring.State in '..\..\NativeProcesses\src\NativeProcesses.Monitoring.State.pas', NativeProcesses.Monitoring.Etw in '..\..\NativeProcesses\src\NativeProcesses.Monitoring.Etw.pas',
  NativeTrace.Session in '..\..\NativeTrace\src\NativeTrace.Session.pas', NativeTrace.Consumer in '..\..\NativeTrace\src\NativeTrace.Consumer.pas', NativeTrace.Events in '..\..\NativeTrace\src\NativeTrace.Events.pas',
  NativeTrace.KernelProcess in '..\..\NativeTrace\src\NativeTrace.KernelProcess.pas', NativeTrace.SystemProviders in '..\..\NativeTrace\src\NativeTrace.SystemProviders.pas';

var
  Session: TNativeTraceSession;
  Consumer: TNativeTraceConsumer;
  Enumerator: TNativeProcessEnumerator;
  Registry: TNativeProcessRegistry;
  Adapter: TNativeProcessEtwAdapter;
  Stats: TNativeTraceConsumerStats;
  Barrier: UInt64;
  ProviderGuid: TGUID;
  Keywords: UInt64;
  SessionKind: TNativeTraceSessionKind;
  I: Integer;
begin
  try
    if SameText(ParamStr(1), '--system') then
    begin
      SessionKind := TNativeTraceSessionKind.SystemProvider;
      ProviderGuid := NativeTraceSystemProcessProviderGuid;
      Keywords := NativeTraceSystemProcessKwGeneral;
    end
    else
    begin
      SessionKind := TNativeTraceSessionKind.UserProvider;
      ProviderGuid := NativeTraceKernelProcessGuid;
      Keywords := $10;
    end;
    Enumerator := TNativeProcessEnumerator.Create(TNtdllSystemInformation.Create);
    try
      Registry := TNativeProcessRegistry.Create;
      try
        Adapter := TNativeProcessEtwAdapter.Create(Registry);
        try
          Session := TNativeTraceSession.Create('NativeStack_KernelProcesses_' + IntToStr(GetCurrentProcessId), SessionKind);
          try
            Session.Start;
            try
              Session.EnableProvider(ProviderGuid, Keywords);
              Consumer := TNativeTraceConsumer.Create(Session.SessionName, 8192);
              try
                Consumer.OnEvent := procedure(const AEvent: TNativeTraceEvent)
                  var
                    LChange: TNativeProcessChange;
                  begin
                    if Adapter.Consume(AEvent, LChange) then
                      Writeln(Ord(LChange.Kind), ' pid=', LChange.Current.ProcessId,
                        ' exited=', LChange.Previous.ProcessId, ' image=', LChange.Current.ImageName);
                  end;
                Consumer.Start;
                try
                  Barrier := Registry.BeginSnapshot;
                  Registry.ReconcileAt(Enumerator.Enumerate, Barrier);
                  Writeln('Monitoring ', Registry.Count, ' processes for 10 seconds');
                  for I := 1 to 20 do Sleep(500);
                finally
                  Consumer.Stop;
                end;
                Stats := Consumer.Snapshot;
                Writeln('Captured=', Stats.Queue.Accepted, ' Dropped=', Stats.Queue.Dropped,
                  ' Invalid=', Stats.InvalidEvents, ' HandlerFailures=', Stats.HandlerFailures,
                  ' ProcessTraceError=', Stats.ProcessTraceError);
              finally
                Consumer.Free;
              end;
            finally
              Session.Stop;
            end;
          finally
            Session.Free;
          end;
        finally
          Adapter.Free;
        end;
      finally
        Registry.Free;
      end;
    finally
      Enumerator.Free;
    end;
  except
    on E: Exception do
    begin
      Writeln(ErrOutput, E.ClassName, ': ', E.Message);
      ExitCode := 1;
    end;
  end;
end.
