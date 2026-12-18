// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program LiveMonitoring;

{$APPTYPE CONSOLE}

uses
  NativeProcesses.Monitoring.Etw in '..\..\NativeProcesses\src\NativeProcesses.Monitoring.Etw.pas',
  NativeProcesses.Monitoring.EtwActivity in '..\..\NativeProcesses\src\NativeProcesses.Monitoring.EtwActivity.pas',
  NativeProcesses.Monitoring.EtwIo in '..\..\NativeProcesses\src\NativeProcesses.Monitoring.EtwIo.pas',
  NativeProcesses.Monitoring.Health in '..\..\NativeProcesses\src\NativeProcesses.Monitoring.Health.pas',
  NativeProcesses.Monitoring.Images in '..\..\NativeProcesses\src\NativeProcesses.Monitoring.Images.pas',
  NativeProcesses.Monitoring.Io in '..\..\NativeProcesses\src\NativeProcesses.Monitoring.Io.pas',
  NativeProcesses.Monitoring.Metrics in '..\..\NativeProcesses\src\NativeProcesses.Monitoring.Metrics.pas',
  NativeProcesses.Monitoring.State in '..\..\NativeProcesses\src\NativeProcesses.Monitoring.State.pas',
  NativeProcesses.Monitoring.Subscriptions in '..\..\NativeProcesses\src\NativeProcesses.Monitoring.Subscriptions.pas',
  NativeProcesses.Monitoring.ThreadMetrics in '..\..\NativeProcesses\src\NativeProcesses.Monitoring.ThreadMetrics.pas',
  NativeProcesses.Monitoring.Threads in '..\..\NativeProcesses\src\NativeProcesses.Monitoring.Threads.pas',
  NativeProcesses.Monitoring.TraceHealth in '..\..\NativeProcesses\src\NativeProcesses.Monitoring.TraceHealth.pas',
  NativeProcesses.NtApi.Buffer in '..\..\NativeProcesses\src\NativeProcesses.NtApi.Buffer.pas',
  NativeProcesses.NtApi.Provider in '..\..\NativeProcesses\src\NativeProcesses.NtApi.Provider.pas',
  NativeProcesses.NtApi.Types in '..\..\NativeProcesses\src\NativeProcesses.NtApi.Types.pas',
  NativeProcesses.Processes in '..\..\NativeProcesses\src\NativeProcesses.Processes.pas',
  NativeTrace.ExtendedData in '..\..\NativeTrace\src\NativeTrace.ExtendedData.pas',
  NativeTrace.KernelActivity in '..\..\NativeTrace\src\NativeTrace.KernelActivity.pas',
  NativeTrace.KernelIo in '..\..\NativeTrace\src\NativeTrace.KernelIo.pas',
  NativeTrace.Properties in '..\..\NativeTrace\src\NativeTrace.Properties.pas',
  NativeTrace.Queue in '..\..\NativeTrace\src\NativeTrace.Queue.pas',
  NativeTrace.Records in '..\..\NativeTrace\src\NativeTrace.Records.pas',
  NativeTrace.RecordView in '..\..\NativeTrace\src\NativeTrace.RecordView.pas',
  NativeTrace.SchemaCache in '..\..\NativeTrace\src\NativeTrace.SchemaCache.pas',
  NativeTrace.Tdh in '..\..\NativeTrace\src\NativeTrace.Tdh.pas',
  NativeTrace.WinApi in '..\..\NativeTrace\src\NativeTrace.WinApi.pas',
  Winapi.Windows, System.SysUtils,
  NativeProcesses.NtApi.Ntdll in '..\..\NativeProcesses\src\NativeProcesses.NtApi.Ntdll.pas', NativeProcesses.Snapshots in '..\..\NativeProcesses\src\NativeProcesses.Snapshots.pas',
  NativeProcesses.Monitoring.Coordinator in '..\..\NativeProcesses\src\NativeProcesses.Monitoring.Coordinator.pas', NativeProcesses.Monitoring.Pipeline in '..\..\NativeProcesses\src\NativeProcesses.Monitoring.Pipeline.pas',
  NativeProcesses.Monitoring.Observations in '..\..\NativeProcesses\src\NativeProcesses.Monitoring.Observations.pas',
  NativeTrace.Events in '..\..\NativeTrace\src\NativeTrace.Events.pas', NativeTrace.Consumer in '..\..\NativeTrace\src\NativeTrace.Consumer.pas', NativeTrace.Session in '..\..\NativeTrace\src\NativeTrace.Session.pas', NativeTrace.KernelProcess in '..\..\NativeTrace\src\NativeTrace.KernelProcess.pas',
  NativeTrace.Runtime in '..\..\NativeTrace\src\NativeTrace.Runtime.pas';

function NativeActiveProcessorCount(AGroup: Word): Cardinal; stdcall; external 'kernel32.dll' name 'GetActiveProcessorCount';

var
  ProcessorCount: Cardinal;
  Runtime: TNativeTraceRuntime;
  Coordinator: TNativeProcessCoordinator;
  Pipeline: TNativeProcessTracePipeline;
  Batch: TNativeMonitorBatch;
  Activities: TArray<TNativeProcessObservation>;
  Diagnostics: TNativePipelineDiagnostics;
  I, J, Cycles: Integer;
  ShowHealth: Boolean;
  RecoveryState: TNativeTraceRuntimeTick;
begin
  try
    ProcessorCount := NativeActiveProcessorCount($FFFF);
    if ProcessorCount = 0 then raise Exception.Create('Unable to query logical processor count');
    Coordinator := TNativeProcessCoordinator.Create(TNativeProcessSnapshotSource.Create(TNtdllSystemInformation.Create), ProcessorCount);
    try
      Pipeline := TNativeProcessTracePipeline.Create(Coordinator);
      try
        Cycles := 5;
        ShowHealth := False;
        I := 1;
        while I <= ParamCount do
        begin
          if SameText(ParamStr(I), '--health') and not ShowHealth then ShowHealth := True
          else if SameText(ParamStr(I), '--cycles') and (I < ParamCount) then
          begin
            Inc(I);
            if not TryStrToInt(ParamStr(I), Cycles) or (Cycles < 1) or (Cycles > 86400) then
              raise EArgumentException.Create('Usage: LiveMonitoring [--cycles 1..86400] [--health]');
          end
          else raise EArgumentException.Create('Usage: LiveMonitoring [--cycles 1..86400] [--health]');
          Inc(I);
        end;
        Runtime := TNativeTraceRuntime.Create(TNativeEtwRuntimeBackend.Create(
          'NativeStackLive_' + IntToStr(GetCurrentProcessId), NativeTraceKernelProcessGuid,
          procedure(const AEvent: TNativeTraceEvent)
          begin
            Pipeline.Consume(AEvent);
          end, $10 or $20 or $40));
        try
          Runtime.Start;
          try
            Batch := Coordinator.Reconcile;
            Writeln('Initial processes: ', Length(Batch.Metrics));
            for I := 1 to Cycles do
            begin
              Sleep(1000);
              RecoveryState := Runtime.Tick;
              if RecoveryState = rtFailed then
                raise Exception.Create('ETW recovery failed: ' + Runtime.LastError);
              if RecoveryState = rtRecovered then
                Writeln('ETW recovered: generation=', Runtime.Session.StartGeneration, ' restarts=', Runtime.RestartCount);
              if RecoveryState = rtWaiting then
              begin
                Batch := Coordinator.Reconcile;
                Writeln('Cycle ', I, ' ETW recovery pending: ', Runtime.LastError);
                Continue;
              end;
              try
                Batch := Pipeline.Poll(Runtime.Consumer, Runtime.Session);
              except
                on E: ENativeTraceSession do
                begin
                  Writeln('ETW session query failed, recovery pending: ', E.Message);
                  Coordinator.Reconcile;
                  Continue;
                end;
              end;
              Activities := Pipeline.DrainObservations;
              Writeln('Cycle ', I, ' processes=', Length(Batch.Metrics), ' threads=', Length(Batch.Threads), ' changes=', Length(Batch.Changes), ' thread_changes=', Length(Batch.ThreadChanges), ' thread_metrics=', Length(Batch.ThreadMetrics), ' activity=', Length(Activities), ' pending=', Pipeline.ObservationStats.Pending);
              if ShowHealth then
              begin
                Diagnostics := Pipeline.Diagnostics(Runtime.Consumer, Runtime.Session);
                Writeln('  Health session=', Diagnostics.Trace.SessionGeneration, ' consumer=', Diagnostics.Trace.ConsumerGeneration,
                  ' etw_lost=', Diagnostics.Trace.EventsLost, ' etw_buffers_lost=', Diagnostics.Trace.RealTimeBuffersLost,
                  ' trace_queue_dropped=', Diagnostics.Trace.QueueDropped, ' observation_dropped=', Diagnostics.Observations.Dropped,
                  ' dispatch_queue_dropped=', Diagnostics.Subscriptions.QueueDropped,
                  ' subscriber_queue_dropped=', Diagnostics.Subscriptions.SubscriberQueueDropped,
                  ' tdh_schema_failures=', Diagnostics.SchemaFailures, ' tdh_property_failures=', Diagnostics.PropertyFailures,
                  ' tdh_decodes=', Diagnostics.DecodeCalls, ' schema_cache_hits=', Diagnostics.SchemaCache.Hits,
                  ' schema_cache_misses=', Diagnostics.SchemaCache.Misses, ' schema_cache_evictions=', Diagnostics.SchemaCache.Evictions);
              end;
              for J := 0 to High(Activities) do
                Writeln('  PID=', Activities[J].Identity.ProcessId, ' type=', Ord(Activities[J].Kind),
                  ' tid=', Activities[J].ThreadId, ' addr=0x', IntToHex(Activities[J].Address, 16), ' ', Activities[J].Description);
            end;
          finally
            Runtime.Stop;
          end;
        finally
          Runtime.Free;
        end;
      finally
        Pipeline.Free;
      end;
    finally
      Coordinator.Free;
    end;
  except
    on E: Exception do begin Writeln(ErrOutput, 'ERROR: ', E.Message); ExitCode := 1; end;
  end;
end.
