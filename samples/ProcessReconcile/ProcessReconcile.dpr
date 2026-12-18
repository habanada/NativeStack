// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program ProcessReconcile;

{$APPTYPE CONSOLE}

uses
  NativeProcesses.NtApi.Buffer in '..\..\NativeProcesses\src\NativeProcesses.NtApi.Buffer.pas',
  NativeProcesses.NtApi.Provider in '..\..\NativeProcesses\src\NativeProcesses.NtApi.Provider.pas',
  NativeProcesses.NtApi.Types in '..\..\NativeProcesses\src\NativeProcesses.NtApi.Types.pas',
  Winapi.Windows, System.SysUtils, NativeProcesses.NtApi.Ntdll in '..\..\NativeProcesses\src\NativeProcesses.NtApi.Ntdll.pas', NativeProcesses.Processes in '..\..\NativeProcesses\src\NativeProcesses.Processes.pas',
  NativeProcesses.Monitoring.State in '..\..\NativeProcesses\src\NativeProcesses.Monitoring.State.pas';

var
  Enumerator: TNativeProcessEnumerator;
  Registry: TNativeProcessRegistry;
  Changes: TArray<TNativeProcessChange>;
  Change: TNativeProcessChange;
  Barrier: UInt64;
begin
  try
    Enumerator := TNativeProcessEnumerator.Create(TNtdllSystemInformation.Create);
    try
      Registry := TNativeProcessRegistry.Create;
      try
        Barrier := Registry.BeginSnapshot;
        Changes := Registry.ReconcileAt(Enumerator.Enumerate, Barrier);
        Writeln('Initial processes: ', Registry.Count, ' initial changes: ', Length(Changes));
        Sleep(1000);
        Barrier := Registry.BeginSnapshot;
        Changes := Registry.ReconcileAt(Enumerator.Enumerate, Barrier);
        for Change in Changes do
          Writeln(Ord(Change.Kind), ' PID ', Change.Current.ProcessId, ' previous PID ', Change.Previous.ProcessId);
      finally
        Registry.Free;
      end;
    finally
      Enumerator.Free;
    end;
  except
    on E: Exception do
    begin
      Writeln(ErrOutput, E.Message);
      ExitCode := 1;
    end;
  end;
end.
