// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program ProcessList;

{$APPTYPE CONSOLE}

uses
  NativeProcesses.NtApi.Buffer in '..\..\NativeProcesses\src\NativeProcesses.NtApi.Buffer.pas',
  NativeProcesses.NtApi.Types in '..\..\NativeProcesses\src\NativeProcesses.NtApi.Types.pas',
  System.SysUtils,
  NativeProcesses.NtApi.Provider in '..\..\NativeProcesses\src\NativeProcesses.NtApi.Provider.pas',
  NativeProcesses.NtApi.Ntdll in '..\..\NativeProcesses\src\NativeProcesses.NtApi.Ntdll.pas',
  NativeProcesses.Processes in '..\..\NativeProcesses\src\NativeProcesses.Processes.pas';

var
  Backend: INtSystemInformation;
  Enumerator: TNativeProcessEnumerator;
  Processes: TArray<TNativeProcessInfo>;
  ProcessInfo: TNativeProcessInfo;
begin
  try
    Backend := TNtdllSystemInformation.Create;
    Enumerator := TNativeProcessEnumerator.Create(Backend);
    try
      Processes := Enumerator.Enumerate;
      Writeln('Backend: ', Backend.BackendName, ', processes: ', Length(Processes));
      for ProcessInfo in Processes do
        Writeln(ProcessInfo.ProcessId, ' ', ProcessInfo.ParentProcessId, ' ', ProcessInfo.ImageName);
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
