// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program MemoryInspect;

{$APPTYPE CONSOLE}

uses
  NativeProcesses.NtApi.Types in '..\..\NativeProcesses\src\NativeProcesses.NtApi.Types.pas',
  Winapi.Windows, System.SysUtils, NativeProcesses.NtApi.Process in '..\..\NativeProcesses\src\NativeProcesses.NtApi.Process.pas',
  NativeProcesses.NtApi.NtdllProcess in '..\..\NativeProcesses\src\NativeProcesses.NtApi.NtdllProcess.pas', NativeProcesses.ProcessInspection in '..\..\NativeProcesses\src\NativeProcesses.ProcessInspection.pas',
  NativeProcesses.NtApi.Memory in '..\..\NativeProcesses\src\NativeProcesses.NtApi.Memory.pas', NativeProcesses.NtApi.NtdllMemory in '..\..\NativeProcesses\src\NativeProcesses.NtApi.NtdllMemory.pas', NativeProcesses.Memory in '..\..\NativeProcesses\src\NativeProcesses.Memory.pas';

var
  ProcessBackend: INtProcessQuery;
  MemoryBackend: INtMemoryQuery;
  Inspector: TNativeProcessInspector;
  Memory: TNativeMemoryInspector;
  ProcessHandle: TNativeProcessHandle;
  LocalValue: UInt64;
  Bytes: TBytes;
  Region: TNativeMemoryRegion;
begin
  try
    ProcessBackend := TNtdllProcessQuery.Create;
    MemoryBackend := TNtdllMemoryQuery.Create;
    Inspector := TNativeProcessInspector.Create(ProcessBackend);
    Memory := TNativeMemoryInspector.Create(MemoryBackend);
    try
      ProcessHandle := Inspector.Open(GetCurrentProcessId, PROCESS_QUERY_INFORMATION or PROCESS_VM_READ);
      try
        LocalValue := $12345678ABCDEF01;
        Region := Memory.QueryRegion(ProcessHandle.Handle, NativeUInt(@LocalValue));
        Bytes := Memory.ReadBytes(ProcessHandle.Handle, NativeUInt(@LocalValue), SizeOf(LocalValue));
        Writeln('Region base: ', Region.BaseAddress, ' size: ', Region.RegionSize);
        Writeln('Read bytes: ', Length(Bytes));
        if (Length(Bytes) <> SizeOf(LocalValue)) or (PUInt64(@Bytes[0])^ <> LocalValue) then
          raise Exception.Create('Unexpected memory data');
      finally
        ProcessHandle.Free;
      end;
    finally
      Memory.Free;
      Inspector.Free;
    end;
  except
    on E: Exception do
    begin
      Writeln(ErrOutput, E.ClassName, ': ', E.Message);
      ExitCode := 1;
    end;
  end;
end.
