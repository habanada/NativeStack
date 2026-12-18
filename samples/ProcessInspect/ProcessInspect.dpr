// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program ProcessInspect;

{$APPTYPE CONSOLE}

uses
  NativeProcesses.Processes, NativeProcesses.ProcessDetails,
  NativeProcesses.NtApi.Types in '..\..\NativeProcesses\src\NativeProcesses.NtApi.Types.pas',
  Winapi.Windows, System.SysUtils, NativeProcesses.NtApi.Process in '..\..\NativeProcesses\src\NativeProcesses.NtApi.Process.pas',
  NativeProcesses.NtApi.NtdllProcess in '..\..\NativeProcesses\src\NativeProcesses.NtApi.NtdllProcess.pas', NativeProcesses.ProcessInspection in '..\..\NativeProcesses\src\NativeProcesses.ProcessInspection.pas';

var
  Backend: INtProcessQuery;
  Inspector: TNativeProcessInspector;
  ProcessHandle: TNativeProcessHandle;
  Info: TNtProcessBasicInformation;
  Details: TNativeProcessDetailSnapshot;
  DetailStatus: TNativeDetailStatus;
  DetailInspector: TNativeProcessDetailInspector;
  Identity: TNativeProcessIdentity;
  Created, Exited, Kernel, UserTime: TFileTime;
  Pid: Cardinal;
  ExpectWow64: Boolean;
begin
  try
    ExpectWow64 := (ParamCount = 2) and SameText(ParamStr(2), '--expect-wow64');
    if (ParamCount > 2) or ((ParamCount = 2) and not ExpectWow64) then
      raise EArgumentException.Create('Usage: ProcessInspect [PID [--expect-wow64]]');
    Pid := GetCurrentProcessId;
    if ParamCount > 0 then Pid := StrToUInt(ParamStr(1));
    Backend := TNtdllProcessQuery.Create;
    Inspector := TNativeProcessInspector.Create(Backend);
    try
      ProcessHandle := Inspector.Open(Pid);
      try
        Info := ProcessHandle.QueryBasicInformation;
        Writeln('Backend: ', Backend.BackendName);
        Writeln('PID: ', Info.UniqueProcessId, ' Parent PID: ', Info.InheritedFromUniqueProcessId);
        Writeln('PEB pointer: ', NativeUInt(Info.PebBaseAddress));
        if not GetProcessTimes(ProcessHandle.Handle, Created, Exited, Kernel, UserTime) then RaiseLastOSError;
        Identity.ProcessId := Pid;
        Identity.CreateTime := Int64((UInt64(Created.dwHighDateTime) shl 32) or Created.dwLowDateTime);
        DetailInspector := TNativeProcessDetailInspector.Create(Backend);
        try
          if not DetailInspector.TryCapture(Identity, Details, DetailStatus) then
            raise Exception.CreateFmt('Detail capture failed: state=%d NTSTATUS=%.8x Win32=%d',
              [Ord(DetailStatus.State), Cardinal(DetailStatus.NtStatus), DetailStatus.Win32Error]);
          Writeln('NT image path: ', Details.ImagePath.Value, ' [state=', Ord(Details.ImagePath.Status.State), ']');
          Writeln('Command line: ', Details.CommandLine.Value, ' [state=', Ord(Details.CommandLine.Status.State), ']');
          Writeln('Architecture: process=', IntToHex(Details.Architecture.ProcessMachine, 4),
            ' native=', IntToHex(Details.Architecture.NativeMachine, 4), ' [state=', Ord(Details.Architecture.Status.State), ']');
          Writeln('Critical: ', Details.Critical, ' [state=', Ord(Details.CriticalStatus.State), ']');
          Writeln('Protection: ', IntToHex(Details.ProtectionLevel, 2), ' [state=', Ord(Details.ProtectionStatus.State), ']');
          if ExpectWow64 then
          begin
            if (Details.Architecture.Status.State <> TNativeDetailState.Available) or
              (Details.Architecture.ProcessMachine <> $014C) or (Details.Architecture.NativeMachine <> $8664) or
              (Details.ImagePath.Status.State <> TNativeDetailState.Available) or (Details.ImagePath.Value = '') or
              (Details.CommandLine.Status.State <> TNativeDetailState.Available) or (Details.CommandLine.Value = '') then
              raise Exception.Create('WoW64 architecture, image path or command line was not confirmed');
            Writeln('PASS: WoW64 process details PID=', Pid);
          end;
        finally
          DetailInspector.Free;
        end;
      finally
        ProcessHandle.Free;
      end;
    finally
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
