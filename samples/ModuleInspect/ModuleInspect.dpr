// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program ModuleInspect;

{$APPTYPE CONSOLE}

uses
  NativeProcesses.Monitoring.Observations in '..\..\NativeProcesses\src\NativeProcesses.Monitoring.Observations.pas',
  NativeProcesses.NtApi.Buffer in '..\..\NativeProcesses\src\NativeProcesses.NtApi.Buffer.pas',
  NativeProcesses.NtApi.Provider in '..\..\NativeProcesses\src\NativeProcesses.NtApi.Provider.pas',
  NativeProcesses.NtApi.Types in '..\..\NativeProcesses\src\NativeProcesses.NtApi.Types.pas',
  System.SysUtils, Winapi.Windows, NativeProcesses.ProcessDetails, NativeProcesses.Processes in '..\..\NativeProcesses\src\NativeProcesses.Processes.pas',
  NativeProcesses.Monitoring.Images in '..\..\NativeProcesses\src\NativeProcesses.Monitoring.Images.pas', NativeProcesses.Monitoring.ImageSnapshots in '..\..\NativeProcesses\src\NativeProcesses.Monitoring.ImageSnapshots.pas';

procedure Run;
var
  Created, Exited, Kernel, User: TFileTime;
  Identity: TNativeProcessIdentity;
  Source: INativeImageSnapshotSource;
  Images: TArray<TNativeImageInfo>;
  Info: TNativeImageInfo;
  Handle: THandle;
  TargetPid: Cardinal;
  RequestedPid: Int64;
  SelfFound: Boolean;
  IsSelf: Boolean;
  ExpectWow64, Wow64ImageFound: Boolean;
  Architecture: INativeProcessArchitectureQuery;
  ProcessMachine, NativeMachine: Word;
begin
  ExpectWow64 := (ParamCount = 2) and SameText(ParamStr(2), '--expect-wow64');
  if (ParamCount > 2) or ((ParamCount = 2) and not ExpectWow64) then
    raise EArgumentException.Create('Usage: ModuleInspect.exe [PID [--expect-wow64]]');
  TargetPid := GetCurrentProcessId;
  if ParamCount >= 1 then
  begin
    RequestedPid := StrToInt64(ParamStr(1));
    if (RequestedPid <= 0) or (RequestedPid > High(Cardinal)) then
      raise EArgumentOutOfRangeException.Create('PID must be a positive 32-bit value');
    TargetPid := Cardinal(RequestedPid);
  end;
  IsSelf := TargetPid = GetCurrentProcessId;
  Handle := OpenProcess($1000, False, TargetPid);
  if Handle = 0 then RaiseLastOSError;
  try
    if not GetProcessTimes(Handle, Created, Exited, Kernel, User) then RaiseLastOSError;
    if ExpectWow64 then
    begin
      Architecture := TWin32ProcessArchitectureQuery.Create;
      if (Architecture.Query(Handle, ProcessMachine, NativeMachine) <> ERROR_SUCCESS) or
        (ProcessMachine <> $014C) or (NativeMachine <> $8664) then
        raise Exception.Create('Target is not confirmed x86 under AMD64 WoW64');
    end;
  finally
    CloseHandle(Handle);
  end;
  Identity.ProcessId := TargetPid;
  Identity.CreateTime := Int64((UInt64(Created.dwHighDateTime) shl 32) or UInt64(Created.dwLowDateTime));
  Source := TNativeToolhelpImageSnapshotSource.Create;
  if not Source.TryCaptureProcess(Identity, Images) then raise Exception.Create('Unable to capture a complete module snapshot');
  if Length(Images) = 0 then raise Exception.Create('Empty module snapshot');
  SelfFound := False;
  Wow64ImageFound := False;
  for Info in Images do
  begin
    if (Info.Identity.ProcessId <> Identity.ProcessId) or (Info.Identity.CreateTime <> Identity.CreateTime) or
      (Info.BaseAddress = 0) or (Info.ImageSize = 0) or (Info.ImageName = '') then
      raise Exception.Create('Invalid module snapshot entry');
    Writeln(IntToHex(Info.BaseAddress, 16), '  ', Info.ImageSize, '  ', Info.ImageName);
    if IsSelf and (Info.BaseAddress = UInt64(NativeUInt(GetModuleHandle(nil)))) then SelfFound := True;
    if ExpectWow64 and (Info.BaseAddress <= High(Cardinal)) and
      SameText(ExtractFileName(Info.ImageName), 'powershell.exe') then Wow64ImageFound := True;
  end;
  if IsSelf and not SelfFound then raise Exception.Create('Main image not present in module snapshot');
  if ExpectWow64 and not Wow64ImageFound then raise Exception.Create('32-bit controlled powershell.exe module missing');
  if ExpectWow64 then Writeln('PASS: WoW64 module snapshot PID=', TargetPid);
  Writeln('PASS: process=', TargetPid, ' modules=', Length(Images));
end;

begin
  try
    Run;
  except
    on E: Exception do begin Writeln(ErrOutput, 'FAIL: ', E.Message); ExitCode := 1; end;
  end;
end.
