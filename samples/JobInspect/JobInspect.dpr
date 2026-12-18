// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program JobInspect;

{$APPTYPE CONSOLE}
{$B-}

uses
  Winapi.Windows, System.SysUtils, System.TypInfo,
  NativeProcesses.Processes, NativeProcesses.Jobs;

procedure Check(AValue: Boolean; const AMessage: string);
begin if not AValue then raise Exception.Create(AMessage); end;

procedure CheckCode(AError: Cardinal; const AMessage: string);
begin
  if AError <> 0 then raise EOSError.CreateFmt('%s: Win32 error %d', [AMessage, AError]);
end;

procedure CheckApi(AValue: BOOL; const AMessage: string);
var Error: Cardinal;
begin
  if not AValue then
  begin Error := GetLastError; raise EOSError.CreateFmt('%s: Win32 error %d', [AMessage, Error]); end;
end;

procedure PrintLimit(const AName: string; const AValue: TNativeJobLimit);
begin Writeln(AName, ' configured=', BoolToStr(AValue.Configured, True), ' value=', AValue.Value); end;

procedure PrintSnapshot(const AValue: TNativeProcessJobSnapshot);
begin
  Writeln('PID=', AValue.Identity.ProcessId, ' createTime=', AValue.Identity.CreateTime,
    ' identity=', GetEnumName(TypeInfo(TNativeJobState), Ord(AValue.IdentityStatus.State)),
    ' identityError=', AValue.IdentityStatus.ErrorCode,
    ' membership=', GetEnumName(TypeInfo(TNativeJobState), Ord(AValue.MembershipStatus.State)),
    ' membershipError=', AValue.MembershipStatus.ErrorCode, ' inAnyJob=', BoolToStr(AValue.InAnyJob, True),
    ' inSpecifiedJob=', BoolToStr(AValue.InSpecifiedJob, True),
    ' specificMembership=', GetEnumName(TypeInfo(TNativeJobState), Ord(AValue.SpecificMembershipStatus.State)),
    ' specificError=', AValue.SpecificMembershipStatus.ErrorCode,
    ' scope=', GetEnumName(TypeInfo(TNativeJobScope), Ord(AValue.Scope)),
    ' complete=', BoolToStr(AValue.Complete, True));
  Writeln('extended=', GetEnumName(TypeInfo(TNativeJobState), Ord(AValue.Limits.ExtendedStatus.State)),
    ' error=', AValue.Limits.ExtendedStatus.ErrorCode, ' flags=0x', IntToHex(AValue.Limits.RawLimitFlags, 8));
  if AValue.Limits.ExtendedStatus.State = TNativeJobState.Available then
  begin
    PrintLimit('processMemoryBytes', AValue.Limits.ProcessMemoryBytes);
    PrintLimit('jobMemoryBytes', AValue.Limits.JobMemoryBytes);
    PrintLimit('activeProcessLimit', AValue.Limits.ActiveProcessLimit);
    PrintLimit('minimumWorkingSetBytes', AValue.Limits.MinimumWorkingSetBytes);
    PrintLimit('maximumWorkingSetBytes', AValue.Limits.MaximumWorkingSetBytes);
    PrintLimit('processUserTime100ns', AValue.Limits.ProcessUserTime100ns);
    PrintLimit('jobUserTime100ns', AValue.Limits.JobUserTime100ns);
    Writeln('peakProcessMemoryBytes=', AValue.Limits.PeakProcessMemoryBytes,
      ' peakJobMemoryBytes=', AValue.Limits.PeakJobMemoryBytes);
  end;
  Writeln('cpu=', GetEnumName(TypeInfo(TNativeJobState), Ord(AValue.Limits.Cpu.Status.State)),
    ' error=', AValue.Limits.Cpu.Status.ErrorCode, ' flags=0x', IntToHex(AValue.Limits.Cpu.RawFlags, 8));
  if AValue.Limits.Cpu.Status.State = TNativeJobState.Available then
    Writeln('mode=', GetEnumName(TypeInfo(TNativeJobCpuMode), Ord(AValue.Limits.Cpu.Mode)),
    ' ratePer10000=', AValue.Limits.Cpu.RatePer10000, ' weight=', AValue.Limits.Cpu.Weight,
    ' minimumRatePer10000=', AValue.Limits.Cpu.MinimumRatePer10000,
    ' maximumRatePer10000=', AValue.Limits.Cpu.MaximumRatePer10000);
end;

procedure SelfTest;
var Backend: INativeJobBackend; Inspector: TNativeJobInspector; Job: THandle;
  Startup: TStartupInfoW; ProcessInfo: TProcessInformation; Command: string;
  Extended: TJobObjectExtendedLimitInformation; Cpu: TJobObjectCPURateControlInformation;
  Identity: TNativeProcessIdentity; Snapshot: TNativeProcessJobSnapshot; Limits: TNativeJobLimits;
  Cleaned: Boolean;
begin
  Backend := TWin32JobBackend.Create;
  Inspector := TNativeJobInspector.Create(Backend);
  Job := 0; ProcessInfo := Default(TProcessInformation);
  try
    Job := CreateJobObjectW(nil, nil);
    CheckApi(Job <> 0, 'Create private test job');
    Extended := Default(TJobObjectExtendedLimitInformation);
    Extended.BasicLimitInformation.LimitFlags := JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE or
      JOB_OBJECT_LIMIT_PROCESS_MEMORY or JOB_OBJECT_LIMIT_JOB_MEMORY or JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
    Extended.BasicLimitInformation.ActiveProcessLimit := 3;
    Extended.ProcessMemoryLimit := NativeUInt(512) * 1024 * 1024;
    Extended.JobMemoryLimit := NativeUInt(1024) * 1024 * 1024;
    CheckApi(SetInformationJobObject(Job, JobObjectExtendedLimitInformation, @Extended, SizeOf(Extended)),
      'Configure private test job memory/count limits');
    Cpu := Default(TJobObjectCPURateControlInformation);
    Cpu.ControlFlags := JOB_OBJECT_CPU_RATE_CONTROL_ENABLE or JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP;
    Cpu.CpuRate := 2500;
    CheckApi(SetInformationJobObject(Job, JobObjectCpuRateControlInformation, @Cpu, SizeOf(Cpu)),
      'Configure private test job CPU limit');
    Startup := Default(TStartupInfoW); Startup.cb := SizeOf(Startup);
    Command := '"' + ParamStr(0) + '" --test-target'; UniqueString(Command);
    CheckApi(CreateProcessW(PWideChar(ParamStr(0)), PWideChar(Command), nil, nil, False,
      CREATE_SUSPENDED or CREATE_NO_WINDOW, nil, nil, Startup, ProcessInfo), 'Create suspended test target');
    CheckApi(AssignProcessToJobObject(Job, ProcessInfo.hProcess), 'Assign own test target');
    CheckCode(Backend.ReadIdentity(ProcessInfo.hProcess, Identity), 'Read target identity');
    Snapshot := Inspector.CaptureProcess(Identity, Job);
    PrintSnapshot(Snapshot);
    Check(Snapshot.Complete and Snapshot.InAnyJob and Snapshot.InSpecifiedJob and
      (Snapshot.Scope = TNativeJobScope.CallerSuppliedJob) and
      Snapshot.Limits.ProcessMemoryBytes.Configured and
      (Snapshot.Limits.ProcessMemoryBytes.Value = Extended.ProcessMemoryLimit) and
      Snapshot.Limits.JobMemoryBytes.Configured and
      (Snapshot.Limits.JobMemoryBytes.Value = Extended.JobMemoryLimit) and
      Snapshot.Limits.ActiveProcessLimit.Configured and (Snapshot.Limits.ActiveProcessLimit.Value = 3) and
      (Snapshot.Limits.Cpu.Mode = TNativeJobCpuMode.HardCap) and
      (Snapshot.Limits.Cpu.RatePer10000 = 2500), 'Controlled job limits incomplete');
    Snapshot := Inspector.CaptureProcess(Identity);
    Check(Snapshot.InAnyJob and not Snapshot.Complete and
      (Snapshot.Limits.ExtendedStatus.State = TNativeJobState.JobHandleRequired), 'Remote null-job substitution');
    Limits := Inspector.CaptureJob(Job);
    Check(Limits.Complete, 'Borrowed job handle was closed');
    Writeln('PASS: private job membership, memory/count/CPU limits, remote scope and borrowed ownership');
  finally
    Cleaned := True;
    if ProcessInfo.hProcess <> 0 then
    begin
      TerminateProcess(ProcessInfo.hProcess, 0);
      Cleaned := WaitForSingleObject(ProcessInfo.hProcess, 5000) = WAIT_OBJECT_0;
      CloseHandle(ProcessInfo.hThread); CloseHandle(ProcessInfo.hProcess);
    end;
    if Job <> 0 then CloseHandle(Job);
    Inspector.Free;
    Check(Cleaned, 'Test target cleanup');
  end;
end;

procedure Run;
var Backend: INativeJobBackend; Inspector: TNativeJobInspector; Process, Job: THandle;
  Identity: TNativeProcessIdentity; Snapshot: TNativeProcessJobSnapshot;
  ProcessId: UInt64; I: Integer; JobName: string;
begin
  if (ParamCount = 1) and (ParamStr(1) = '--self-test') then begin SelfTest; Exit; end;
  ProcessId := GetCurrentProcessId; I := 1;
  while I <= ParamCount do
  begin
    if (ParamStr(I) = '--job-name') and (I < ParamCount) then
    begin Inc(I); JobName := ParamStr(I); Check(JobName <> '', 'Job name must not be empty'); end
    else if not TryStrToUInt64(ParamStr(I), ProcessId) or (ProcessId = 0) or (ProcessId > High(Cardinal)) then
      raise EArgumentException.Create('Usage: JobInspect [PID] [--job-name NAME] | --self-test');
    Inc(I);
  end;
  Backend := TWin32JobBackend.Create; Inspector := TNativeJobInspector.Create(Backend); Job := 0;
  try
    if JobName <> '' then
    begin Job := OpenJobObjectW(NativeJobQueryAccess, False, PWideChar(JobName)); CheckApi(Job <> 0, 'Open named job for query'); end;
    CheckCode(Backend.OpenProcess(NativeUInt(ProcessId), Process), 'Open process for limited query');
    try CheckCode(Backend.ReadIdentity(Process, Identity), 'Read process identity');
    finally Backend.CloseProcess(Process); end;
    Snapshot := Inspector.CaptureProcess(Identity, Job);
    PrintSnapshot(Snapshot);
    if (Snapshot.IdentityStatus.State <> TNativeJobState.Available) or
      (Snapshot.MembershipStatus.State <> TNativeJobState.Available) then ExitCode := 1;
  finally if Job <> 0 then CloseHandle(Job); Inspector.Free; end;
end;

begin
  try Run;
  except on E: Exception do begin Writeln(ErrOutput, 'FAIL: ', E.Message); ExitCode := 1; end; end;
end.
