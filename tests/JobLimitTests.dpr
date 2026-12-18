// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program JobLimitTests;

{$APPTYPE CONSOLE}
{$B-}

uses
  Winapi.Windows, System.SysUtils, NativeProcesses.Processes, NativeProcesses.Jobs;

type
  TJobMock = class(TInterfacedObject, INativeJobBackend)
  public
    Identity: TNativeProcessIdentity;
    AnyJob, SpecificJob, ChangeIdentity, RaiseQuery, ShortExtended: Boolean;
    OpenError, MemberError, ExtendedError, CpuError, CpuFlags, CpuValue: Cardinal;
    Extended: TJobObjectExtendedLimitInformation;
    Opens, Closes, Reads, Queries: Integer;
    LastJob: THandle;
    function OpenProcess(AProcessId: NativeUInt; out AHandle: THandle): Cardinal;
    function ReadIdentity(AProcess: THandle; out AIdentity: TNativeProcessIdentity): Cardinal;
    procedure CloseProcess(AProcess: THandle);
    function IsInJob(AProcess, AJob: THandle; out AInJob: Boolean): Cardinal;
    function QueryJob(AJob: THandle; AClass: Cardinal; ABuffer: Pointer;
      ASize: Cardinal; out AReturned: Cardinal): Cardinal;
  end;

procedure Check(AValue: Boolean; const AMessage: string);
begin if not AValue then raise Exception.Create(AMessage); end;

function TJobMock.OpenProcess(AProcessId: NativeUInt; out AHandle: THandle): Cardinal;
begin
  Check(AProcessId = Identity.ProcessId, 'Unexpected PID');
  Inc(Opens); AHandle := 0;
  Result := OpenError;
  if Result = 0 then AHandle := 123;
end;

function TJobMock.ReadIdentity(AProcess: THandle; out AIdentity: TNativeProcessIdentity): Cardinal;
begin
  Check(AProcess = 123, 'Identity process handle');
  Inc(Reads); AIdentity := Identity;
  if ChangeIdentity and (Reads >= 2) then Inc(AIdentity.CreateTime);
  Result := 0;
end;

procedure TJobMock.CloseProcess(AProcess: THandle);
begin Check(AProcess = 123, 'Closed caller job instead of owned process'); Inc(Closes); end;

function TJobMock.IsInJob(AProcess, AJob: THandle; out AInJob: Boolean): Cardinal;
begin
  Check(AProcess = 123, 'Membership process handle');
  AInJob := False;
  Result := MemberError;
  if Result = 0 then
    if AJob = 0 then AInJob := AnyJob else AInJob := SpecificJob;
end;

function TJobMock.QueryJob(AJob: THandle; AClass: Cardinal; ABuffer: Pointer;
  ASize: Cardinal; out AReturned: Cardinal): Cardinal;
var Cpu: array[0..1] of Cardinal;
begin
  Inc(Queries); LastJob := AJob;
  if RaiseQuery then raise EArgumentException.Create('Job query fixture');
  FillChar(ABuffer^, ASize, $FF);
  if AClass = 9 then
  begin
    Check(ASize = 144, 'Extended job query size');
    Result := ExtendedError; AReturned := 144;
    if ShortExtended then AReturned := 8;
    if Result = 0 then Move(Extended, ABuffer^, SizeOf(Extended));
  end
  else
  begin
    Check((AClass = 15) and (ASize = 8), 'CPU job query class/size');
    Result := CpuError; AReturned := 8;
    Cpu[0] := CpuFlags; Cpu[1] := CpuValue;
    if Result = 0 then Move(Cpu, ABuffer^, SizeOf(Cpu));
  end;
end;

procedure TestLimits;
var Mock: TJobMock; Backend: INativeJobBackend; Inspector: TNativeJobInspector;
  Limits: TNativeJobLimits;
begin
  Mock := TJobMock.Create; Backend := Mock;
  Inspector := TNativeJobInspector.Create(Backend);
  try
    Mock.Extended.BasicLimitInformation.LimitFlags := $100 or $200 or $8 or $2 or $4 or $1;
    Mock.Extended.ProcessMemoryLimit := NativeUInt(UInt64(1) shl 40) + 7;
    Mock.Extended.JobMemoryLimit := NativeUInt(UInt64(1) shl 42) + 9;
    Mock.Extended.BasicLimitInformation.ActiveProcessLimit := 19;
    Mock.Extended.BasicLimitInformation.MinimumWorkingSetSize := 4096;
    Mock.Extended.BasicLimitInformation.MaximumWorkingSetSize := 8192;
    Mock.Extended.BasicLimitInformation.PerProcessUserTimeLimit := 1234567890123;
    Mock.Extended.BasicLimitInformation.PerJobUserTimeLimit := 12345678901234;
    Mock.CpuFlags := 5; Mock.CpuValue := 2500;
    Limits := Inspector.CaptureJob(44);
    Check(Limits.Complete and Limits.ProcessMemoryBytes.Configured and
      (Limits.ProcessMemoryBytes.Value = (UInt64(1) shl 40) + 7) and
      (Limits.JobMemoryBytes.Value = (UInt64(1) shl 42) + 9) and
      (Limits.ActiveProcessLimit.Value = 19) and
      (Limits.ProcessUserTime100ns.Value = 1234567890123) and
      (Limits.JobUserTime100ns.Value = 12345678901234) and
      (Limits.MinimumWorkingSetBytes.Value = 4096) and
      (Limits.Cpu.Mode = TNativeJobCpuMode.HardCap) and (Limits.Cpu.RatePer10000 = 2500),
      'Full-width flagged limits');
    Mock.Extended.BasicLimitInformation.LimitFlags := 0; Mock.CpuFlags := 0;
    Limits := Inspector.CaptureJob(44);
    Check(Limits.Complete and not Limits.ProcessMemoryBytes.Configured and
      (Limits.ProcessMemoryBytes.Value = 0) and not Limits.ActiveProcessLimit.Configured and
      (Limits.Cpu.Mode = TNativeJobCpuMode.Disabled) and (Limits.Cpu.RatePer10000 = 0),
      'Unconfigured limits interpreted from stale values');
    Mock.CpuFlags := 3; Mock.CpuValue := 9;
    Limits := Inspector.CaptureJob(44);
    Check(Limits.Complete and (Limits.Cpu.Mode = TNativeJobCpuMode.Weight) and
      (Limits.Cpu.Weight = 9) and (Limits.Cpu.RatePer10000 = 0), 'Weight interpreted as percent');
    Mock.CpuFlags := 17; Mock.CpuValue := (6000 shl 16) or 1000;
    Limits := Inspector.CaptureJob(44);
    Check(Limits.Complete and (Limits.Cpu.Mode = TNativeJobCpuMode.MinMax) and
      (Limits.Cpu.MinimumRatePer10000 = 1000) and (Limits.Cpu.MaximumRatePer10000 = 6000), 'Min/max CPU union');
    Mock.CpuFlags := 1; Mock.CpuValue := 3000;
    Limits := Inspector.CaptureJob(44);
    Check(Limits.Complete and (Limits.Cpu.Mode = TNativeJobCpuMode.Rate), 'Plain CPU rate');
    Mock.CpuValue := 0;
    Limits := Inspector.CaptureJob(44);
    Check(not Limits.Complete and (Limits.Cpu.Status.State = TNativeJobState.Malformed), 'Zero enabled CPU rate');
    Mock.CpuFlags := 7; Mock.CpuValue := 5;
    Limits := Inspector.CaptureJob(44);
    Check(Limits.Cpu.Status.State = TNativeJobState.Malformed, 'Conflicting CPU modes');
    Mock.CpuFlags := 2;
    Limits := Inspector.CaptureJob(44);
    Check(Limits.Cpu.Status.State = TNativeJobState.Malformed, 'CPU mode without enable');
    Mock.CpuFlags := 3; Mock.CpuValue := 10;
    Limits := Inspector.CaptureJob(44);
    Check(Limits.Cpu.Status.State = TNativeJobState.Malformed, 'Invalid CPU weight');
    Mock.CpuFlags := 17; Mock.CpuValue := (500 shl 16) or 1000;
    Limits := Inspector.CaptureJob(44);
    Check(Limits.Cpu.Status.State = TNativeJobState.Malformed, 'Reversed CPU range');
    Mock.CpuFlags := $80000001;
    Limits := Inspector.CaptureJob(44);
    Check((Limits.Cpu.Status.State = TNativeJobState.Unsupported) and
      (Limits.Cpu.RawFlags = $80000001) and (Limits.Cpu.RatePer10000 = 0), 'Unknown CPU flags');
    Mock.CpuError := ERROR_NOT_SUPPORTED;
    Limits := Inspector.CaptureJob(44);
    Check((Limits.ExtendedStatus.State = TNativeJobState.Available) and
      (Limits.Cpu.Status.State = TNativeJobState.Unsupported) and not Limits.Complete, 'Independent CPU failure');
    Mock.CpuError := ERROR_INVALID_PARAMETER;
    Limits := Inspector.CaptureJob(44);
    Check((Limits.Cpu.Status.State = TNativeJobState.Unsupported) and
      (Limits.Cpu.Status.ErrorCode = ERROR_INVALID_PARAMETER), 'Unsupported CPU class error lost');
    Mock.CpuError := 0; Mock.CpuFlags := 0; Mock.ExtendedError := ERROR_ACCESS_DENIED;
    Limits := Inspector.CaptureJob(44);
    Check((Limits.ExtendedStatus.State = TNativeJobState.AccessDenied) and
      not Limits.ProcessMemoryBytes.Configured and (Limits.RawLimitFlags = 0) and
      (Limits.Cpu.Status.State = TNativeJobState.Available), 'Partial error output escaped');
    Mock.ExtendedError := 0; Mock.ShortExtended := True;
    Limits := Inspector.CaptureJob(44);
    Check(Limits.ExtendedStatus.State = TNativeJobState.Malformed, 'Truncated extended success accepted');
    Mock.ShortExtended := False; Mock.Extended.BasicLimitInformation.LimitFlags := $2;
    Mock.Extended.BasicLimitInformation.PerProcessUserTimeLimit := -1;
    Limits := Inspector.CaptureJob(44);
    Check((Limits.ExtendedStatus.State = TNativeJobState.Malformed) and
      not Limits.ProcessUserTime100ns.Configured, 'Negative configured CPU time accepted');
  finally Inspector.Free; end;
end;

procedure TestProcessScope;
var Mock: TJobMock; Backend: INativeJobBackend; Inspector: TNativeJobInspector;
  Identity: TNativeProcessIdentity; Snapshot: TNativeProcessJobSnapshot; Before: Integer;
begin
  Mock := TJobMock.Create; Backend := Mock;
  Identity := Default(TNativeProcessIdentity); Identity.ProcessId := 42; Identity.CreateTime := 12345;
  Mock.Identity := Identity; Mock.AnyJob := True; Mock.SpecificJob := True;
  Inspector := TNativeJobInspector.Create(Backend);
  try
    Snapshot := Inspector.CaptureProcess(Identity);
    Check(Snapshot.InAnyJob and (Snapshot.Limits.ExtendedStatus.State = TNativeJobState.JobHandleRequired) and
      (Mock.Queries = 0) and not Snapshot.Complete and (Mock.Closes = 1), 'Remote job fell back to caller job');
    Mock.AnyJob := False;
    Snapshot := Inspector.CaptureProcess(Identity);
    Check(Snapshot.Complete and not Snapshot.InAnyJob and
      (Snapshot.Limits.ExtendedStatus.State = TNativeJobState.NotInJob) and (Mock.Queries = 0), 'No job interpretation');
    Mock.AnyJob := True;
    Snapshot := Inspector.CaptureProcess(Identity, 44);
    Check(Snapshot.Complete and Snapshot.InSpecifiedJob and
      (Snapshot.Scope = TNativeJobScope.CallerSuppliedJob) and (Mock.LastJob = 44), 'Explicit borrowed job');
    Mock.AnyJob := False;
    Snapshot := Inspector.CaptureProcess(Identity, 44);
    Check(Snapshot.Complete and Snapshot.InAnyJob and Snapshot.InSpecifiedJob, 'Later positive membership lost');
    Mock.AnyJob := True;
    Mock.SpecificJob := False; Before := Mock.Queries;
    Snapshot := Inspector.CaptureProcess(Identity, 44);
    Check(not Snapshot.Complete and (Snapshot.Limits.ExtendedStatus.State = TNativeJobState.JobMismatch) and
      (Mock.Queries = Before), 'Unrelated job queried');
    Mock.SpecificJob := True; Mock.Reads := 0; Mock.ChangeIdentity := True;
    Snapshot := Inspector.CaptureProcess(Identity, 44);
    Check((Snapshot.IdentityStatus.State = TNativeJobState.IdentityMismatch) and
      not Snapshot.InAnyJob and not Snapshot.Limits.Complete and
      (Snapshot.Scope = TNativeJobScope.None), 'Changed process generation exposed limits');
    Mock.ChangeIdentity := False; Inc(Mock.Identity.CreateTime); Before := Mock.Queries;
    Snapshot := Inspector.CaptureProcess(Identity, 44);
    Check((Snapshot.IdentityStatus.State = TNativeJobState.IdentityMismatch) and
      (Mock.Queries = Before), 'Wrong process generation queried');
    Mock.Identity := Identity; Mock.MemberError := ERROR_ACCESS_DENIED;
    Snapshot := Inspector.CaptureProcess(Identity);
    Check((Snapshot.MembershipStatus.State = TNativeJobState.AccessDenied) and not Snapshot.Complete,
      'Membership access denied became no-job');
    Mock.MemberError := 0; Mock.RaiseQuery := True;
    try
      Inspector.CaptureProcess(Identity, 44);
      raise Exception.Create('Query exception swallowed');
    except on E: EArgumentException do ; end;
    Check(Mock.Opens = Mock.Closes, 'Owned process handle leaked on error');
    Mock.RaiseQuery := False;
    Identity.ProcessId := GetCurrentProcessId; Mock.Identity := Identity;
    Snapshot := Inspector.CaptureProcess(Identity);
    Check(Snapshot.Complete and (Mock.LastJob = 0) and
      (Snapshot.Scope = TNativeJobScope.CurrentImmediateJob), 'Current immediate job scope');
    Mock.OpenError := ERROR_ACCESS_DENIED; Before := Mock.Closes;
    Snapshot := Inspector.CaptureProcess(Identity);
    Check((Snapshot.IdentityStatus.State = TNativeJobState.AccessDenied) and
      (Mock.Closes = Before), 'Failed open ownership');
  finally Inspector.Free; end;
end;

begin
  try
    TestLimits; TestProcessScope;
    Writeln('PASS: job flags, 64-bit limits, CPU unions, independent errors, identity, ownership and job scope');
  except
    on E: Exception do begin Writeln(ErrOutput, 'FAIL: ', E.Message); ExitCode := 1; end;
  end;
end.
