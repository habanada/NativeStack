// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeProcesses.Jobs;

interface

{$SCOPEDENUMS ON}
{$ALIGN 8}
{$B-}

uses
  Winapi.Windows, System.SysUtils, NativeProcesses.Processes;

const
  NativeJobQueryAccess = Cardinal($0004);

type
  TNativeJobState = (NotQueried, Available, NotInJob, JobHandleRequired,
    AccessDenied, Unsupported, Malformed, Failed, IdentityMismatch, JobMismatch);
  TNativeJobStatus = record
    State: TNativeJobState;
    ErrorCode: Cardinal;
  end;
  TNativeJobLimit = record
    Configured: Boolean;
    Value: UInt64;
  end;
  TNativeJobCpuMode = (Disabled, Rate, HardCap, Weight, MinMax);
  TNativeJobCpu = record
    Status: TNativeJobStatus;
    RawFlags, RawValue: Cardinal;
    Mode: TNativeJobCpuMode;
    RatePer10000, Weight, MinimumRatePer10000, MaximumRatePer10000: Cardinal;
  end;
  TNativeJobLimits = record
    ExtendedStatus: TNativeJobStatus;
    RawLimitFlags: Cardinal;
    ProcessMemoryBytes, JobMemoryBytes, ActiveProcessLimit: TNativeJobLimit;
    MinimumWorkingSetBytes, MaximumWorkingSetBytes: TNativeJobLimit;
    ProcessUserTime100ns, JobUserTime100ns: TNativeJobLimit;
    PeakProcessMemoryBytes, PeakJobMemoryBytes: UInt64;
    Cpu: TNativeJobCpu;
    Complete: Boolean;
  end;
  TNativeJobScope = (None, CurrentImmediateJob, CallerSuppliedJob);
  TNativeProcessJobSnapshot = record
    Identity: TNativeProcessIdentity;
    IdentityStatus, MembershipStatus, SpecificMembershipStatus: TNativeJobStatus;
    InAnyJob, InSpecifiedJob: Boolean;
    Scope: TNativeJobScope;
    Limits: TNativeJobLimits;
    Complete: Boolean;
  end;
  INativeJobBackend = interface
    ['{4F374B4B-ED10-46D2-B8B9-CA24E651D0F1}']
    function OpenProcess(AProcessId: NativeUInt; out AHandle: THandle): Cardinal;
    function ReadIdentity(AProcess: THandle; out AIdentity: TNativeProcessIdentity): Cardinal;
    procedure CloseProcess(AProcess: THandle);
    function IsInJob(AProcess, AJob: THandle; out AInJob: Boolean): Cardinal;
    function QueryJob(AJob: THandle; AClass: Cardinal; ABuffer: Pointer;
      ASize: Cardinal; out AReturned: Cardinal): Cardinal;
  end;
  TWin32JobBackend = class(TInterfacedObject, INativeJobBackend)
  public
    function OpenProcess(AProcessId: NativeUInt; out AHandle: THandle): Cardinal;
    function ReadIdentity(AProcess: THandle; out AIdentity: TNativeProcessIdentity): Cardinal;
    procedure CloseProcess(AProcess: THandle);
    function IsInJob(AProcess, AJob: THandle; out AInJob: Boolean): Cardinal;
    function QueryJob(AJob: THandle; AClass: Cardinal; ABuffer: Pointer;
      ASize: Cardinal; out AReturned: Cardinal): Cardinal;
  end;
  TNativeJobInspector = class
  private
    FBackend: INativeJobBackend;
    function ReadFixed(AJob: THandle; AClass: Cardinal; ABuffer: Pointer; ASize: Cardinal): TNativeJobStatus;
  public
    constructor Create(const ABackend: INativeJobBackend = nil);
    function CaptureJob(AJob: THandle): TNativeJobLimits;
    function CaptureProcess(const AIdentity: TNativeProcessIdentity;
      AJob: THandle = 0): TNativeProcessJobSnapshot;
  end;

implementation

type
  TNativeJobCpuBuffer = record
    Flags, Value: Cardinal;
  end;

function ApiIsProcessInJob(AProcess, AJob: THandle; out AInJob: BOOL): BOOL; stdcall;
  external 'kernel32.dll' name 'IsProcessInJob';
function ApiQueryJob(AJob: THandle; AClass: Cardinal; ABuffer: Pointer;
  ASize: Cardinal; AReturned: PCardinal): BOOL; stdcall;
  external 'kernel32.dll' name 'QueryInformationJobObject';

function JobStatus(AError: Cardinal): TNativeJobStatus;
begin
  Result := Default(TNativeJobStatus);
  Result.ErrorCode := AError;
  case AError of
    0: Result.State := TNativeJobState.Available;
    ERROR_ACCESS_DENIED: Result.State := TNativeJobState.AccessDenied;
    ERROR_NOT_SUPPORTED, ERROR_CALL_NOT_IMPLEMENTED, ERROR_INVALID_FUNCTION:
      Result.State := TNativeJobState.Unsupported;
    ERROR_INVALID_DATA: Result.State := TNativeJobState.Malformed;
  else Result.State := TNativeJobState.Failed;
  end;
end;

function LastJobError: Cardinal;
begin Result := GetLastError; if Result = 0 then Result := ERROR_GEN_FAILURE; end;

function TWin32JobBackend.OpenProcess(AProcessId: NativeUInt; out AHandle: THandle): Cardinal;
begin
  AHandle := 0;
  if (AProcessId = 0) or (AProcessId > High(Cardinal)) then Exit(ERROR_INVALID_PARAMETER);
  AHandle := Winapi.Windows.OpenProcess($1000, False, Cardinal(AProcessId));
  if AHandle = 0 then Result := LastJobError else Result := 0;
end;

function TWin32JobBackend.ReadIdentity(AProcess: THandle; out AIdentity: TNativeProcessIdentity): Cardinal;
var Created, Exited, Kernel, User: TFileTime;
begin
  AIdentity := Default(TNativeProcessIdentity);
  if not GetProcessTimes(AProcess, Created, Exited, Kernel, User) then Exit(LastJobError);
  if (Exited.dwLowDateTime <> 0) or (Exited.dwHighDateTime <> 0) then Exit(ERROR_PROCESS_ABORTED);
  AIdentity.ProcessId := GetProcessId(AProcess);
  if AIdentity.ProcessId = 0 then Exit(LastJobError);
  Move(Created, AIdentity.CreateTime, SizeOf(Created));
  Result := 0;
end;

procedure TWin32JobBackend.CloseProcess(AProcess: THandle);
begin CloseHandle(AProcess); end;

function TWin32JobBackend.IsInJob(AProcess, AJob: THandle; out AInJob: Boolean): Cardinal;
var Value: BOOL;
begin
  AInJob := False; Value := False;
  if not ApiIsProcessInJob(AProcess, AJob, Value) then Exit(LastJobError);
  AInJob := Value;
  Result := 0;
end;

function TWin32JobBackend.QueryJob(AJob: THandle; AClass: Cardinal; ABuffer: Pointer;
  ASize: Cardinal; out AReturned: Cardinal): Cardinal;
begin
  AReturned := 0;
  if ApiQueryJob(AJob, AClass, ABuffer, ASize, @AReturned) then Result := 0
  else Result := LastJobError;
end;

constructor TNativeJobInspector.Create(const ABackend: INativeJobBackend);
begin
  inherited Create;
  FBackend := ABackend;
  if FBackend = nil then FBackend := TWin32JobBackend.Create;
end;

function TNativeJobInspector.ReadFixed(AJob: THandle; AClass: Cardinal;
  ABuffer: Pointer; ASize: Cardinal): TNativeJobStatus;
var Returned: Cardinal;
begin
  FillChar(ABuffer^, ASize, 0);
  Returned := 0;
  Result := JobStatus(FBackend.QueryJob(AJob, AClass, ABuffer, ASize, Returned));
  if Result.ErrorCode = ERROR_INVALID_PARAMETER then Result.State := TNativeJobState.Unsupported;
  if (Result.State = TNativeJobState.Available) and (Returned <> ASize) then
    Result := JobStatus(ERROR_INVALID_DATA);
  if Result.State <> TNativeJobState.Available then FillChar(ABuffer^, ASize, 0);
end;

function Limit(AConfigured: Boolean; AValue: UInt64): TNativeJobLimit;
begin
  Result.Configured := AConfigured;
  Result.Value := 0;
  if AConfigured then Result.Value := AValue;
end;

function TNativeJobInspector.CaptureJob(AJob: THandle): TNativeJobLimits;
var Extended: TJobObjectExtendedLimitInformation; Cpu: TNativeJobCpuBuffer;
  Flags, ModeFlags: Cardinal; Valid: Boolean;
begin
  if (SizeOf(Pointer) <> 8) or (SizeOf(Extended) <> 144) or (SizeOf(Cpu) <> 8) then
    raise ENotSupportedException.Create('Job inspection requires Win64 ABI');
  if AJob = INVALID_HANDLE_VALUE then raise EArgumentException.Create('AJob');
  Result := Default(TNativeJobLimits);
  Result.ExtendedStatus := ReadFixed(AJob, 9, @Extended, SizeOf(Extended));
  if Result.ExtendedStatus.State = TNativeJobState.Available then
  begin
    Flags := Extended.BasicLimitInformation.LimitFlags;
    Result.RawLimitFlags := Flags;
    Result.ProcessMemoryBytes := Limit((Flags and $100) <> 0, Extended.ProcessMemoryLimit);
    Result.JobMemoryBytes := Limit((Flags and $200) <> 0, Extended.JobMemoryLimit);
    Result.ActiveProcessLimit := Limit((Flags and $8) <> 0, Extended.BasicLimitInformation.ActiveProcessLimit);
    Result.MinimumWorkingSetBytes := Limit((Flags and $1) <> 0, Extended.BasicLimitInformation.MinimumWorkingSetSize);
    Result.MaximumWorkingSetBytes := Limit((Flags and $1) <> 0, Extended.BasicLimitInformation.MaximumWorkingSetSize);
    if Extended.BasicLimitInformation.PerProcessUserTimeLimit >= 0 then
      Result.ProcessUserTime100ns := Limit((Flags and $2) <> 0, UInt64(Extended.BasicLimitInformation.PerProcessUserTimeLimit));
    if Extended.BasicLimitInformation.PerJobUserTimeLimit >= 0 then
      Result.JobUserTime100ns := Limit((Flags and $4) <> 0, UInt64(Extended.BasicLimitInformation.PerJobUserTimeLimit));
    Result.PeakProcessMemoryBytes := Extended.PeakProcessMemoryUsed;
    Result.PeakJobMemoryBytes := Extended.PeakJobMemoryUsed;
    if (((Flags and $2) <> 0) and (Extended.BasicLimitInformation.PerProcessUserTimeLimit < 0)) or
      (((Flags and $4) <> 0) and (Extended.BasicLimitInformation.PerJobUserTimeLimit < 0)) or
      (((Flags and $1) <> 0) and (Result.MinimumWorkingSetBytes.Value > Result.MaximumWorkingSetBytes.Value)) then
    begin
      Result := Default(TNativeJobLimits);
      Result.ExtendedStatus := JobStatus(ERROR_INVALID_DATA);
    end;
  end;
  Result.Cpu.Status := ReadFixed(AJob, 15, @Cpu, SizeOf(Cpu));
  if Result.Cpu.Status.State = TNativeJobState.Available then
  begin
    Result.Cpu.RawFlags := Cpu.Flags;
    Result.Cpu.RawValue := Cpu.Value;
    Flags := Cpu.Flags;
    Valid := True;
    if (Flags and not Cardinal($1F)) <> 0 then
      Result.Cpu.Status := JobStatus(ERROR_NOT_SUPPORTED)
    else if Flags <> 0 then
    begin
      ModeFlags := Flags and $16;
      Valid := ((Flags and 1) <> 0) and ((ModeFlags = 0) or
        (ModeFlags = 2) or (ModeFlags = 4) or (ModeFlags = 16));
      if Valid then
      case ModeFlags of
        2: begin
          Result.Cpu.Mode := TNativeJobCpuMode.Weight;
          Valid := (Cpu.Value >= 1) and (Cpu.Value <= 9);
          if Valid then Result.Cpu.Weight := Cpu.Value;
        end;
        16: begin
          Result.Cpu.Mode := TNativeJobCpuMode.MinMax;
          Valid := ((Cpu.Value and $FFFF) <= (Cpu.Value shr 16)) and
            ((Cpu.Value shr 16) > 0) and ((Cpu.Value shr 16) <= 10000);
          if Valid then begin Result.Cpu.MinimumRatePer10000 := Cpu.Value and $FFFF;
            Result.Cpu.MaximumRatePer10000 := Cpu.Value shr 16; end;
        end;
      else
        Result.Cpu.Mode := TNativeJobCpuMode.Rate;
        if ModeFlags = 4 then Result.Cpu.Mode := TNativeJobCpuMode.HardCap;
        Valid := (Cpu.Value > 0) and (Cpu.Value <= 10000);
        if Valid then Result.Cpu.RatePer10000 := Cpu.Value;
      end;
    end;
    if not Valid then
    begin
      Result.Cpu := Default(TNativeJobCpu);
      Result.Cpu.Status := JobStatus(ERROR_INVALID_DATA);
      Result.Cpu.RawFlags := Cpu.Flags; Result.Cpu.RawValue := Cpu.Value;
    end;
  end;
  Result.Complete := (Result.ExtendedStatus.State = TNativeJobState.Available) and
    (Result.Cpu.Status.State = TNativeJobState.Available);
end;

function TNativeJobInspector.CaptureProcess(const AIdentity: TNativeProcessIdentity;
  AJob: THandle): TNativeProcessJobSnapshot;
var Process: THandle; Current: TNativeProcessIdentity; Error: Cardinal; IsMember: Boolean;

  procedure NoLimits(AState: TNativeJobState);
  begin
    Result.Limits := Default(TNativeJobLimits);
    Result.Limits.ExtendedStatus.State := AState;
    Result.Limits.Cpu.Status.State := AState;
  end;

begin
  if (AIdentity.ProcessId = 0) or (AIdentity.ProcessId > High(Cardinal)) or
    (AIdentity.CreateTime <= 0) or (AJob = INVALID_HANDLE_VALUE) then
    raise EArgumentException.Create('Process identity/job handle');
  Result := Default(TNativeProcessJobSnapshot);
  Result.Identity := AIdentity;
  Result.IdentityStatus := JobStatus(FBackend.OpenProcess(AIdentity.ProcessId, Process));
  if Result.IdentityStatus.State <> TNativeJobState.Available then Exit;
  if (Process = 0) or (Process = INVALID_HANDLE_VALUE) then
  begin Result.IdentityStatus := JobStatus(ERROR_INVALID_HANDLE); Exit; end;
  try
    Result.IdentityStatus := JobStatus(FBackend.ReadIdentity(Process, Current));
    if Result.IdentityStatus.State <> TNativeJobState.Available then Exit;
    if (Current.ProcessId <> AIdentity.ProcessId) or (Current.CreateTime <> AIdentity.CreateTime) then
    begin Result.IdentityStatus.State := TNativeJobState.IdentityMismatch; Exit; end;
    Result.MembershipStatus := JobStatus(FBackend.IsInJob(Process, 0, IsMember));
    if Result.MembershipStatus.State = TNativeJobState.Available then
    begin
      Result.InAnyJob := IsMember;
      if AJob <> 0 then
      begin
        Result.SpecificMembershipStatus := JobStatus(FBackend.IsInJob(Process, AJob, IsMember));
        if Result.SpecificMembershipStatus.State = TNativeJobState.Available then
        begin
          Result.InSpecifiedJob := IsMember;
          if IsMember then
          begin
            Result.InAnyJob := True;
            Result.Scope := TNativeJobScope.CallerSuppliedJob;
            Result.Limits := CaptureJob(AJob);
          end
          else NoLimits(TNativeJobState.JobMismatch);
        end;
      end
      else if not Result.InAnyJob then NoLimits(TNativeJobState.NotInJob)
      else if AIdentity.ProcessId = GetCurrentProcessId then
      begin Result.Scope := TNativeJobScope.CurrentImmediateJob; Result.Limits := CaptureJob(0); end
      else NoLimits(TNativeJobState.JobHandleRequired);
    end;
    Error := FBackend.ReadIdentity(Process, Current);
    if (Error <> 0) or (Current.ProcessId <> AIdentity.ProcessId) or (Current.CreateTime <> AIdentity.CreateTime) then
    begin
      Result := Default(TNativeProcessJobSnapshot);
      Result.Identity := AIdentity;
      Result.IdentityStatus := JobStatus(Error);
      if Error = 0 then Result.IdentityStatus.State := TNativeJobState.IdentityMismatch;
      Exit;
    end;
    Result.Complete := (Result.MembershipStatus.State = TNativeJobState.Available) and
      ((Result.Limits.ExtendedStatus.State = TNativeJobState.NotInJob) or Result.Limits.Complete);
  finally FBackend.CloseProcess(Process); end;
end;

end.
