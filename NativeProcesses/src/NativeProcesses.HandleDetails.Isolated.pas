// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeProcesses.HandleDetails.Isolated;

interface

{$B-}
{$ALIGN 8}

uses
  Winapi.Windows, System.SysUtils, System.SyncObjs, NativeProcesses.HandleDetails;

type
  TNativeIsolatedHandleQuery = class(TInterfacedObject, INativeHandleDetailQuery)
  private
    FWorkerPath, FWorkerSwitch: string;
    FLock: TCriticalSection;
    FProcess, FJob: THandle;
    function Reap: Boolean;
    procedure StopWorker;
  public
    constructor Create(const AWorkerPath: string; const AWorkerSwitch: string = '--worker');
    destructor Destroy; override;
    function Query(AProcess: THandle; AValue: NativeUInt; AResolveName: Boolean;
      ATimeoutMs: Cardinal): TNativeHandleDetail;
  end;

implementation

uses
  NativeProcesses.HandleDetails.Protocol;

type
  TNativeHandleStartupEx = record
    Startup: TStartupInfoW;
    Attributes: PProcThreadAttributeList;
  end;

// The RTL declaration requires a non-nil final var argument, but the SDK
// requires NULL for both reserved pointers on UpdateProcThreadAttribute.
function NativeHandleUpdateAttribute(AList: PProcThreadAttributeList; AFlags: DWORD;
  AAttribute: NativeUInt; AValue: Pointer; ASize: NativeUInt;
  APrevious, AReturnSize: Pointer): BOOL; stdcall;
  external 'kernel32.dll' name 'UpdateProcThreadAttribute';

var
  GHandleRequestSequence: Int64;

procedure CloseOwned(var AHandle: THandle);
begin
  if (AHandle <> 0) and (AHandle <> INVALID_HANDLE_VALUE) then CloseHandle(AHandle);
  AHandle := 0;
end;

constructor TNativeIsolatedHandleQuery.Create(const AWorkerPath, AWorkerSwitch: string);
var Ch: Char;
begin
  inherited Create;
  if (AWorkerPath = '') or (Pos(#0, AWorkerPath) <> 0) or (Pos('"', AWorkerPath) <> 0) or
    (AWorkerSwitch = '') then raise EArgumentException.Create('Handle worker path/switch');
  for Ch in AWorkerSwitch do
    if not CharInSet(Ch, ['a'..'z', 'A'..'Z', '0'..'9', '-']) then
      raise EArgumentException.Create('Handle worker switch must be one plain argument');
  FWorkerPath := ExpandFileName(AWorkerPath);
  FWorkerSwitch := AWorkerSwitch;
  FLock := TCriticalSection.Create;
end;

function TNativeIsolatedHandleQuery.Reap: Boolean;
begin
  Result := FProcess = 0;
  if not Result and (WaitForSingleObject(FProcess, 0) = WAIT_OBJECT_0) then
  begin CloseOwned(FProcess); CloseOwned(FJob); Result := True; end;
end;

procedure TNativeIsolatedHandleQuery.StopWorker;
begin
  if FProcess = 0 then begin CloseOwned(FJob); Exit; end;
  if not Reap then
  begin
    if FJob <> 0 then TerminateJobObject(FJob, ERROR_TIMEOUT);
    TerminateProcess(FProcess, ERROR_TIMEOUT);
    WaitForSingleObject(FProcess, 100);
    Reap;
  end;
end;

destructor TNativeIsolatedHandleQuery.Destroy;
begin
  StopWorker;
  // Job close requests termination even when driver IO is still completing.
  CloseOwned(FJob);
  CloseOwned(FProcess);
  FLock.Free;
  inherited;
end;

function TNativeIsolatedHandleQuery.Query(AProcess: THandle; AValue: NativeUInt;
  AResolveName: Boolean; ATimeoutMs: Cardinal): TNativeHandleDetail;
var
  Started, Deadline: UInt64;
  InputRead, InputWrite, OutputRead, OutputWrite: THandle;
  PipeHandles: array[0..1] of THandle;
  Security: TSecurityAttributes;
  Startup: TNativeHandleStartupEx;
  ProcessInfo: TProcessInformation;
  JobInfo: TJobObjectExtendedLimitInformation;
  Attributes, Bytes: TBytes;
  AttributeSize: NativeUInt;
  TargetHandle: THandle;
  Initialized, StartedWorker, Exited: Boolean;
  Request: TNativeHandleRequest;
  Command: string;
  Available, ReadCount, Written, ExitCode: DWORD;
  Total, Stages: Integer;
  Block: array[0..4095] of Byte;
  State: TNativeHandleFieldState;

  procedure Fail(AError: Cardinal);
  begin
    Result.WorkerState := TNativeHandleWorkerState.Failed;
    Result.WorkerError := AError;
    if Result.WorkerError = 0 then Result.WorkerError := ERROR_GEN_FAILURE;
  end;

  procedure CompletePending(var AStatus: TNativeHandleFieldStatus);
  begin
    if AStatus.State = TNativeHandleFieldState.NotQueried then
    begin AStatus.State := State; AStatus.Win32Error := Result.WorkerError; end;
  end;

begin
  if (SizeOf(Pointer) <> 8) or (SizeOf(Startup) <> 112) or (SizeOf(JobInfo) <> 144) then
    raise ENotSupportedException.Create('Handle isolation requires the Win64 startup/job ABI');
  if (ATimeoutMs = 0) or (ATimeoutMs > 10000) then
    raise EArgumentOutOfRangeException.Create('Handle query deadline');
  Result := Default(TNativeHandleDetail);
  Started := GetTickCount64;
  if not FLock.TryEnter then
  begin
    Result.WorkerState := TNativeHandleWorkerState.Busy;
    Result.BasicStatus.State := TNativeHandleFieldState.Busy;
    Result.TypeStatus.State := TNativeHandleFieldState.Busy;
    Result.NameStatus.State := TNativeHandleFieldState.Busy;
    if not AResolveName then Result.NameStatus.State := TNativeHandleFieldState.Skipped;
    Exit;
  end;
  InputRead := 0; InputWrite := 0; OutputRead := 0; OutputWrite := 0;
  ProcessInfo := Default(TProcessInformation);
  Startup := Default(TNativeHandleStartupEx);
  Initialized := False;
  StartedWorker := False;
  try
    if not Reap then
    begin Result.WorkerState := TNativeHandleWorkerState.Busy; Result.CleanupPending := True; Exit; end;
    if (AProcess = 0) or (AValue = 0) or (AValue >= High(NativeUInt) - 16) then
    begin Fail(ERROR_INVALID_HANDLE); Exit; end;
    Security := Default(TSecurityAttributes);
    Security.nLength := SizeOf(Security);
    Security.bInheritHandle := True;
    if not CreatePipe(InputRead, InputWrite, @Security, 4096) then begin Fail(GetLastError); Exit; end;
    if not CreatePipe(OutputRead, OutputWrite, @Security, 4096) then begin Fail(GetLastError); Exit; end;
    if not SetHandleInformation(InputWrite, HANDLE_FLAG_INHERIT, 0) or
      not SetHandleInformation(OutputRead, HANDLE_FLAG_INHERIT, 0) then begin Fail(GetLastError); Exit; end;
    AttributeSize := 0;
    InitializeProcThreadAttributeList(nil, 1, 0, AttributeSize);
    if (AttributeSize = 0) or (AttributeSize > 65536) then begin Fail(ERROR_INVALID_DATA); Exit; end;
    SetLength(Attributes, AttributeSize);
    Startup.Attributes := PProcThreadAttributeList(@Attributes[0]);
    if not InitializeProcThreadAttributeList(Startup.Attributes, 1, 0, AttributeSize) then
    begin Fail(GetLastError); Exit; end;
    Initialized := True;
    PipeHandles[0] := InputRead;
    PipeHandles[1] := OutputWrite;
    if not NativeHandleUpdateAttribute(Startup.Attributes, 0, $00020002, @PipeHandles[0], SizeOf(PipeHandles), nil, nil) then
    begin Fail(GetLastError); Exit; end;
    Startup.Startup.cb := SizeOf(Startup);
    Startup.Startup.dwFlags := STARTF_USESTDHANDLES;
    Startup.Startup.hStdInput := InputRead;
    Startup.Startup.hStdOutput := OutputWrite;
    Startup.Startup.hStdError := OutputWrite;
    FJob := CreateJobObjectW(nil, nil);
    if FJob = 0 then begin Fail(GetLastError); Exit; end;
    JobInfo := Default(TJobObjectExtendedLimitInformation);
    JobInfo.BasicLimitInformation.LimitFlags := JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE or JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
    JobInfo.BasicLimitInformation.ActiveProcessLimit := 1;
    if not SetInformationJobObject(FJob, JobObjectExtendedLimitInformation, @JobInfo, SizeOf(JobInfo)) then
    begin Fail(GetLastError); Exit; end;
    Command := '"' + FWorkerPath + '" ' + FWorkerSwitch;
    UniqueString(Command);
    if not CreateProcessW(PWideChar(FWorkerPath), PWideChar(Command), nil, nil, True,
      CREATE_SUSPENDED or CREATE_NO_WINDOW or EXTENDED_STARTUPINFO_PRESENT, nil, nil,
      Startup.Startup, ProcessInfo) then begin Fail(GetLastError); Exit; end;
    FProcess := ProcessInfo.hProcess;
    StartedWorker := True;
    if not AssignProcessToJobObject(FJob, FProcess) then begin Fail(GetLastError); Exit; end;
    Request := Default(TNativeHandleRequest);
    Request.Magic := NativeHandleWireMagic;
    Request.Version := NativeHandleWireVersion;
    Request.RequestId := UInt64(TInterlocked.Increment(GHandleRequestSequence));
    if AResolveName then Request.Flags := 1;
    // Duplicate directly into the disposable worker. Never close the source handle.
    TargetHandle := 0;
    if not DuplicateHandle(AProcess, THandle(AValue), FProcess, @TargetHandle, 0, False, DUPLICATE_SAME_ACCESS) then
    begin Fail(GetLastError); Exit; end;
    Request.HandleValue := UInt64(TargetHandle);
    if not WriteFile(InputWrite, Request, SizeOf(Request), Written, nil) or (Written <> SizeOf(Request)) then
    begin Fail(GetLastError); Exit; end;
    CloseOwned(InputRead);
    CloseOwned(OutputWrite);
    CloseOwned(InputWrite);
    if ResumeThread(ProcessInfo.hThread) = High(Cardinal) then begin Fail(GetLastError); Exit; end;
    CloseOwned(ProcessInfo.hThread);
    Deadline := Started + ATimeoutMs;
    repeat
      Exited := WaitForSingleObject(FProcess, 0) = WAIT_OBJECT_0;
      Available := 0;
      if not PeekNamedPipe(OutputRead, nil, 0, nil, @Available, nil) then
      begin
        if GetLastError <> ERROR_BROKEN_PIPE then begin Fail(GetLastError); Break; end;
        // EOF can precede process exit. Wait within the same deadline.
        if Exited then Break;
      end;
      if Available <> 0 then
      begin
        if Available > SizeOf(Block) then Available := SizeOf(Block);
        if not ReadFile(OutputRead, Block[0], Available, ReadCount, nil) then begin Fail(GetLastError); Break; end;
        if ReadCount = 0 then begin Fail(ERROR_BROKEN_PIPE); Break; end;
        Total := Length(Bytes);
        if ReadCount > Cardinal(NativeHandleMaxReply - Total) then
        begin Result.WorkerState := TNativeHandleWorkerState.Malformed; Result.WorkerError := ERROR_INVALID_DATA; Break; end;
        SetLength(Bytes, Total + Integer(ReadCount));
        Move(Block[0], Bytes[Total], ReadCount);
      end
      else if Exited then Break;
      if GetTickCount64 >= Deadline then
      begin Result.WorkerState := TNativeHandleWorkerState.TimedOut; Result.WorkerError := ERROR_TIMEOUT; Break; end;
      if Available = 0 then Sleep(1);
    until False;
    if not ParseNativeHandleFrames(Bytes, Request.RequestId, Result, Stages) then
    begin Result.WorkerState := TNativeHandleWorkerState.Malformed; Result.WorkerError := ERROR_INVALID_DATA; end
    else if Result.WorkerState = TNativeHandleWorkerState.NotStarted then
    begin
      if (WaitForSingleObject(FProcess, 0) = WAIT_OBJECT_0) and GetExitCodeProcess(FProcess, ExitCode) then
      begin
        if (Stages = 3) and (ExitCode = 0) then Result.WorkerState := TNativeHandleWorkerState.Complete
        else Fail(ERROR_INVALID_DATA);
      end
      else Fail(ERROR_GEN_FAILURE);
    end;
  finally
    if Initialized then DeleteProcThreadAttributeList(Startup.Attributes);
    if StartedWorker then StopWorker else if FProcess = 0 then CloseOwned(FJob);
    Result.CleanupPending := FProcess <> 0;
    CloseOwned(ProcessInfo.hThread);
    CloseOwned(InputRead); CloseOwned(InputWrite); CloseOwned(OutputRead); CloseOwned(OutputWrite);
    State := TNativeHandleFieldState.Failed;
    case Result.WorkerState of
      TNativeHandleWorkerState.TimedOut: State := TNativeHandleFieldState.Timeout;
      TNativeHandleWorkerState.Busy: State := TNativeHandleFieldState.Busy;
      TNativeHandleWorkerState.Malformed: State := TNativeHandleFieldState.Malformed;
    else
      if Result.WorkerError = ERROR_ACCESS_DENIED then State := TNativeHandleFieldState.AccessDenied
      else if Result.WorkerError = ERROR_INVALID_HANDLE then State := TNativeHandleFieldState.Gone;
    end;
    if not AResolveName and (Result.NameStatus.State = TNativeHandleFieldState.NotQueried) then
      Result.NameStatus.State := TNativeHandleFieldState.Skipped;
    CompletePending(Result.BasicStatus); CompletePending(Result.TypeStatus); CompletePending(Result.NameStatus);
    Result.ElapsedMs := GetTickCount64 - Started;
    FLock.Release;
  end;
end;

end.
