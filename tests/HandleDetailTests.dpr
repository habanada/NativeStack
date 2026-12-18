// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program HandleDetailTests;

{$APPTYPE CONSOLE}
{$B-}

uses
  Winapi.Windows, System.SysUtils, NativeProcesses.Processes, NativeProcesses.Handles,
  NativeProcesses.Objects, NativeProcesses.HandleDetails,
  NativeProcesses.HandleDetails.Protocol, NativeProcesses.HandleDetails.Query,
  NativeProcesses.HandleDetails.Isolated, NativeProcesses.NtApi.Types,
  NativeProcesses.NtApi.ObjectQuery;

type
  TFieldBackend = class(TInterfacedObject, INtObjectQuery)
  public
    Mode, Calls: Integer;
    function QueryObject(AHandle: THandle; AInfoClass: Cardinal; ABuffer: Pointer;
      ALength: Cardinal; out AReturnLength: Cardinal): TNtStatus;
    function GetBackendName: string;
  end;
  TBlockingNameBackend = class(TInterfacedObject, INtObjectQuery)
  private FReal: INtObjectQuery;
  public
    constructor Create;
    function QueryObject(AHandle: THandle; AInfoClass: Cardinal; ABuffer: Pointer;
      ALength: Cardinal; out AReturnLength: Cardinal): TNtStatus;
    function GetBackendName: string;
  end;
  TSource = class(TInterfacedObject, INativeHandleDetailSource)
  public
    Identity: TNativeProcessIdentity;
    Opens, Closes, Reads, Captures: Integer;
    ChangeAfter, FailCapture, ForeignRow: Boolean;
    function OpenProcess(AProcessId: NativeUInt; out AHandle: THandle): Cardinal;
    function ReadIdentity(AHandle: THandle; out AIdentity: TNativeProcessIdentity): Cardinal;
    function Capture(AProcessId: NativeUInt): TNativeHandleSnapshot;
    procedure CloseProcess(AHandle: THandle);
  end;
  TQuery = class(TInterfacedObject, INativeHandleDetailQuery)
  public
    Calls, DelayMs: Integer;
    RaiseFailure: Boolean;
    function Query(AProcess: THandle; AValue: NativeUInt; AResolveName: Boolean;
      ATimeoutMs: Cardinal): TNativeHandleDetail;
  end;

procedure Check(AValue: Boolean; const AMessage: string);
begin if not AValue then raise Exception.Create(AMessage); end;

function TextBytes(const AText: string): TBytes;
begin
  SetLength(Result, Length(AText) * 2);
  if Length(Result) <> 0 then Move(PWideChar(AText)^, Result[0], Length(Result));
end;

function TFieldBackend.GetBackendName: string;
begin Result := 'field fixture'; end;

function TFieldBackend.QueryObject(AHandle: THandle; AInfoClass: Cardinal; ABuffer: Pointer;
  ALength: Cardinal; out AReturnLength: Cardinal): TNtStatus;
var Name: TNtUnicodeString; Text: string;
begin
  Inc(Calls);
  AReturnLength := 0;
  case Mode of
    1: Exit(TNtStatus($C0000022));
    2: Exit(TNtStatus($C0000008));
    3: begin AReturnLength := 65537; Exit(NtStatusBufferTooSmall); end;
    4: if Calls = 1 then begin AReturnLength := 512; Exit(NtStatusInfoLengthMismatch); end;
  end;
  FillChar(ABuffer^, ALength, 0);
  if AInfoClass = 0 then
  begin
    AReturnLength := SizeOf(TNativeObjectBasicInfo);
    if ALength <> AReturnLength then Exit(NtStatusInfoLengthMismatch);
    Exit(0);
  end;
  Text := 'Named-' + #$00C4 + #$4E2D;
  Name := Default(TNtUnicodeString);
  Name.Length := Length(Text) * 2;
  Name.MaximumLength := Name.Length;
  Name.Buffer := PWideChar(NativeUInt(ABuffer) + SizeOf(Name));
  AReturnLength := SizeOf(Name) + Name.Length;
  if Mode = 5 then Name.Buffer := PWideChar(NativeUInt(ABuffer) + ALength + 2);
  if Mode = 6 then Name.Length := Name.Length - 1;
  if Mode = 7 then begin Name.Length := 0; Name.MaximumLength := 0; AReturnLength := SizeOf(Name); end;
  Move(PWideChar(Text)^, PByte(NativeUInt(ABuffer) + SizeOf(Name))^, Length(Text) * 2);
  Move(Name, ABuffer^, SizeOf(Name));
  Result := 0;
end;

constructor TBlockingNameBackend.Create;
begin inherited; FReal := TNtdllObjectQuery.Create; end;
function TBlockingNameBackend.GetBackendName: string;
begin Result := 'blocking name fixture'; end;
function TBlockingNameBackend.QueryObject(AHandle: THandle; AInfoClass: Cardinal;
  ABuffer: Pointer; ALength: Cardinal; out AReturnLength: Cardinal): TNtStatus;
begin
  if AInfoClass = 1 then Sleep(10000);
  Result := FReal.QueryObject(AHandle, AInfoClass, ABuffer, ALength, AReturnLength);
end;

function TSource.OpenProcess(AProcessId: NativeUInt; out AHandle: THandle): Cardinal;
begin Inc(Opens); AHandle := 123; Result := 0; end;
function TSource.ReadIdentity(AHandle: THandle; out AIdentity: TNativeProcessIdentity): Cardinal;
begin
  Inc(Reads); AIdentity := Identity;
  if ChangeAfter and (Reads >= 2) then Inc(AIdentity.CreateTime);
  Result := 0;
end;
function TSource.Capture(AProcessId: NativeUInt): TNativeHandleSnapshot;
var I: Integer;
begin
  Inc(Captures);
  if FailCapture then raise EArgumentException.Create('Snapshot fixture');
  Result := Default(TNativeHandleSnapshot);
  SetLength(Result.Handles, 3);
  for I := 0 to 2 do
  begin Result.Handles[I].ProcessId := Identity.ProcessId; Result.Handles[I].HandleValue := 4 + I * 4; end;
  if ForeignRow then Inc(Result.Handles[0].ProcessId);
end;
procedure TSource.CloseProcess(AHandle: THandle);
begin Check(AHandle = 123, 'Closed wrong process handle'); Inc(Closes); end;

function TQuery.Query(AProcess: THandle; AValue: NativeUInt; AResolveName: Boolean;
  ATimeoutMs: Cardinal): TNativeHandleDetail;
begin
  Check((AProcess = 123) and (ATimeoutMs > 0) and (ATimeoutMs <= 500), 'Query contract');
  Inc(Calls);
  if RaiseFailure then raise EArgumentException.Create('Query fixture');
  if DelayMs <> 0 then Sleep(DelayMs);
  Result := Default(TNativeHandleDetail);
  Result.WorkerState := TNativeHandleWorkerState.Complete;
  Result.BasicStatus.State := TNativeHandleFieldState.Available;
  Result.TypeStatus.State := TNativeHandleFieldState.Available;
  Result.TypeName := 'Event';
  Result.NameStatus.State := TNativeHandleFieldState.Skipped;
end;

procedure TestFields;
var Backend: INtObjectQuery; Mock: TFieldBackend; Bytes: TBytes; S: TNativeHandleFieldStatus;
begin
  Mock := TFieldBackend.Create; Backend := Mock;
  S := QueryNativeHandleField(Backend, 123, 0, Bytes);
  Check((S.State = TNativeHandleFieldState.Available) and (Length(Bytes) = 56) and
    (Mock.Calls = 1), 'Exact basic information buffer size');
  S := QueryNativeHandleField(Backend, 123, 2, Bytes);
  Check((S.State = TNativeHandleFieldState.Available) and
    (Length(Bytes) = Length('Named-' + #$00C4 + #$4E2D) * 2), 'Unicode object field');
  Mock.Mode := 1;
  S := QueryNativeHandleField(Backend, 123, 2, Bytes);
  Check((S.State = TNativeHandleFieldState.AccessDenied) and (S.NtStatus = $C0000022) and
    (Length(Bytes) = 0), 'Access denial lost');
  Mock.Mode := 2;
  S := QueryNativeHandleField(Backend, 123, 2, Bytes);
  Check(S.State = TNativeHandleFieldState.Gone, 'Closed handle state');
  Mock.Mode := 3; Mock.Calls := 0;
  S := QueryNativeHandleField(Backend, 123, 2, Bytes);
  Check((S.State = TNativeHandleFieldState.Malformed) and (Mock.Calls = 1), 'Unbounded required size');
  Mock.Mode := 4; Mock.Calls := 0;
  S := QueryNativeHandleField(Backend, 123, 0, Bytes);
  Check((S.State = TNativeHandleFieldState.Malformed) and (Mock.Calls = 1) and
    (S.NtStatus = Cardinal(NtStatusInfoLengthMismatch)) and (Length(Bytes) = 0),
    'Fixed basic information query was resized');
  Mock.Mode := 4; Mock.Calls := 0;
  S := QueryNativeHandleField(Backend, 123, 2, Bytes);
  Check((S.State = TNativeHandleFieldState.Available) and (Mock.Calls = 2), 'Bounded resize');
  Mock.Mode := 5;
  S := QueryNativeHandleField(Backend, 123, 2, Bytes);
  Check(S.State = TNativeHandleFieldState.Malformed, 'Foreign pointer accepted');
  Mock.Mode := 6;
  S := QueryNativeHandleField(Backend, 123, 2, Bytes);
  Check(S.State = TNativeHandleFieldState.Malformed, 'Odd UTF16 accepted');
  Mock.Mode := 7;
  S := QueryNativeHandleField(Backend, 123, 1, Bytes);
  Check(S.State = TNativeHandleFieldState.Unnamed, 'Unnamed is a failure');
  S := QueryNativeHandleField(Backend, 123, 2, Bytes);
  Check(S.State = TNativeHandleFieldState.Malformed, 'Empty type accepted');
end;

procedure TestProtocol;
var S: TNativeHandleFieldStatus; Detail: TNativeHandleDetail; Header: TNativeHandleFrame;
  Bytes, First, Frame, Payload: TBytes; Stages, Offset: Integer; Text: string;
begin
  Check((SizeOf(TNativeHandleFrame) = 32) and (SizeOf(TNativeHandleRequest) = 24) and
    (SizeOf(TNativeObjectBasicInfo) = 56), 'Wire ABI');
  S := Default(TNativeHandleFieldStatus); S.State := TNativeHandleFieldState.Available;
  SetLength(Payload, SizeOf(TNativeObjectBasicInfo));
  First := NativeHandleFrame(1, 42, S, Payload);
  Bytes := Copy(First);
  Text := 'Event-' + #$00C4 + #$4E2D;
  Frame := NativeHandleFrame(2, 42, S, TextBytes(Text));
  Offset := Length(Bytes); SetLength(Bytes, Offset + Length(Frame)); Move(Frame[0], Bytes[Offset], Length(Frame));
  Detail := Default(TNativeHandleDetail);
  Check(ParseNativeHandleFrames(Bytes, 42, Detail, Stages) and (Stages = 2) and
    (Detail.TypeName = Text), 'Partial response Unicode');
  S.State := TNativeHandleFieldState.Skipped;
  Frame := NativeHandleFrame(3, 42, S, nil);
  Offset := Length(Bytes); SetLength(Bytes, Offset + Length(Frame)); Move(Frame[0], Bytes[Offset], Length(Frame));
  Check(ParseNativeHandleFrames(Bytes, 42, Detail, Stages) and (Stages = 3), 'Complete frame stream');
  Check(not ParseNativeHandleFrames(Bytes, 43, Detail, Stages), 'Wrong request id accepted');
  SetLength(Bytes, Length(Bytes) + 1);
  Check(not ParseNativeHandleFrames(Bytes, 42, Detail, Stages), 'Trailing response accepted');
  Bytes := Copy(First); Move(Bytes[0], Header, SizeOf(Header));
  Header.PayloadBytes := NativeHandleMaxPayload + 1; Move(Header, Bytes[0], SizeOf(Header));
  Check(not ParseNativeHandleFrames(Bytes, 42, Detail, Stages), 'Oversized frame accepted');
  Bytes := Copy(First); Move(Bytes[0], Header, SizeOf(Header));
  Header.Stage := 2; Move(Header, Bytes[0], SizeOf(Header));
  Check(not ParseNativeHandleFrames(Bytes, 42, Detail, Stages), 'Out-of-order frame accepted');
  Bytes := Copy(First, 0, Length(First) - 1);
  Detail := Default(TNativeHandleDetail);
  Check(ParseNativeHandleFrames(Bytes, 42, Detail, Stages) and (Stages = 0) and
    (Detail.BasicStatus.State = TNativeHandleFieldState.NotQueried), 'Truncated frame exposed');
end;

procedure TestCapture;
var Source: INativeHandleDetailSource; Query: INativeHandleDetailQuery;
  Mock: TSource; Q: TQuery; Inspector: TNativeHandleDetailInspector;
  Identity: TNativeProcessIdentity; Options: TNativeHandleDetailOptions; Snapshot: TNativeHandleDetailSnapshot;
begin
  Mock := TSource.Create; Source := Mock; Q := TQuery.Create; Query := Q;
  Identity := Default(TNativeProcessIdentity); Identity.ProcessId := 42; Identity.CreateTime := 123456;
  Mock.Identity := Identity;
  Inspector := TNativeHandleDetailInspector.Create(Source, Query);
  try
    Options := TNativeHandleDetailOptions.Default;
    Snapshot := Inspector.Capture(Identity, Options, TArray<NativeUInt>.Create(8));
    Check(Snapshot.Complete and (Length(Snapshot.Items) = 1) and
      Snapshot.Items[0].SnapshotAssociationProvisional and (Mock.Closes = 1), 'Selected capture/ownership');
    Snapshot := Inspector.Capture(Identity, Options, TArray<NativeUInt>.Create(99));
    Check(not Snapshot.Complete and (Snapshot.MissingSelections = 1), 'Missing selection accepted');
    Options.MaxHandles := 1;
    Snapshot := Inspector.Capture(Identity, Options);
    Check((Snapshot.State = TNativeHandleCaptureState.Truncated) and not Snapshot.Complete and
      (Length(Snapshot.Items) = 1), 'Handle cap ignored');
    Options.MaxHandles := 3; Options.QueryBudgetMs := 20; Q.DelayMs := 30;
    Snapshot := Inspector.Capture(Identity, Options);
    Check((Snapshot.State = TNativeHandleCaptureState.BudgetExpired) and not Snapshot.Complete and
      (Length(Snapshot.Items) = 1), 'Query phase budget ignored');
    Options := TNativeHandleDetailOptions.Default; Q.DelayMs := 0;
    Mock.Reads := 0; Mock.ChangeAfter := True;
    Snapshot := Inspector.Capture(Identity, Options);
    Check((Snapshot.State = TNativeHandleCaptureState.IdentityMismatch) and
      (Length(Snapshot.Items) = 0), 'Changed generation exposed');
    Mock.ChangeAfter := False; Inc(Mock.Identity.CreateTime); Q.Calls := 0;
    Snapshot := Inspector.Capture(Identity, Options);
    Check((Snapshot.State = TNativeHandleCaptureState.IdentityMismatch) and (Q.Calls = 0), 'Wrong generation queried');
    Mock.Identity := Identity; Mock.FailCapture := True;
    Snapshot := Inspector.Capture(Identity, Options);
    Check((Snapshot.State = TNativeHandleCaptureState.Failed) and (Mock.Opens = Mock.Closes), 'Snapshot failure leaked process');
    Mock.FailCapture := False; Mock.ForeignRow := True;
    Snapshot := Inspector.Capture(Identity, Options);
    Check((Snapshot.State = TNativeHandleCaptureState.Failed) and (Length(Snapshot.Items) = 0), 'Foreign PID accepted');
    Mock.ForeignRow := False; Q.RaiseFailure := True;
    try
      Inspector.Capture(Identity, Options);
      raise Exception.Create('Query exception swallowed');
    except on E: EArgumentException do ; end;
    Check(Mock.Opens = Mock.Closes, 'Query exception leaked process');
  finally Inspector.Free; end;
end;

procedure TestIsolation;
var Query: INativeHandleDetailQuery; Item: TNativeHandleDetail; Event: THandle;
  Started: UInt64;
begin
  Event := CreateEventW(nil, True, False, nil);
  Check(Event <> 0, 'Fixture event');
  try
    Query := TNativeIsolatedHandleQuery.Create(ParamStr(0), '--test-worker-block-name');
    Started := GetTickCount64;
    Item := Query.Query(GetCurrentProcess, Event, True, 2000);
    Check((Item.WorkerState = TNativeHandleWorkerState.TimedOut) and
      (Item.BasicStatus.State = TNativeHandleFieldState.Available) and
      (Item.TypeStatus.State = TNativeHandleFieldState.Available) and (Item.TypeName = 'Event') and
      (Item.NameStatus.State = TNativeHandleFieldState.Timeout) and not Item.CleanupPending,
      'Timeout did not preserve completed basic/type fields');
    Check(GetTickCount64 - Started < 5000, 'Worker timeout not bounded');
    Check(SetEvent(Event), 'Timeout closed original source handle');
    Item := Query.Query(GetCurrentProcess, Event, False, 2000);
    Check((Item.WorkerState = TNativeHandleWorkerState.Complete) and
      (Item.NameStatus.State = TNativeHandleFieldState.Skipped) and not Item.CleanupPending,
      'Worker restart/names opt-out');
    Query := TNativeIsolatedHandleQuery.Create(ParamStr(0));
    Item := Query.Query(GetCurrentProcess, Event, True, 2000);
    Check((Item.WorkerState = TNativeHandleWorkerState.Complete) and
      (Item.NameStatus.State = TNativeHandleFieldState.Unnamed), 'Unnamed event native query');
    Item := Query.Query(GetCurrentProcess, High(NativeUInt), True, 2000);
    Check((Item.WorkerState = TNativeHandleWorkerState.Failed) and
      (Item.BasicStatus.State = TNativeHandleFieldState.Gone), 'Pseudo handle accepted');
    Check(SetEvent(Event), 'Worker closed original source handle');
  finally CloseHandle(Event); end;
end;

procedure TestRemoteOwner;
var ProcessInfo: TProcessInformation; Startup: TStartupInfoW; Command, Name: string;
  Event, RemoteHandle: THandle; Query: INativeHandleDetailQuery; Item: TNativeHandleDetail;
begin
  ProcessInfo := Default(TProcessInformation);
  Startup := Default(TStartupInfoW); Startup.cb := SizeOf(Startup);
  Command := '"' + ParamStr(0) + '" --test-handle-owner';
  UniqueString(Command);
  Name := 'Local\NativeStackRemote_' + IntToStr(GetCurrentProcessId) + '_' + IntToStr(GetTickCount64);
  Event := CreateEventW(nil, True, False, PWideChar(Name));
  Check(Event <> 0, 'Remote-owner event');
  try
    // The controlled target remains suspended and executes no application code.
    Check(CreateProcessW(PWideChar(ParamStr(0)), PWideChar(Command), nil, nil, False,
      CREATE_SUSPENDED or CREATE_NO_WINDOW, nil, nil, Startup, ProcessInfo), 'Remote owner creation');
    try
      RemoteHandle := 0;
      Check(DuplicateHandle(GetCurrentProcess, Event, ProcessInfo.hProcess, @RemoteHandle,
        0, False, DUPLICATE_SAME_ACCESS), 'Remote owner duplication');
      Query := TNativeIsolatedHandleQuery.Create(ParamStr(0));
      Item := Query.Query(ProcessInfo.hProcess, RemoteHandle, True, 2000);
      Check((Item.WorkerState = TNativeHandleWorkerState.Complete) and (Item.TypeName = 'Event') and
        (Item.NameStatus.State = TNativeHandleFieldState.Available) and
        (Pos(ExtractFileName(Name), Item.ObjectName) <> 0), 'Remote source process not inspected');
      Check(SetEvent(Event), 'Remote query closed source object');
    finally
      TerminateProcess(ProcessInfo.hProcess, 0);
      try Check(WaitForSingleObject(ProcessInfo.hProcess, 5000) = WAIT_OBJECT_0, 'Remote owner cleanup');
      finally CloseHandle(ProcessInfo.hThread); CloseHandle(ProcessInfo.hProcess); end;
    end;
  finally CloseHandle(Event); end;
end;

begin
  if (ParamCount = 1) and ((ParamStr(1) = '--worker') or (ParamStr(1) = '--test-worker-block-name')) then
  begin
    try
      if ParamStr(1) = '--worker' then RunNativeHandleWorker
      else RunNativeHandleWorker(TBlockingNameBackend.Create);
    except ExitCode := 1; end;
  end
  else if ParamCount <> 0 then ExitCode := 1
  else
  try
    TestFields; TestProtocol; TestCapture; TestIsolation; TestRemoteOwner;
    Writeln('PASS: handle fields, wire bounds, identity, remote ownership, isolated timeout and restart');
  except
    on E: Exception do begin Writeln(ErrOutput, 'FAIL: ', E.Message); ExitCode := 1; end;
  end;
end.
