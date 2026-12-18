// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program HandleInspect;

{$APPTYPE CONSOLE}
{$B-}

uses
  Winapi.Windows, System.SysUtils, System.TypInfo,
  NativeProcesses.Processes, NativeProcesses.HandleDetails,
  NativeProcesses.HandleDetails.Isolated;

function StateText(AState: TNativeHandleFieldState): string;
begin Result := GetEnumName(TypeInfo(TNativeHandleFieldState), Ord(AState)); end;

function SafeText(const AText: string): string;
var Ch: Char;
begin
  Result := '';
  for Ch in AText do
    if Ord(Ch) < 32 then Result := Result + '\x' + IntToHex(Ord(Ch), 2)
    else Result := Result + Ch;
end;

procedure Require(AValue: Boolean; const AMessage: string);
begin if not AValue then raise Exception.Create(AMessage); end;

procedure Run;
var
  Source: INativeHandleDetailSource;
  Query: INativeHandleDetailQuery;
  Inspector: TNativeHandleDetailInspector;
  Identity: TNativeProcessIdentity;
  Options: TNativeHandleDetailOptions;
  Snapshot: TNativeHandleDetailSnapshot;
  Item: TNativeHandleDetail;
  Selected: TArray<NativeUInt>;
  Process, Event, FileHandle: THandle;
  ProcessId: UInt64;
  EventName: string;
  I: Integer;
  SelfTest, SawEvent, SawFile: Boolean;
begin
  SelfTest := False;
  for I := 1 to ParamCount do if ParamStr(I) = '--self-test' then SelfTest := True;
  ProcessId := GetCurrentProcessId;
  Options := TNativeHandleDetailOptions.Default;
  for I := 1 to ParamCount do
    if ParamStr(I) = '--names' then Options.ResolveNames := True
    else if ParamStr(I) <> '--self-test' then
    begin
      if SelfTest or not TryStrToUInt64(ParamStr(I), ProcessId) or
        (ProcessId = 0) or (ProcessId > High(Cardinal)) then
        raise EArgumentException.Create('Usage: HandleInspect [PID] [--names] | --self-test');
    end;
  Source := TWin32HandleDetailSource.Create;
  Query := TNativeIsolatedHandleQuery.Create(ExtractFilePath(ParamStr(0)) + 'HandleQueryWorker.exe');
  Inspector := TNativeHandleDetailInspector.Create(Source, Query);
  Event := 0; FileHandle := INVALID_HANDLE_VALUE;
  try
    if SelfTest then
    begin
      Options.ResolveNames := True;
      Options.QueryTimeoutMs := 2000;
      EventName := 'Local\NativeStackHandle_' + IntToStr(GetCurrentProcessId) + '_' + IntToStr(GetTickCount64);
      Event := CreateEventW(nil, True, False, PWideChar(EventName));
      Require(Event <> 0, 'Controlled event creation failed');
      FileHandle := CreateFileW(PWideChar(ParamStr(0)), GENERIC_READ,
        FILE_SHARE_READ or FILE_SHARE_WRITE or FILE_SHARE_DELETE, nil, OPEN_EXISTING, 0, 0);
      Require(FileHandle <> INVALID_HANDLE_VALUE, 'Controlled file open failed');
      Selected := TArray<NativeUInt>.Create(Event, FileHandle);
    end;
    Require(Source.OpenProcess(NativeUInt(ProcessId), Process) = 0, 'Process open failed');
    try Require(Source.ReadIdentity(Process, Identity) = 0, 'Process identity unavailable');
    finally Source.CloseProcess(Process); end;
    Snapshot := Inspector.Capture(Identity, Options, Selected);
    Writeln('PID=', Identity.ProcessId, ' createTime=', Identity.CreateTime,
      ' state=', GetEnumName(TypeInfo(TNativeHandleCaptureState), Ord(Snapshot.State)),
      ' complete=', BoolToStr(Snapshot.Complete, True), ' count=', Length(Snapshot.Items),
      ' missingSelections=', Snapshot.MissingSelections, ' error=', Snapshot.ErrorCode);
    SawEvent := False; SawFile := False;
    for Item in Snapshot.Items do
    begin
      Writeln('handle=0x', IntToHex(Item.Snapshot.HandleValue, 16),
        ' snapshotAccess=0x', IntToHex(Item.Snapshot.GrantedAccess, 8),
        ' basic=', StateText(Item.BasicStatus.State),
        ' access=0x', IntToHex(Item.Basic.GrantedAccess, 8),
        ' handleCount=', Item.Basic.HandleCount, ' pointerCount=', Item.Basic.PointerCount,
        ' type=', StateText(Item.TypeStatus.State), ' typeName=', SafeText(Item.TypeName),
        ' name=', StateText(Item.NameStatus.State), ' objectName=', SafeText(Item.ObjectName),
        ' basicNt=0x', IntToHex(Item.BasicStatus.NtStatus, 8),
        ' typeNt=0x', IntToHex(Item.TypeStatus.NtStatus, 8),
        ' nameNt=0x', IntToHex(Item.NameStatus.NtStatus, 8),
        ' worker=', GetEnumName(TypeInfo(TNativeHandleWorkerState), Ord(Item.WorkerState)),
        ' error=', Item.WorkerError, ' cleanupPending=', BoolToStr(Item.CleanupPending, True),
        ' provisional=', BoolToStr(Item.SnapshotAssociationProvisional, True), ' ms=', Item.ElapsedMs);
      if Item.Snapshot.HandleValue = Event then
        SawEvent := (Item.TypeName = 'Event') and (Pos(ExtractFileName(EventName), Item.ObjectName) <> 0);
      if Item.Snapshot.HandleValue = FileHandle then
        SawFile := (Item.TypeName = 'File') and
          (Pos(LowerCase(ExtractFileName(ParamStr(0))), LowerCase(Item.ObjectName)) <> 0);
    end;
    if SelfTest then
    begin
      Require(Snapshot.Complete and (Length(Snapshot.Items) = 2) and SawEvent and SawFile,
        'Controlled event/file details incomplete');
      Require(SetEvent(Event), 'Original source event was closed');
      Writeln('PASS: isolated event/file details, names, identity and source ownership');
    end
    else if Snapshot.State in [TNativeHandleCaptureState.Failed, TNativeHandleCaptureState.IdentityMismatch] then
      ExitCode := 1;
  finally
    if FileHandle <> INVALID_HANDLE_VALUE then CloseHandle(FileHandle);
    if Event <> 0 then CloseHandle(Event);
    Inspector.Free;
  end;
end;

begin
  try
    SetTextCodePage(Output, CP_UTF8);
    Run;
  except
    on E: Exception do begin Writeln(ErrOutput, 'FAIL: ', E.Message); ExitCode := 1; end;
  end;
end.
