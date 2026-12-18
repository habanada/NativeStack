// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeProcesses.HandleDetails;

interface

{$SCOPEDENUMS ON}
{$B-}

uses
  Winapi.Windows, System.SysUtils, System.Generics.Collections, NativeProcesses.Processes, NativeProcesses.Handles,
  NativeProcesses.Objects, NativeProcesses.NtApi.Provider;

type
  TNativeHandleFieldState = (NotQueried, Available, Unnamed, Skipped, AccessDenied,
    Gone, Unsupported, Timeout, Failed, Malformed, Busy);
  TNativeHandleFieldStatus = record
    State: TNativeHandleFieldState;
    NtStatus: Cardinal;
    Win32Error: Cardinal;
  end;
  TNativeHandleWorkerState = (NotStarted, Complete, Failed, TimedOut, Busy, Malformed);
  TNativeHandleDetail = record
    Snapshot: TNativeSystemHandle;
    SnapshotAssociationProvisional: Boolean;
    BasicStatus, TypeStatus, NameStatus: TNativeHandleFieldStatus;
    Basic: TNativeObjectBasicInfo;
    TypeName, ObjectName: string;
    WorkerState: TNativeHandleWorkerState;
    WorkerError: Cardinal;
    CleanupPending: Boolean;
    ElapsedMs: UInt64;
  end;
  TNativeHandleDetailOptions = record
    ResolveNames: Boolean;
    MaxHandles: Integer;
    QueryTimeoutMs, QueryBudgetMs: Cardinal;
    class function Default: TNativeHandleDetailOptions; static;
    procedure Validate;
  end;
  TNativeHandleCaptureState = (Failed, Available, IdentityMismatch, BudgetExpired, Truncated);
  TNativeHandleDetailSnapshot = record
    Identity: TNativeProcessIdentity;
    CapturedTickMs: UInt64;
    State: TNativeHandleCaptureState;
    Complete: Boolean;
    ErrorCode: Cardinal;
    ErrorText: string;
    MissingSelections: Integer;
    Items: TArray<TNativeHandleDetail>;
  end;
  INativeHandleDetailSource = interface
    ['{15F810DD-C864-46E3-9E1A-A05C8D018BBD}']
    function OpenProcess(AProcessId: NativeUInt; out AHandle: THandle): Cardinal;
    function ReadIdentity(AHandle: THandle; out AIdentity: TNativeProcessIdentity): Cardinal;
    function Capture(AProcessId: NativeUInt): TNativeHandleSnapshot;
    procedure CloseProcess(AHandle: THandle);
  end;
  INativeHandleDetailQuery = interface
    ['{DB61D746-E363-4C32-A6F1-BA6EE308CE5F}']
    function Query(AProcess: THandle; AValue: NativeUInt; AResolveName: Boolean;
      ATimeoutMs: Cardinal): TNativeHandleDetail;
  end;
  TWin32HandleDetailSource = class(TInterfacedObject, INativeHandleDetailSource)
  private
    FEnumerator: TNativeHandleEnumerator;
  public
    constructor Create(const AProvider: INtSystemInformation = nil);
    destructor Destroy; override;
    function OpenProcess(AProcessId: NativeUInt; out AHandle: THandle): Cardinal;
    function ReadIdentity(AHandle: THandle; out AIdentity: TNativeProcessIdentity): Cardinal;
    function Capture(AProcessId: NativeUInt): TNativeHandleSnapshot;
    procedure CloseProcess(AHandle: THandle);
  end;
  TNativeHandleDetailInspector = class
  private
    FSource: INativeHandleDetailSource;
    FQuery: INativeHandleDetailQuery;
  public
    constructor Create(const ASource: INativeHandleDetailSource; const AQuery: INativeHandleDetailQuery);
    function Capture(const AIdentity: TNativeProcessIdentity; const AOptions: TNativeHandleDetailOptions;
      const ASelectedValues: TArray<NativeUInt> = nil): TNativeHandleDetailSnapshot;
  end;

implementation

uses
  NativeProcesses.NtApi.Ntdll;

class function TNativeHandleDetailOptions.Default: TNativeHandleDetailOptions;
begin
  Result.ResolveNames := False;
  Result.MaxHandles := 32;
  Result.QueryTimeoutMs := 500;
  Result.QueryBudgetMs := 5000;
end;

procedure TNativeHandleDetailOptions.Validate;
begin
  if (MaxHandles < 1) or (MaxHandles > 1024) or (QueryTimeoutMs < 20) or
    (QueryTimeoutMs > 10000) or (QueryBudgetMs < 20) or (QueryBudgetMs > 60000) then
    raise EArgumentOutOfRangeException.Create('Handle detail limits');
end;

constructor TWin32HandleDetailSource.Create(const AProvider: INtSystemInformation);
var Provider: INtSystemInformation;
begin
  inherited Create;
  Provider := AProvider;
  if Provider = nil then Provider := TNtdllSystemInformation.Create;
  FEnumerator := TNativeHandleEnumerator.Create(Provider);
end;

destructor TWin32HandleDetailSource.Destroy;
begin FEnumerator.Free; inherited; end;

function TWin32HandleDetailSource.OpenProcess(AProcessId: NativeUInt; out AHandle: THandle): Cardinal;
begin
  AHandle := 0;
  if (AProcessId = 0) or (AProcessId > High(Cardinal)) then Exit(ERROR_INVALID_PARAMETER);
  AHandle := Winapi.Windows.OpenProcess($0040 or $1000, False, Cardinal(AProcessId));
  if AHandle = 0 then Result := GetLastError else Result := 0;
end;

function TWin32HandleDetailSource.ReadIdentity(AHandle: THandle; out AIdentity: TNativeProcessIdentity): Cardinal;
var Created, Exited, Kernel, User: TFileTime;
begin
  AIdentity := Default(TNativeProcessIdentity);
  if not GetProcessTimes(AHandle, Created, Exited, Kernel, User) then Exit(GetLastError);
  if (Exited.dwLowDateTime <> 0) or (Exited.dwHighDateTime <> 0) then Exit(ERROR_PROCESS_ABORTED);
  AIdentity.ProcessId := GetProcessId(AHandle);
  if AIdentity.ProcessId = 0 then Exit(GetLastError);
  Move(Created, AIdentity.CreateTime, SizeOf(Created));
  Result := 0;
end;

function TWin32HandleDetailSource.Capture(AProcessId: NativeUInt): TNativeHandleSnapshot;
begin Result := FEnumerator.Capture(AProcessId); end;

procedure TWin32HandleDetailSource.CloseProcess(AHandle: THandle);
begin CloseHandle(AHandle); end;

constructor TNativeHandleDetailInspector.Create(const ASource: INativeHandleDetailSource;
  const AQuery: INativeHandleDetailQuery);
begin
  inherited Create;
  if ASource = nil then raise EArgumentNilException.Create('ASource');
  if AQuery = nil then raise EArgumentNilException.Create('AQuery');
  FSource := ASource;
  FQuery := AQuery;
end;

function TNativeHandleDetailInspector.Capture(const AIdentity: TNativeProcessIdentity;
  const AOptions: TNativeHandleDetailOptions; const ASelectedValues: TArray<NativeUInt>): TNativeHandleDetailSnapshot;
var
  Process: THandle;
  Current: TNativeProcessIdentity;
  Snapshot: TNativeHandleSnapshot;
  Row: TNativeSystemHandle;
  Value: NativeUInt;
  Selected, Found: Boolean;
  Deadline, Remaining, NowTick: UInt64;
  Timeout: Cardinal;
  Count: Integer;
  Selection: TDictionary<NativeUInt, Boolean>;
  Pair: TPair<NativeUInt, Boolean>;
begin
  AOptions.Validate;
  if (AIdentity.ProcessId = 0) or (AIdentity.CreateTime <= 0) or
    (AIdentity.ProcessId > High(Cardinal)) or (Length(ASelectedValues) > 1024) then
    raise EArgumentException.Create('Expected process identity/selection');
  Result := Default(TNativeHandleDetailSnapshot);
  Result.Identity := AIdentity;
  Result.ErrorCode := FSource.OpenProcess(AIdentity.ProcessId, Process);
  if Result.ErrorCode <> 0 then Exit;
  if (Process = 0) or (Process = INVALID_HANDLE_VALUE) then
  begin Result.ErrorCode := ERROR_INVALID_HANDLE; Exit; end;
  try
    Result.ErrorCode := FSource.ReadIdentity(Process, Current);
    if Result.ErrorCode <> 0 then Exit;
    if (Current.ProcessId <> AIdentity.ProcessId) or (Current.CreateTime <> AIdentity.CreateTime) then
    begin Result.State := TNativeHandleCaptureState.IdentityMismatch; Exit; end;
    try Snapshot := FSource.Capture(AIdentity.ProcessId);
    except
      on E: EOutOfMemory do raise;
      on E: Exception do
      begin Result.ErrorCode := ERROR_GEN_FAILURE; Result.ErrorText := E.Message; Exit; end;
    end;
    Result.CapturedTickMs := Snapshot.CapturedTickMs;
    Result.State := TNativeHandleCaptureState.Available;
    Result.Complete := True;
    Deadline := GetTickCount64 + AOptions.QueryBudgetMs;
    Count := 0;
    SetLength(Result.Items, AOptions.MaxHandles);
    Selection := TDictionary<NativeUInt, Boolean>.Create;
    try
    for Value in ASelectedValues do Selection.AddOrSetValue(Value, False);
    for Row in Snapshot.Handles do
    begin
      if Row.ProcessId <> AIdentity.ProcessId then
      begin
        SetLength(Result.Items, 0);
        Result.Complete := False;
        Result.State := TNativeHandleCaptureState.Failed;
        Result.ErrorCode := ERROR_INVALID_DATA;
        Exit;
      end;
      Selected := (Selection.Count = 0) or Selection.TryGetValue(Row.HandleValue, Found);
      if not Selected then Continue;
      if Selection.Count <> 0 then Selection[Row.HandleValue] := True;
      if Count = AOptions.MaxHandles then
      begin Result.State := TNativeHandleCaptureState.Truncated; Result.Complete := False; Break; end;
      NowTick := GetTickCount64;
      if NowTick >= Deadline then
      begin Result.State := TNativeHandleCaptureState.BudgetExpired; Result.Complete := False; Break; end;
      Remaining := Deadline - NowTick;
      Timeout := AOptions.QueryTimeoutMs;
      if Remaining < Timeout then Timeout := Cardinal(Remaining);
      Result.Items[Count] := FQuery.Query(Process, Row.HandleValue, AOptions.ResolveNames, Timeout);
      Result.Items[Count].Snapshot := Row;
      Result.Items[Count].SnapshotAssociationProvisional := True;
      if (Result.Items[Count].WorkerState <> TNativeHandleWorkerState.Complete) or
        Result.Items[Count].CleanupPending then Result.Complete := False;
      if (Result.Items[Count].BasicStatus.State <> TNativeHandleFieldState.Available) or
        (Result.Items[Count].TypeStatus.State <> TNativeHandleFieldState.Available) or
        not (Result.Items[Count].NameStatus.State in [TNativeHandleFieldState.Available,
          TNativeHandleFieldState.Unnamed, TNativeHandleFieldState.Skipped]) then Result.Complete := False;
      Inc(Count);
    end;
    for Pair in Selection do if not Pair.Value then Inc(Result.MissingSelections);
    if Result.MissingSelections <> 0 then Result.Complete := False;
    finally Selection.Free; end;
    SetLength(Result.Items, Count);
    Result.ErrorCode := FSource.ReadIdentity(Process, Current);
    if (Result.ErrorCode <> 0) or (Current.ProcessId <> AIdentity.ProcessId) or
      (Current.CreateTime <> AIdentity.CreateTime) then
    begin
      SetLength(Result.Items, 0);
      Result.Complete := False;
      Result.State := TNativeHandleCaptureState.IdentityMismatch;
    end;
  finally FSource.CloseProcess(Process); end;
end;

end.
