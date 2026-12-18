// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeProcesses.ProcessDetails;

interface

{$SCOPEDENUMS ON}

uses
  Winapi.Windows, System.SysUtils, NativeProcesses.Processes,
  NativeProcesses.NtApi.Types, NativeProcesses.NtApi.Process;

type
  TNativeDetailState = (NotQueried, Available, Unsupported, AccessDenied, Failed);
  TNativeDetailStatus = record
    State: TNativeDetailState;
    NtStatus: TNtStatus;
    Win32Error: Cardinal;
  end;
  TNativeProcessTextDetail = record
    Value: string;
    Status: TNativeDetailStatus;
  end;
  TNativeProcessArchitectureDetail = record
    ProcessMachine: Word;
    NativeMachine: Word;
    Status: TNativeDetailStatus;
  end;
  TNativeProcessDetailSnapshot = record
    Identity: TNativeProcessIdentity;
    ImagePath: TNativeProcessTextDetail;
    CommandLine: TNativeProcessTextDetail;
    Architecture: TNativeProcessArchitectureDetail;
    Critical: Boolean;
    CriticalStatus: TNativeDetailStatus;
    ProtectionLevel: Byte;
    ProtectionStatus: TNativeDetailStatus;
  end;
  INativeProcessArchitectureQuery = interface
    ['{65B12A93-E409-49F4-9C20-F490479AF839}']
    function Query(AHandle: THandle; out AProcessMachine, ANativeMachine: Word): Cardinal;
  end;
  TWin32ProcessArchitectureQuery = class(TInterfacedObject, INativeProcessArchitectureQuery)
  public
    function Query(AHandle: THandle; out AProcessMachine, ANativeMachine: Word): Cardinal;
  end;
  TNativeProcessDetailInspector = class
  private
    FBackend: INtProcessQuery;
    FArchitecture: INativeProcessArchitectureQuery;
    function ReadText(AHandle: THandle; AClass: Cardinal): TNativeProcessTextDetail;
    function ReadFixed(AHandle: THandle; AClass: Cardinal; ABuffer: Pointer; ASize: Cardinal): TNativeDetailStatus;
    function ReadCreateTime(AHandle: THandle; out ATime: Int64): TNativeDetailStatus;
  public
    constructor Create(const ABackend: INtProcessQuery; const AArchitecture: INativeProcessArchitectureQuery = nil);
    function TryCapture(const AIdentity: TNativeProcessIdentity; out ASnapshot: TNativeProcessDetailSnapshot;
      out AStatus: TNativeDetailStatus): Boolean;
  end;

implementation

const
  ProcessTimesClass = 4;
  ProcessImageFileNameClass = 27;
  ProcessCriticalClass = 29;
  ProcessCommandLineClass = 60;
  ProcessProtectionClass = 61;
  MaxDetailBytes = 1024 * 1024;

function FromNt(AStatus: TNtStatus): TNativeDetailStatus;
begin
  Result := Default(TNativeDetailStatus);
  Result.NtStatus := AStatus;
  if NtSucceeded(AStatus) then Result.State := TNativeDetailState.Available
  else if Cardinal(AStatus) = $C0000022 then Result.State := TNativeDetailState.AccessDenied
  else if (Cardinal(AStatus) = $C0000003) or (Cardinal(AStatus) = $C0000002) or
    (Cardinal(AStatus) = $C00000BB) then Result.State := TNativeDetailState.Unsupported
  else Result.State := TNativeDetailState.Failed;
end;

function FromWin32(AError: Cardinal): TNativeDetailStatus;
begin
  Result := Default(TNativeDetailStatus);
  Result.Win32Error := AError;
  case AError of
    ERROR_SUCCESS: Result.State := TNativeDetailState.Available;
    ERROR_ACCESS_DENIED: Result.State := TNativeDetailState.AccessDenied;
    ERROR_CALL_NOT_IMPLEMENTED, ERROR_NOT_SUPPORTED: Result.State := TNativeDetailState.Unsupported;
  else Result.State := TNativeDetailState.Failed;
  end;
end;

function TWin32ProcessArchitectureQuery.Query(AHandle: THandle; out AProcessMachine, ANativeMachine: Word): Cardinal;
type
  TQuery = function(AProcess: THandle; out AProcessMachine, ANativeMachine: Word): BOOL; stdcall;
var
  Proc: TQuery;
begin
  AProcessMachine := 0;
  ANativeMachine := 0;
  Proc := TQuery(GetProcAddress(GetModuleHandle('kernel32.dll'), 'IsWow64Process2'));
  if not Assigned(Proc) then Exit(ERROR_CALL_NOT_IMPLEMENTED);
  if Proc(AHandle, AProcessMachine, ANativeMachine) then Result := ERROR_SUCCESS
  else Result := GetLastError;
end;

constructor TNativeProcessDetailInspector.Create(const ABackend: INtProcessQuery; const AArchitecture: INativeProcessArchitectureQuery);
begin
  inherited Create;
  if ABackend = nil then raise EArgumentNilException.Create('ABackend');
  FBackend := ABackend;
  FArchitecture := AArchitecture;
  if FArchitecture = nil then FArchitecture := TWin32ProcessArchitectureQuery.Create;
end;

function TNativeProcessDetailInspector.ReadFixed(AHandle: THandle; AClass: Cardinal; ABuffer: Pointer; ASize: Cardinal): TNativeDetailStatus;
var
  Returned: Cardinal;
begin
  FillChar(ABuffer^, ASize, 0);
  Result := FromNt(FBackend.QueryInformation(AHandle, AClass, ABuffer, ASize, Returned));
  if (Result.State = TNativeDetailState.Available) and (Returned <> ASize) then
    Result := FromWin32(ERROR_INVALID_DATA);
  if Result.State <> TNativeDetailState.Available then FillChar(ABuffer^, ASize, 0);
end;

function TNativeProcessDetailInspector.ReadCreateTime(AHandle: THandle; out ATime: Int64): TNativeDetailStatus;
var
  Times: array[0..3] of Int64;
begin
  Result := ReadFixed(AHandle, ProcessTimesClass, @Times, SizeOf(Times));
  ATime := Times[0];
end;

function TNativeProcessDetailInspector.ReadText(AHandle: THandle; AClass: Cardinal): TNativeProcessTextDetail;
var
  Buffer: TBytes;
  Needed, Capacity, Attempt: Cardinal;
  Status: TNtStatus;
  Text: TNtUnicodeString;
  Base, Address, Offset: NativeUInt;
begin
  Result := Default(TNativeProcessTextDetail);
  Capacity := 512;
  for Attempt := 1 to 8 do
  begin
    SetLength(Buffer, Capacity);
    Status := FBackend.QueryInformation(AHandle, AClass, @Buffer[0], Capacity, Needed);
    if (Status = NtStatusInfoLengthMismatch) or (Status = NtStatusBufferTooSmall) or
      (Status = NtStatusBufferOverflow) then
    begin
      if Needed > MaxDetailBytes then Break;
      if Needed > Capacity then Capacity := Needed else Capacity := Capacity * 2;
      if Capacity > MaxDetailBytes then Break;
      Continue;
    end;
    Result.Status := FromNt(Status);
    if Result.Status.State <> TNativeDetailState.Available then Exit;
    Result.Status := FromWin32(ERROR_INVALID_DATA);
    if (Needed < SizeOf(Text)) or (Needed > Capacity) then Exit;
    Move(Buffer[0], Text, SizeOf(Text));
    if (Text.Length mod 2 <> 0) or (Text.MaximumLength mod 2 <> 0) or
      (Text.Length > Text.MaximumLength) then Exit;
    if Text.Length <> 0 then
    begin
      Base := NativeUInt(@Buffer[0]);
      Address := NativeUInt(Text.Buffer);
      if (Address < Base) or (Address mod 2 <> 0) then Exit;
      Offset := Address - Base;
      if (Offset < SizeOf(Text)) or (Offset > Needed) then Exit;
      if Text.Length > Needed - Offset then Exit;
      SetString(Result.Value, Text.Buffer, Text.Length div 2);
    end;
    Result.Status := FromNt(NtStatusSuccess);
    Exit;
  end;
  Result.Status := FromWin32(ERROR_INSUFFICIENT_BUFFER);
end;

function TNativeProcessDetailInspector.TryCapture(const AIdentity: TNativeProcessIdentity;
  out ASnapshot: TNativeProcessDetailSnapshot; out AStatus: TNativeDetailStatus): Boolean;
var
  Handle: THandle;
  Snapshot: TNativeProcessDetailSnapshot;
  BeforeTime, AfterTime: Int64;
  CriticalValue: Cardinal;
  Basic: TNtProcessBasicInformation;
begin
  Result := False;
  ASnapshot := Default(TNativeProcessDetailSnapshot);
  AStatus := FromWin32(ERROR_INVALID_PARAMETER);
  if (AIdentity.ProcessId = 0) or (AIdentity.CreateTime <= 0) then Exit;
  Handle := 0;
  AStatus := FromNt(FBackend.OpenProcess(AIdentity.ProcessId, $1000, Handle));
  if AStatus.State <> TNativeDetailState.Available then Exit;
  if Handle = 0 then
  begin
    AStatus := FromWin32(ERROR_INVALID_HANDLE);
    Exit;
  end;
  try
    AStatus := ReadCreateTime(Handle, BeforeTime);
    if AStatus.State <> TNativeDetailState.Available then Exit;
    if BeforeTime <> AIdentity.CreateTime then
    begin
      AStatus := FromWin32(ERROR_RETRY);
      Exit;
    end;
    AStatus := ReadFixed(Handle, 0, @Basic, SizeOf(Basic));
    if AStatus.State <> TNativeDetailState.Available then Exit;
    if Basic.UniqueProcessId <> AIdentity.ProcessId then
    begin
      AStatus := FromWin32(ERROR_RETRY);
      Exit;
    end;
    Snapshot := Default(TNativeProcessDetailSnapshot);
    Snapshot.Identity := AIdentity;
    Snapshot.ImagePath := ReadText(Handle, ProcessImageFileNameClass);
    Snapshot.CommandLine := ReadText(Handle, ProcessCommandLineClass);
    Snapshot.Architecture.Status := FromWin32(FArchitecture.Query(Handle,
      Snapshot.Architecture.ProcessMachine, Snapshot.Architecture.NativeMachine));
    if Snapshot.Architecture.Status.State <> TNativeDetailState.Available then
    begin
      Snapshot.Architecture.ProcessMachine := 0;
      Snapshot.Architecture.NativeMachine := 0;
    end;
    Snapshot.CriticalStatus := ReadFixed(Handle, ProcessCriticalClass, @CriticalValue, SizeOf(CriticalValue));
    Snapshot.Critical := CriticalValue <> 0;
    Snapshot.ProtectionStatus := ReadFixed(Handle, ProcessProtectionClass, @Snapshot.ProtectionLevel, 1);
    AStatus := ReadCreateTime(Handle, AfterTime);
    if AStatus.State <> TNativeDetailState.Available then Exit;
    if (AfterTime <> BeforeTime) then
    begin
      AStatus := FromWin32(ERROR_RETRY);
      Exit;
    end;
    ASnapshot := Snapshot;
    Result := True;
  finally
    FBackend.CloseProcess(Handle);
  end;
end;

end.
