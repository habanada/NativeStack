// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeProcesses.ProcessInspection;

interface

uses
  Winapi.Windows, System.SysUtils, NativeProcesses.NtApi.Types, NativeProcesses.NtApi.Process;

const
  NtProcessQueryLimitedInformation = $1000;

type
  ENativeProcessAccess = class(Exception)
  private
    FStatus: TNtStatus;
  public
    constructor Create(const AOperation: string; AStatus: TNtStatus);
    property Status: TNtStatus read FStatus;
  end;

  TNativeProcessHandle = class
  private
    FBackend: INtProcessQuery;
    FHandle: THandle;
  public
    constructor Create(const ABackend: INtProcessQuery; AHandle: THandle);
    destructor Destroy; override;
    function QueryBasicInformation: TNtProcessBasicInformation;
    property Handle: THandle read FHandle;
  end;

  TNativeProcessInspector = class
  private
    FBackend: INtProcessQuery;
  public
    constructor Create(const ABackend: INtProcessQuery);
    function Open(AProcessId: NativeUInt; ADesiredAccess: Cardinal = NtProcessQueryLimitedInformation): TNativeProcessHandle;
  end;

implementation

constructor ENativeProcessAccess.Create(const AOperation: string; AStatus: TNtStatus);
begin
  FStatus := AStatus;
  inherited CreateFmt('%s failed: NTSTATUS 0x%.8x', [AOperation, Cardinal(AStatus)]);
end;

constructor TNativeProcessHandle.Create(const ABackend: INtProcessQuery; AHandle: THandle);
begin
  inherited Create;
  if ABackend = nil then raise EArgumentNilException.Create('ABackend');
  if AHandle = 0 then raise EArgumentException.Create('Invalid process handle');
  FBackend := ABackend;
  FHandle := AHandle;
end;

destructor TNativeProcessHandle.Destroy;
begin
  if FHandle <> 0 then FBackend.CloseProcess(FHandle);
  inherited;
end;

function TNativeProcessHandle.QueryBasicInformation: TNtProcessBasicInformation;
var
  LLength: Cardinal;
  LStatus: TNtStatus;
begin
  Result := Default(TNtProcessBasicInformation);
  LStatus := FBackend.QueryInformation(FHandle, NtProcessBasicInformation, @Result, SizeOf(Result), LLength);
  if not NtSucceeded(LStatus) then raise ENativeProcessAccess.Create('NtQueryInformationProcess', LStatus);
  if (LLength <> 0) and (LLength < SizeOf(Result)) then
    raise ENativeProcessAccess.Create('NtQueryInformationProcess returned truncated data', NtStatusInfoLengthMismatch);
end;

constructor TNativeProcessInspector.Create(const ABackend: INtProcessQuery);
begin
  inherited Create;
  if ABackend = nil then raise EArgumentNilException.Create('ABackend');
  FBackend := ABackend;
end;

function TNativeProcessInspector.Open(AProcessId: NativeUInt; ADesiredAccess: Cardinal): TNativeProcessHandle;
var
  LHandle: THandle;
  LStatus: TNtStatus;
begin
  LHandle := 0;
  LStatus := FBackend.OpenProcess(AProcessId, ADesiredAccess, LHandle);
  if not NtSucceeded(LStatus) then raise ENativeProcessAccess.Create('NtOpenProcess', LStatus);
  if LHandle = 0 then raise ENativeProcessAccess.Create('NtOpenProcess returned null handle', NtStatusInfoLengthMismatch);
  try
    Result := TNativeProcessHandle.Create(FBackend, LHandle);
  except
    FBackend.CloseProcess(LHandle);
    raise;
  end;
end;

end.
