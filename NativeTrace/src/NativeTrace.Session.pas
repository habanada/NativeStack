// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeTrace.Session;

interface

uses
  System.SysUtils, Winapi.Windows, NativeTrace.WinApi;

type
  TNativeTraceSessionKind = (UserProvider, SystemProvider);

  ENativeTraceState = class(Exception);

  ENativeTraceSession = class(Exception)
  private
    FErrorCode: Cardinal;
  public
    constructor Create(const AOperation: string; const AErrorCode: Cardinal);
    property ErrorCode: Cardinal read FErrorCode;
  end;

  TNativeTraceSessionStatistics = record
    EventsLost: Cardinal;
    RealTimeBuffersLost: Cardinal;
    LogBuffersLost: Cardinal;
    BuffersWritten: Cardinal;
  end;

  TNativeTraceSession = class
  private
    FName: string;
    FKind: TNativeTraceSessionKind;
    FHandle: TTraceHandle;
    FProperties: PEventTraceProperties;
    FBufferSize: Cardinal;
    FSessionGuid: TGUID;
    FStartGeneration: UInt64;
    FHasFinalStatistics: Boolean;
    procedure PrepareProperties;
  public
    constructor Create(const AName: string; const AKind: TNativeTraceSessionKind = TNativeTraceSessionKind.UserProvider);
    destructor Destroy; override;
    procedure Start;
    procedure EnableProvider(const AProviderId: TGUID; const AKeywords: UInt64 = 0; const ALevel: Byte = 5; const AEnableProperty: Cardinal = 0);
    procedure DisableProvider(const AProviderId: TGUID);
    procedure Stop;
    function GetStatistics: TNativeTraceSessionStatistics;
    function Running: Boolean;
    property SessionName: string read FName;
    property StartGeneration: UInt64 read FStartGeneration;
    property HasFinalStatistics: Boolean read FHasFinalStatistics;
  end;

implementation

uses
  System.SyncObjs;

var
  GNextSessionGeneration: Int64;

constructor ENativeTraceSession.Create(const AOperation: string; const AErrorCode: Cardinal);
begin
  FErrorCode := AErrorCode;
  inherited CreateFmt('%s failed with Win32 error %d (0x%.8x)', [AOperation, AErrorCode, AErrorCode]);
end;

constructor TNativeTraceSession.Create(const AName: string; const AKind: TNativeTraceSessionKind);
begin
  inherited Create;
  if (AName = '') or (Length(AName) > 1024) then raise EArgumentException.Create('Invalid ETW session name');
  FName := AName;
  FKind := AKind;
  FHandle := 0;
  FProperties := nil;
  if CreateGUID(FSessionGuid) <> 0 then raise ENativeTraceState.Create('Unable to create ETW session GUID');
end;

destructor TNativeTraceSession.Destroy;
begin
  try
    Stop;
  except
  end;
  FreeMem(FProperties);
  inherited;
end;

procedure TNativeTraceSession.PrepareProperties;
var
  LNameBytes: Cardinal;
begin
  FreeMem(FProperties);
  FProperties := nil;
  LNameBytes := Cardinal((Length(FName) + 1) * SizeOf(WideChar));
  FBufferSize := SizeOf(TEventTraceProperties) + LNameBytes;
  FProperties := AllocMem(FBufferSize);
  FProperties^.Wnode.BufferSize := FBufferSize;
  FProperties^.Wnode.Guid := FSessionGuid;
  FProperties^.Wnode.ClientContext := 1;
  FProperties^.Wnode.Flags := TraceWnodeFlagTracedGuid;
  FProperties^.BufferSize := 16;
  FProperties^.MinimumBuffers := 4;
  FProperties^.MaximumBuffers := 32;
  FProperties^.FlushTimer := 1;
  FProperties^.LogFileMode := TraceRealTimeMode;
  if FKind = TNativeTraceSessionKind.SystemProvider then
    FProperties^.LogFileMode := FProperties^.LogFileMode or TraceSystemLoggerMode;
  FProperties^.LoggerNameOffset := SizeOf(TEventTraceProperties);
  Move(PWideChar(FName)^, PWideChar(NativeUInt(FProperties) + FProperties^.LoggerNameOffset)^, LNameBytes);
end;

procedure TNativeTraceSession.Start;
var
  LError: Cardinal;
begin
  if FHandle <> 0 then raise ENativeTraceState.Create('ETW session already running');
  FHasFinalStatistics := False;
  PrepareProperties;
  LError := StartTraceW(FHandle, PWideChar(FName), FProperties);
  if LError <> ERROR_SUCCESS then
  begin
    FHandle := 0;
    raise ENativeTraceSession.Create('StartTraceW', LError);
  end;
  FStartGeneration := UInt64(TInterlocked.Increment(GNextSessionGeneration));
end;

procedure TNativeTraceSession.EnableProvider(const AProviderId: TGUID; const AKeywords: UInt64; const ALevel: Byte; const AEnableProperty: Cardinal);
var
  LError: Cardinal;
  Parameters: TNativeTraceEnableParameters;
  PParameters: Pointer;
begin
  if FHandle = 0 then raise ENativeTraceState.Create('ETW session is not running');
  PParameters := nil;
  if AEnableProperty <> 0 then
  begin
    Parameters := Default(TNativeTraceEnableParameters);
    Parameters.Version := TraceEnableParametersVersion2;
    Parameters.EnableProperty := AEnableProperty;
    PParameters := @Parameters;
  end;
  LError := EnableTraceEx2(FHandle, @AProviderId, TraceProviderEnable, ALevel, AKeywords, 0, 0, PParameters);
  if LError <> ERROR_SUCCESS then raise ENativeTraceSession.Create('EnableTraceEx2', LError);
end;

procedure TNativeTraceSession.DisableProvider(const AProviderId: TGUID);
var
  LError: Cardinal;
begin
  if FHandle = 0 then raise ENativeTraceState.Create('ETW session is not running');
  LError := EnableTraceEx2(FHandle, @AProviderId, TraceProviderDisable, 0, 0, 0, 0, nil);
  if LError <> ERROR_SUCCESS then raise ENativeTraceSession.Create('Disable provider', LError);
end;

procedure TNativeTraceSession.Stop;
var
  LError: Cardinal;
begin
  if FHandle = 0 then Exit;
  LError := ControlTraceW(FHandle, PWideChar(FName), FProperties, TraceControlStop);
  if LError <> ERROR_SUCCESS then raise ENativeTraceSession.Create('ControlTraceW', LError);
  FHandle := 0;
  FHasFinalStatistics := True;
end;

function TNativeTraceSession.GetStatistics: TNativeTraceSessionStatistics;
var
  LError: Cardinal;
begin
  if FHandle = 0 then
  begin
    if not FHasFinalStatistics then raise ENativeTraceState.Create('ETW session has no live or final statistics');
  end
  else
  begin
    LError := ControlTraceW(FHandle, PWideChar(FName), FProperties, TraceControlQuery);
    if LError <> ERROR_SUCCESS then raise ENativeTraceSession.Create('ControlTraceW query', LError);
  end;
  Result.EventsLost := FProperties^.EventsLost;
  Result.RealTimeBuffersLost := FProperties^.RealTimeBuffersLost;
  Result.LogBuffersLost := FProperties^.LogBuffersLost;
  Result.BuffersWritten := FProperties^.BuffersWritten;
end;

function TNativeTraceSession.Running: Boolean;
begin
  Result := FHandle <> 0;
end;

end.
