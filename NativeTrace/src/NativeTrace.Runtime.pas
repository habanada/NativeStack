// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeTrace.Runtime;

interface

uses
  System.SysUtils, System.SyncObjs, Winapi.Windows,
  NativeTrace.Events, NativeTrace.Session, NativeTrace.Consumer;

type
  INativeTraceRuntimeBackend = interface
    ['{3FDD3A7A-9EA9-4CEC-BA54-7027AF42C51C}']
    procedure Start;
    procedure Stop;
    function Healthy: Boolean;
    function Session: TNativeTraceSession;
    function Consumer: TNativeTraceConsumer;
  end;

  TNativeEtwRuntimeBackend = class(TInterfacedObject, INativeTraceRuntimeBackend)
  private
    FSessionName: string;
    FKind: TNativeTraceSessionKind;
    FProviderId: TGUID;
    FKeywords: UInt64;
    FLevel: Byte;
    FQueueCapacity: Integer;
    FOnEvent: TNativeTraceEventHandler;
    FSession: TNativeTraceSession;
    FConsumer: TNativeTraceConsumer;
  public
    constructor Create(const ASessionName: string; const AProviderId: TGUID; const AOnEvent: TNativeTraceEventHandler;
      AKeywords: UInt64 = 0; ALevel: Byte = 5; AQueueCapacity: Integer = 4096;
      AKind: TNativeTraceSessionKind = TNativeTraceSessionKind.UserProvider);
    destructor Destroy; override;
    procedure Start;
    procedure Stop;
    function Healthy: Boolean;
    function Session: TNativeTraceSession;
    function Consumer: TNativeTraceConsumer;
  end;

  TNativeTraceRuntimeState = (rsStopped, rsRunning, rsWaiting, rsFailed);
  TNativeTraceRuntimeTick = (rtHealthy, rtRecovered, rtWaiting, rtFailed);

  TNativeTraceRuntime = class
  private
    FBackend: INativeTraceRuntimeBackend;
    FState: TNativeTraceRuntimeState;
    FRetryCount: Integer;
    FRestartCount: UInt64;
    FMaxRetries: Integer;
    FRetryDelayMs: Cardinal;
    FNextAttemptTick: UInt64;
    FLastError: string;
    FLastErrorCode: Cardinal;
    procedure RecordError(E: Exception);
    function NonRetryable: Boolean;
  public
    constructor Create(const ABackend: INativeTraceRuntimeBackend; AMaxRetries: Integer = 3; ARetryDelayMs: Cardinal = 2000);
    destructor Destroy; override;
    procedure Start;
    procedure Stop;
    function Tick: TNativeTraceRuntimeTick;
    function Session: TNativeTraceSession;
    function Consumer: TNativeTraceConsumer;
    property State: TNativeTraceRuntimeState read FState;
    property RetryCount: Integer read FRetryCount;
    property RestartCount: UInt64 read FRestartCount;
    property LastError: string read FLastError;
    property LastErrorCode: Cardinal read FLastErrorCode;
  end;

implementation

constructor TNativeEtwRuntimeBackend.Create(const ASessionName: string; const AProviderId: TGUID; const AOnEvent: TNativeTraceEventHandler;
  AKeywords: UInt64; ALevel: Byte; AQueueCapacity: Integer; AKind: TNativeTraceSessionKind);
begin
  inherited Create;
  if (ASessionName = '') or (Length(ASessionName) > 1024) then raise EArgumentException.Create('Invalid ETW session name');
  if AQueueCapacity < 1 then raise EArgumentOutOfRangeException.Create('AQueueCapacity');
  FSessionName := ASessionName;
  FKind := AKind;
  FProviderId := AProviderId;
  FKeywords := AKeywords;
  FLevel := ALevel;
  FQueueCapacity := AQueueCapacity;
  FOnEvent := AOnEvent;
end;

destructor TNativeEtwRuntimeBackend.Destroy;
begin
  try
    Stop;
  except
  end;
  inherited;
end;

procedure TNativeEtwRuntimeBackend.Start;
begin
  if (FSession <> nil) or (FConsumer <> nil) then raise ENativeTraceState.Create('ETW transport already started');
  FSession := TNativeTraceSession.Create(FSessionName, FKind);
  try
    FSession.Start;
    FSession.EnableProvider(FProviderId, FKeywords, FLevel);
    FConsumer := TNativeTraceConsumer.Create(FSessionName, FQueueCapacity);
    FConsumer.OnEvent := FOnEvent;
    FConsumer.Start;
  except
    try
      Stop;
    except
    end;
    raise;
  end;
end;

procedure TNativeEtwRuntimeBackend.Stop;
var
  LError: string;
begin
  LError := '';
  if FConsumer <> nil then
  begin
    try
      FConsumer.Stop;
    except
      on E: Exception do LError := E.Message;
    end;
    FreeAndNil(FConsumer);
  end;
  if FSession <> nil then
  begin
    try
      FSession.Stop;
    except
      on E: ENativeTraceSession do
        if (E.ErrorCode <> 4201) and (E.ErrorCode <> 4200) then LError := E.Message;
      on E: Exception do LError := E.Message;
    end;
    FreeAndNil(FSession);
  end;
  if LError <> '' then raise ENativeTraceState.Create('ETW transport cleanup failed: ' + LError);
end;

function TNativeEtwRuntimeBackend.Healthy: Boolean;
var
  LStats: TNativeTraceConsumerStats;
begin
  Result := (FSession <> nil) and (FConsumer <> nil) and FSession.Running and FConsumer.Running;
  if not Result then Exit;
  FSession.GetStatistics;
  LStats := FConsumer.Snapshot;
  Result := not LStats.ProcessThreadExited;
end;

function TNativeEtwRuntimeBackend.Session: TNativeTraceSession;
begin
  Result := FSession;
end;

function TNativeEtwRuntimeBackend.Consumer: TNativeTraceConsumer;
begin
  Result := FConsumer;
end;

constructor TNativeTraceRuntime.Create(const ABackend: INativeTraceRuntimeBackend; AMaxRetries: Integer; ARetryDelayMs: Cardinal);
begin
  inherited Create;
  if ABackend = nil then raise EArgumentNilException.Create('ABackend');
  if AMaxRetries < 1 then raise EArgumentOutOfRangeException.Create('AMaxRetries');
  FBackend := ABackend;
  FMaxRetries := AMaxRetries;
  FRetryDelayMs := ARetryDelayMs;
end;

destructor TNativeTraceRuntime.Destroy;
begin
  try
    Stop;
  except
  end;
  inherited;
end;

procedure TNativeTraceRuntime.RecordError(E: Exception);
begin
  FLastError := E.Message;
  FLastErrorCode := 0;
  if E is ENativeTraceSession then FLastErrorCode := ENativeTraceSession(E).ErrorCode;
  if E is ENativeTraceConsumer then FLastErrorCode := ENativeTraceConsumer(E).ErrorCode;
end;

function TNativeTraceRuntime.NonRetryable: Boolean;
begin
  Result := (FLastErrorCode = ERROR_ACCESS_DENIED) or (FLastErrorCode = ERROR_INVALID_PARAMETER) or
    (FLastErrorCode = 1314);
end;

procedure TNativeTraceRuntime.Start;
begin
  if FState <> rsStopped then raise ENativeTraceState.Create('ETW runtime already started');
  try
    FBackend.Start;
    FState := rsRunning;
    FRetryCount := 0;
    FRestartCount := 0;
    FNextAttemptTick := 0;
    FLastError := '';
    FLastErrorCode := 0;
  except
    on E: Exception do
    begin
      RecordError(E);
      FState := rsFailed;
      raise;
    end;
  end;
end;

procedure TNativeTraceRuntime.Stop;
begin
  if FState = rsStopped then Exit;
  FState := rsStopped;
  FBackend.Stop;
end;

function TNativeTraceRuntime.Tick: TNativeTraceRuntimeTick;
begin
  if FState = rsStopped then raise ENativeTraceState.Create('ETW runtime is not started');
  if FState = rsFailed then Exit(rtFailed);
  if FState = rsRunning then
  begin
    try
      if FBackend.Healthy then Exit(rtHealthy);
      FLastError := 'ETW consumer stopped unexpectedly';
      FLastErrorCode := 0;
    except
      on E: Exception do RecordError(E);
    end;
    if NonRetryable then
    begin
      FState := rsFailed;
      Exit(rtFailed);
    end;
    FState := rsWaiting;
  end;
  if GetTickCount64 < FNextAttemptTick then Exit(rtWaiting);
  FNextAttemptTick := GetTickCount64 + FRetryDelayMs;
  try
    FBackend.Stop;
  except
    on E: Exception do
    begin
      RecordError(E);
      FState := rsFailed;
      Exit(rtFailed);
    end;
  end;
  try
    FBackend.Start;
    Inc(FRestartCount);
    FRetryCount := 0;
    FLastError := '';
    FLastErrorCode := 0;
    FState := rsRunning;
    Result := rtRecovered;
  except
    on E: Exception do
    begin
      RecordError(E);
      Inc(FRetryCount);
      if NonRetryable or (FRetryCount >= FMaxRetries) then
      begin
        FState := rsFailed;
        Exit(rtFailed);
      end;
      FState := rsWaiting;
      Result := rtWaiting;
    end;
  end;
end;

function TNativeTraceRuntime.Session: TNativeTraceSession;
begin
  Result := FBackend.Session;
end;

function TNativeTraceRuntime.Consumer: TNativeTraceConsumer;
begin
  Result := FBackend.Consumer;
end;

end.
