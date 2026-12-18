// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeTrace.Consumer;

interface

uses
  Winapi.Windows, System.SysUtils, System.Classes, System.SyncObjs,
  NativeTrace.Records, NativeTrace.Events, NativeTrace.Queue;

type
  TNativeTraceEventHandler = reference to procedure(const AEvent: TNativeTraceEvent);
  TNativeTraceHeaderFilter = reference to function(const AHeader: TTraceEventHeader): Boolean;

  TNativeTraceDeliveryTimings = record
    SlowHandlers: UInt64;
    MaxDurationMs: UInt64;
    LastDurationMs: UInt64;
    ProviderId: TGUID;
    EventId: Word;
    Version: Byte;
    Opcode: Byte;
  end;

  TNativeTraceConsumerStats = record
    Queue: TNativeTraceQueueStats;
    StartGeneration: UInt64;
    Delivered: Int64;
    InvalidEvents: Int64;
    HandlerFailures: Int64;
    FilteredEvents: Int64;
    DeliveryTimings: TNativeTraceDeliveryTimings;
    ProcessTraceError: Cardinal;
    ProcessThreadExited: Boolean;
  end;

  ENativeTraceConsumer = class(Exception)
  private
    FErrorCode: Cardinal;
  public
    constructor Create(const AOperation: string; AErrorCode: Cardinal);
    property ErrorCode: Cardinal read FErrorCode;
  end;

  TNativeTraceConsumer = class;

  TNativeTraceProcessThread = class(TThread)
  private
    FOwner: TNativeTraceConsumer;
  protected
    procedure Execute; override;
  public
    constructor Create(AOwner: TNativeTraceConsumer);
  end;

  TNativeTraceDeliveryThread = class(TThread)
  private
    FOwner: TNativeTraceConsumer;
  protected
    procedure Execute; override;
  public
    constructor Create(AOwner: TNativeTraceConsumer);
  end;

  TNativeTraceConsumer = class
  private
    FSessionName: string;
    FLogfile: TTraceEventLogfileW;
    FTraceHandle: UInt64;
    FQueue: TNativeTraceQueue;
    FProcessThread: TNativeTraceProcessThread;
    FDeliveryThread: TNativeTraceDeliveryThread;
    FOnEvent: TNativeTraceEventHandler;
    FHeaderFilter: TNativeTraceHeaderFilter;
    FRunning: Boolean;
    FStopping: Integer;
    FDelivered: Int64;
    FInvalidEvents: Int64;
    FHandlerFailures: Int64;
    FFilteredEvents: Int64;
    FMeasureDelivery: Boolean;
    FTimingLock: TCriticalSection;
    FDeliveryTimings: TNativeTraceDeliveryTimings;
    FProcessError: Cardinal;
    FProcessExited: Integer;
    FLastCloseError: Cardinal;
    FStartGeneration: UInt64;
    procedure ProcessEvents;
    procedure DeliverEvents;
    procedure SetHeaderFilter(const AFilter: TNativeTraceHeaderFilter);
    procedure SetMeasureDelivery(AValue: Boolean);
    procedure RecordSlowDelivery(const AEvent: TNativeTraceEvent; ADurationMs: UInt64);
  public
    constructor Create(const ASessionName: string; AQueueCapacity: Integer = 4096);
    destructor Destroy; override;
    procedure Start;
    procedure Stop;
    procedure CaptureRecord(ARecord: PTraceEventRecord);
    function Snapshot: TNativeTraceConsumerStats;
    property OnEvent: TNativeTraceEventHandler read FOnEvent write FOnEvent;
    property HeaderFilter: TNativeTraceHeaderFilter read FHeaderFilter write SetHeaderFilter;
    property MeasureDelivery: Boolean read FMeasureDelivery write SetMeasureDelivery;
    property Running: Boolean read FRunning;
    property LastCloseError: Cardinal read FLastCloseError;
  end;

implementation

var
  GNextConsumerGeneration: Int64;

function OpenTraceW(ALogfile: Pointer): UInt64; stdcall; external 'advapi32.dll' name 'OpenTraceW';
function ProcessTrace(AHandles: PUInt64; AHandleCount: Cardinal; AStartTime, AEndTime: Pointer): Cardinal; stdcall; external 'advapi32.dll' name 'ProcessTrace';
function CloseTrace(AHandle: UInt64): Cardinal; stdcall; external 'advapi32.dll' name 'CloseTrace';

procedure NativeTraceEventRecordCallback(ARecord: PTraceEventRecord); stdcall;
begin
  if (ARecord <> nil) and (ARecord^.UserContext <> nil) then
    TNativeTraceConsumer(ARecord^.UserContext).CaptureRecord(ARecord);
end;

constructor ENativeTraceConsumer.Create(const AOperation: string; AErrorCode: Cardinal);
begin
  FErrorCode := AErrorCode;
  inherited CreateFmt('%s failed: Win32 error %d (0x%.8x)', [AOperation, AErrorCode, AErrorCode]);
end;

constructor TNativeTraceProcessThread.Create(AOwner: TNativeTraceConsumer);
begin
  inherited Create(True);
  FreeOnTerminate := False;
  FOwner := AOwner;
end;

procedure TNativeTraceProcessThread.Execute;
begin
  FOwner.ProcessEvents;
end;

constructor TNativeTraceDeliveryThread.Create(AOwner: TNativeTraceConsumer);
begin
  inherited Create(True);
  FreeOnTerminate := False;
  FOwner := AOwner;
end;

procedure TNativeTraceDeliveryThread.Execute;
begin
  FOwner.DeliverEvents;
end;

constructor TNativeTraceConsumer.Create(const ASessionName: string; AQueueCapacity: Integer);
begin
  inherited Create;
  if (ASessionName = '') or (Length(ASessionName) > 1024) then
    raise EArgumentException.Create('Invalid ETW session name');
  FSessionName := ASessionName;
  FTraceHandle := TraceInvalidProcessHandle;
  FQueue := TNativeTraceQueue.Create(AQueueCapacity);
  FTimingLock := TCriticalSection.Create;
end;

destructor TNativeTraceConsumer.Destroy;
begin
  Stop;
  FQueue.Free;
  FTimingLock.Free;
  inherited;
end;

procedure TNativeTraceConsumer.SetHeaderFilter(const AFilter: TNativeTraceHeaderFilter);
begin
  if FRunning or (FProcessThread <> nil) or (FDeliveryThread <> nil) then
    raise Exception.Create('Configure the header filter while the consumer is stopped');
  FHeaderFilter := AFilter;
end;

procedure TNativeTraceConsumer.SetMeasureDelivery(AValue: Boolean);
begin
  if FRunning or (FProcessThread <> nil) or (FDeliveryThread <> nil) then
    raise Exception.Create('Configure delivery timing while the consumer is stopped');
  FMeasureDelivery := AValue;
end;

procedure TNativeTraceConsumer.RecordSlowDelivery(const AEvent: TNativeTraceEvent; ADurationMs: UInt64);
begin
  if ADurationMs < 100 then Exit;
  FTimingLock.Acquire;
  try
    Inc(FDeliveryTimings.SlowHandlers);
    if ADurationMs > FDeliveryTimings.MaxDurationMs then FDeliveryTimings.MaxDurationMs := ADurationMs;
    FDeliveryTimings.LastDurationMs := ADurationMs;
    FDeliveryTimings.ProviderId := AEvent.ProviderId;
    FDeliveryTimings.EventId := AEvent.Descriptor.Id;
    FDeliveryTimings.Version := AEvent.Descriptor.Version;
    FDeliveryTimings.Opcode := AEvent.Descriptor.Opcode;
  finally FTimingLock.Release; end;
end;

procedure TNativeTraceConsumer.Start;
var
  LError: Cardinal;
begin
  if FRunning then raise ENativeTraceConsumer.Create('Consumer already running', ERROR_ALREADY_EXISTS);
  if (FProcessThread <> nil) or (FDeliveryThread <> nil) then
    raise Exception.Create('Previous consumer threads were not released');
  FQueue.Reset;
  FDelivered := 0;
  FInvalidEvents := 0;
  FHandlerFailures := 0;
  FFilteredEvents := 0;
  FTimingLock.Acquire;
  try
    FDeliveryTimings := Default(TNativeTraceDeliveryTimings);
  finally FTimingLock.Release; end;
  FProcessError := 0;
  TInterlocked.Exchange(FProcessExited, 0);
  FLastCloseError := 0;
  TInterlocked.Exchange(FStopping, 0);
  FLogfile := Default(TTraceEventLogfileW);
  FLogfile.LoggerName := PWideChar(FSessionName);
  FLogfile.ProcessTraceMode := TraceModeRealTime or TraceModeEventRecord;
  FLogfile.EventRecordCallback := @NativeTraceEventRecordCallback;
  FLogfile.Context := Self;
  FTraceHandle := OpenTraceW(@FLogfile);
  if FTraceHandle = TraceInvalidProcessHandle then
  begin
    LError := GetLastError;
    raise ENativeTraceConsumer.Create('OpenTraceW', LError);
  end;
  try
    FProcessThread := TNativeTraceProcessThread.Create(Self);
    FDeliveryThread := TNativeTraceDeliveryThread.Create(Self);
    FRunning := True;
    FDeliveryThread.Start;
    FProcessThread.Start;
    FStartGeneration := UInt64(TInterlocked.Increment(GNextConsumerGeneration));
  except
    TInterlocked.Exchange(FStopping, 1);
    FQueue.StopAccepting;
    if FTraceHandle <> TraceInvalidProcessHandle then CloseTrace(FTraceHandle);
    FTraceHandle := TraceInvalidProcessHandle;
    if FProcessThread <> nil then
    begin
      FProcessThread.Free;
      FProcessThread := nil;
    end;
    if FDeliveryThread <> nil then
    begin
      FDeliveryThread.Free;
      FDeliveryThread := nil;
    end;
    FRunning := False;
    raise;
  end;
end;

procedure TNativeTraceConsumer.CaptureRecord(ARecord: PTraceEventRecord);
var
  LEvent: TNativeTraceEvent;
begin
  if ARecord = nil then
  begin
    TInterlocked.Increment(FInvalidEvents);
    Exit;
  end;
  if Assigned(FHeaderFilter) then
  begin
    try
      if not FHeaderFilter(ARecord^.EventHeader) then
      begin
        TInterlocked.Increment(FFilteredEvents);
        Exit;
      end;
    except
      TInterlocked.Increment(FHandlerFailures);
      Exit;
    end;
  end;
  try
    LEvent := TNativeTraceEvent.FromRecord(ARecord);
    FQueue.TryPush(LEvent);
  except
    TInterlocked.Increment(FInvalidEvents);
  end;
end;

procedure TNativeTraceConsumer.ProcessEvents;
begin
  try
    FProcessError := ProcessTrace(@FTraceHandle, 1, nil, nil);
  except
    FProcessError := ERROR_GEN_FAILURE;
  end;
  TInterlocked.Exchange(FProcessExited, 1);
end;

procedure TNativeTraceConsumer.DeliverEvents;
var
  LEvent: TNativeTraceEvent;
  Started: UInt64;
begin
  while True do
  begin
    if FQueue.TryPop(LEvent) then
    begin
      Started := 0;
      if FMeasureDelivery then Started := GetTickCount64;
      try
        try
          if Assigned(FOnEvent) then FOnEvent(LEvent);
          TInterlocked.Increment(FDelivered);
        except
          TInterlocked.Increment(FHandlerFailures);
        end;
      finally
        if FMeasureDelivery then RecordSlowDelivery(LEvent, GetTickCount64 - Started);
      end;
      Continue;
    end;
    if TInterlocked.CompareExchange(FStopping, 0, 0) <> 0 then Break;
    FQueue.WaitForItem(100);
  end;
end;

procedure TNativeTraceConsumer.Stop;
begin
  if not FRunning then Exit;
  if ((FProcessThread <> nil) and (GetCurrentThreadId = FProcessThread.ThreadID)) or
    ((FDeliveryThread <> nil) and (GetCurrentThreadId = FDeliveryThread.ThreadID)) then
    raise Exception.Create('Stop must be called outside ETW worker callbacks');
  if FTraceHandle <> TraceInvalidProcessHandle then
    FLastCloseError := CloseTrace(FTraceHandle);
  if FProcessThread <> nil then
  begin
    FProcessThread.WaitFor;
    FreeAndNil(FProcessThread);
  end;
  FTraceHandle := TraceInvalidProcessHandle;
  FQueue.StopAccepting;
  TInterlocked.Exchange(FStopping, 1);
  if FDeliveryThread <> nil then
  begin
    FDeliveryThread.WaitFor;
    FreeAndNil(FDeliveryThread);
  end;
  FRunning := False;
end;

function TNativeTraceConsumer.Snapshot: TNativeTraceConsumerStats;
begin
  Result.Queue := FQueue.Snapshot;
  Result.StartGeneration := FStartGeneration;
  Result.Delivered := TInterlocked.CompareExchange(FDelivered, Int64(0), Int64(0));
  Result.InvalidEvents := TInterlocked.CompareExchange(FInvalidEvents, Int64(0), Int64(0));
  Result.HandlerFailures := TInterlocked.CompareExchange(FHandlerFailures, Int64(0), Int64(0));
  Result.FilteredEvents := TInterlocked.CompareExchange(FFilteredEvents, Int64(0), Int64(0));
  FTimingLock.Acquire;
  try
    Result.DeliveryTimings := FDeliveryTimings;
  finally FTimingLock.Release; end;
  Result.ProcessThreadExited := TInterlocked.CompareExchange(FProcessExited, 0, 0) <> 0;
  Result.ProcessTraceError := FProcessError;
end;

end.
