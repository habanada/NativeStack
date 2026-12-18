// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeProcesses.Monitoring.Wmi;

interface

{$SCOPEDENUMS ON}

uses
  Winapi.Windows, Winapi.ActiveX, Winapi.Wbem, System.SysUtils, System.Variants;

type
  INativeWmiRow = interface
    ['{B663A092-AFE2-4741-B207-BEE8F2492433}']
    function Read(const AName: string; out AValue: OleVariant): HRESULT;
  end;
  TNativeWmiText = record
    Value: string;
    Available: Boolean;
    Status: HRESULT;
  end;
  TNativeWmiProcessInfo = record
    ProcessId: Cardinal;
    ParentProcessId: Cardinal;
    SessionId: Cardinal;
    Name: string;
    CreationDate: TNativeWmiText;
    ExecutablePath: TNativeWmiText;
    CommandLine: TNativeWmiText;
  end;
  TNativeWmiProcessEventKind = (Started, Stopped);
  TNativeWmiProcessEvent = record
    Kind: TNativeWmiProcessEventKind;
    ProcessId: Cardinal;
    ParentProcessId: Cardinal;
    SessionId: Cardinal;
    ProcessName: string;
    EventTime100ns: UInt64;
    ExitStatus: Cardinal;
    HasExitStatus: Boolean;
  end;
  TNativeWmiProcessParser = class
  public
    class function TryProcess(const ARow: INativeWmiRow; out AInfo: TNativeWmiProcessInfo): Boolean; static;
    class function TryEvent(const ARow: INativeWmiRow; out AEvent: TNativeWmiProcessEvent): Boolean; static;
  end;
  TNativeWmiProcessSource = class
  private
    FOwnerThread: Cardinal;
    FComInitialized: Boolean;
    FServices: IWbemServices;
    FEvents: IEnumWbemClassObject;
    procedure CheckThread;
    function Connect: HRESULT;
  public
    constructor Create;
    destructor Destroy; override;
    function TryCapture(out AProcesses: TArray<TNativeWmiProcessInfo>; out AError: HRESULT;
      ATimeoutMs: Cardinal = 10000): Boolean;
    function StartEvents: HRESULT;
    function NextEvent(ATimeoutMs: Cardinal; out AEvent: TNativeWmiProcessEvent;
      out AError: HRESULT): Boolean;
    procedure StopEvents;
  end;

implementation

uses
  System.Generics.Collections;

type
  TWbemRow = class(TInterfacedObject, INativeWmiRow)
  private
    FObject: IWbemClassObject;
  public
    constructor Create(const AObject: IWbemClassObject);
    function Read(const AName: string; out AValue: OleVariant): HRESULT;
  end;

constructor TWbemRow.Create(const AObject: IWbemClassObject);
begin
  inherited Create;
  FObject := AObject;
end;

function TWbemRow.Read(const AName: string; out AValue: OleVariant): HRESULT;
var
  CimKind: CIMTYPE;
begin
  AValue := Unassigned;
  CimKind := 0;
  Result := FObject.Get(PWideChar(AName), 0, AValue, @CimKind, nil);
  // CIM_UINT32 uses VT_I4; preserve its unsigned bits before text conversion.
  if Succeeded(Result) and (CimKind = CIM_UINT32) and (VarType(AValue) = varInteger) then
    AValue := UIntToStr(Cardinal(Integer(AValue)));
end;

function ReadNumber(const ARow: INativeWmiRow; const AName: string; out AValue: UInt64): Boolean;
var
  Value: OleVariant;
  Kind: Integer;
begin
  AValue := 0;
  Result := False;
  if ARow = nil then Exit;
  if Failed(ARow.Read(AName, Value)) then Exit;
  Kind := VarType(Value);
  // WMI represents CIM uint64 as decimal strings. Never convert through Double.
  if not (VarIsStr(Value) or (Kind in [varSmallint, varInteger, varShortInt, varByte,
    varWord, varLongWord, varInt64, varUInt64])) then Exit;
  Result := TryStrToUInt64(VarToStr(Value), AValue);
end;

function ReadCardinal(const ARow: INativeWmiRow; const AName: string; out AValue: Cardinal): Boolean;
var
  Value: UInt64;
begin
  AValue := 0;
  Result := ReadNumber(ARow, AName, Value) and (Value <= High(Cardinal));
  if Result then AValue := Cardinal(Value);
end;

function ReadText(const ARow: INativeWmiRow; const AName: string): TNativeWmiText;
var
  Value: OleVariant;
begin
  Result := Default(TNativeWmiText);
  Result.Status := ARow.Read(AName, Value);
  if Failed(Result.Status) then Exit;
  if VarIsNull(Value) or VarIsEmpty(Value) then Exit;
  if not VarIsStr(Value) then
  begin
    Result.Status := HRESULT($80041005);
    Exit;
  end;
  Result.Value := VarToStr(Value);
  Result.Available := True;
end;

class function TNativeWmiProcessParser.TryProcess(const ARow: INativeWmiRow;
  out AInfo: TNativeWmiProcessInfo): Boolean;
var
  Info: TNativeWmiProcessInfo;
  Name: TNativeWmiText;
begin
  AInfo := Default(TNativeWmiProcessInfo);
  Result := False;
  if ARow = nil then Exit;
  Info := Default(TNativeWmiProcessInfo);
  if not ReadCardinal(ARow, 'ProcessId', Info.ProcessId) or
    not ReadCardinal(ARow, 'ParentProcessId', Info.ParentProcessId) or
    not ReadCardinal(ARow, 'SessionId', Info.SessionId) then Exit;
  Name := ReadText(ARow, 'Name');
  if not Name.Available then Exit;
  Info.Name := Name.Value;
  Info.CreationDate := ReadText(ARow, 'CreationDate');
  Info.ExecutablePath := ReadText(ARow, 'ExecutablePath');
  Info.CommandLine := ReadText(ARow, 'CommandLine');
  AInfo := Info;
  Result := True;
end;

class function TNativeWmiProcessParser.TryEvent(const ARow: INativeWmiRow;
  out AEvent: TNativeWmiProcessEvent): Boolean;
var
  Event: TNativeWmiProcessEvent;
  ClassText, Name: TNativeWmiText;
begin
  AEvent := Default(TNativeWmiProcessEvent);
  Result := False;
  if ARow = nil then Exit;
  ClassText := ReadText(ARow, '__CLASS');
  if not ClassText.Available then Exit;
  Event := Default(TNativeWmiProcessEvent);
  if SameText(ClassText.Value, 'Win32_ProcessStartTrace') then Event.Kind := TNativeWmiProcessEventKind.Started
  else if SameText(ClassText.Value, 'Win32_ProcessStopTrace') then Event.Kind := TNativeWmiProcessEventKind.Stopped
  else Exit;
  if not ReadCardinal(ARow, 'ProcessID', Event.ProcessId) or (Event.ProcessId = 0) or
    not ReadCardinal(ARow, 'ParentProcessID', Event.ParentProcessId) or
    not ReadCardinal(ARow, 'SessionID', Event.SessionId) or
    not ReadNumber(ARow, 'TIME_CREATED', Event.EventTime100ns) then Exit;
  Name := ReadText(ARow, 'ProcessName');
  if not Name.Available then Exit;
  Event.ProcessName := Name.Value;
  if Event.Kind = TNativeWmiProcessEventKind.Stopped then
    Event.HasExitStatus := ReadCardinal(ARow, 'ExitStatus', Event.ExitStatus);
  AEvent := Event;
  Result := True;
end;

constructor TNativeWmiProcessSource.Create;
begin
  inherited Create;
  FOwnerThread := GetCurrentThreadId;
end;

procedure TNativeWmiProcessSource.CheckThread;
begin
  if GetCurrentThreadId <> FOwnerThread then
    raise EInvalidOpException.Create('WMI source must be used and freed on its creating thread');
end;

destructor TNativeWmiProcessSource.Destroy;
begin
  CheckThread;
  FEvents := nil;
  FServices := nil;
  if FComInitialized then CoUninitialize;
  inherited;
end;

function SetLocalProxy(const AProxy: IUnknown): HRESULT;
begin
  // Local Windows authentication, call-level authentication and impersonation.
  Result := CoSetProxyBlanket(AProxy, 10, 0, nil, 3, 3, nil, 0);
end;

function TNativeWmiProcessSource.Connect: HRESULT;
var
  Locator: IWbemLocator;
begin
  CheckThread;
  if FServices <> nil then Exit(S_OK);
  if not FComInitialized then
  begin
    Result := CoInitializeEx(nil, COINIT_MULTITHREADED);
    if Succeeded(Result) then FComInitialized := True
    else if Result <> RPC_E_CHANGED_MODE then Exit;
  end;
  Result := CoCreateInstance(CLSID_WbemLocator, nil, CLSCTX_INPROC_SERVER, IWbemLocator, Locator);
  if Failed(Result) then Exit;
  Result := Locator.ConnectServer('ROOT\CIMV2', '', '', '', $80, '', nil, FServices);
  if Failed(Result) then begin FServices := nil; Exit; end;
  Result := SetLocalProxy(FServices);
  if Failed(Result) then FServices := nil;
end;

function TNativeWmiProcessSource.TryCapture(out AProcesses: TArray<TNativeWmiProcessInfo>;
  out AError: HRESULT; ATimeoutMs: Cardinal): Boolean;
var
  Enumerator: IEnumWbemClassObject;
  Item: IWbemClassObject;
  Row: INativeWmiRow;
  Items: TList<TNativeWmiProcessInfo>;
  Info: TNativeWmiProcessInfo;
  Count, Remaining: Cardinal;
  Deadline, NowTick: UInt64;
begin
  AProcesses := nil;
  Result := False;
  AError := E_INVALIDARG;
  if (ATimeoutMs = 0) or (ATimeoutMs > 60000) then Exit;
  AError := Connect;
  if Failed(AError) then Exit;
  AError := FServices.ExecQuery('WQL',
    'SELECT ProcessId,ParentProcessId,SessionId,Name,CreationDate,ExecutablePath,CommandLine FROM Win32_Process',
    WBEM_FLAG_RETURN_IMMEDIATELY or WBEM_FLAG_FORWARD_ONLY, nil, Enumerator);
  if Failed(AError) then Exit;
  if Enumerator = nil then begin AError := E_UNEXPECTED; Exit; end;
  AError := SetLocalProxy(Enumerator);
  if Failed(AError) then Exit;
  Items := TList<TNativeWmiProcessInfo>.Create;
  try
    Deadline := GetTickCount64 + ATimeoutMs;
    while True do
    begin
      NowTick := GetTickCount64;
      AError := WBEM_S_TIMEDOUT;
      if NowTick >= Deadline then Exit;
      Remaining := Cardinal(Deadline - NowTick);
      Count := 0;
      AError := Enumerator.Next(Integer(Remaining), 1, Item, Count);
      if Failed(AError) then Exit;
      if Count = 0 then
      begin
        if AError = S_OK then AError := E_UNEXPECTED;
        if AError <> S_FALSE then Exit;
        Break;
      end;
      if (Count <> 1) or (Item = nil) or (Items.Count >= 65536) then
      begin AError := HRESULT($80041005); Exit; end;
      Row := TWbemRow.Create(Item);
      if not TNativeWmiProcessParser.TryProcess(Row, Info) then
      begin AError := HRESULT($80041005); Exit; end;
      Items.Add(Info);
      Item := nil;
      Row := nil;
    end;
    AProcesses := Items.ToArray;
    AError := S_OK;
    Result := True;
  finally Items.Free; end;
end;

function TNativeWmiProcessSource.StartEvents: HRESULT;
begin
  CheckThread;
  if FEvents <> nil then Exit(HRESULT($80041001));
  Result := Connect;
  if Failed(Result) then Exit;
  Result := FServices.ExecNotificationQuery('WQL', 'SELECT * FROM Win32_ProcessTrace',
    WBEM_FLAG_RETURN_IMMEDIATELY or WBEM_FLAG_FORWARD_ONLY, nil, FEvents);
  if Succeeded(Result) and (FEvents = nil) then Result := E_UNEXPECTED;
  if Succeeded(Result) then Result := SetLocalProxy(FEvents);
  if Failed(Result) then FEvents := nil;
end;

function TNativeWmiProcessSource.NextEvent(ATimeoutMs: Cardinal;
  out AEvent: TNativeWmiProcessEvent; out AError: HRESULT): Boolean;
var
  Item: IWbemClassObject;
  Row: INativeWmiRow;
  Count: Cardinal;
begin
  CheckThread;
  AEvent := Default(TNativeWmiProcessEvent);
  AError := E_INVALIDARG;
  Result := False;
  if (FEvents = nil) or (ATimeoutMs > 1000) then Exit;
  Count := 0;
  AError := FEvents.Next(Integer(ATimeoutMs), 1, Item, Count);
  if (Count = 0) and (AError = S_OK) then AError := E_UNEXPECTED;
  if Failed(AError) or (Count = 0) then Exit;
  if (Count <> 1) or (Item = nil) then begin AError := HRESULT($80041005); Exit; end;
  Row := TWbemRow.Create(Item);
  Result := TNativeWmiProcessParser.TryEvent(Row, AEvent);
  if Result then AError := S_OK else AError := HRESULT($80041005);
end;

procedure TNativeWmiProcessSource.StopEvents;
begin
  CheckThread;
  FEvents := nil;
end;

end.
