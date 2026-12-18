// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeProcesses.Diagnostics;

interface

uses
  Winapi.Windows, System.SysUtils;

{$ALIGN 8}

const
  NativeStackErrorNotFound = 1168;

type
  TNativeStackFrame = record
    Address: UInt64;
    SymbolName: string;
    SymbolDisplacement: UInt64;
    SymbolError: Cardinal;
    HasSymbol: Boolean;
  end;

  TNativeStackStage = (nssNone, nssCapture, nssInitializeSymbols, nssCleanupSymbols);

  TNativeStackFailure = record
    Stage: TNativeStackStage;
    ErrorCode: Cardinal;
  end;

  INativeStackBackend = interface
    ['{0C4E36A9-9346-4470-8B30-28A7D156C051}']
    function Capture(AFrames: PPointer; AMaxFrames: Cardinal; out ACount: Cardinal): Cardinal;
    function OpenSymbols: Cardinal;
    function ResolveSymbol(AAddress: UInt64; out AName: string; out ADisplacement: UInt64): Cardinal;
    function CloseSymbols: Cardinal;
  end;

  TNativeWindowsStackBackend = class(TInterfacedObject, INativeStackBackend)
  private type
    TCaptureProc = function(AFramesToSkip, AFramesToCapture: Cardinal; AFrames: PPointer; AHash: PCardinal): Word; stdcall;
    TSymbolInfoW = record
      SizeOfStruct: Cardinal;
      TypeIndex: Cardinal;
      Reserved: array[0..1] of UInt64;
      Index: Cardinal;
      Size: Cardinal;
      ModBase: UInt64;
      Flags: Cardinal;
      Value: UInt64;
      Address: UInt64;
      Register: Cardinal;
      Scope: Cardinal;
      Tag: Cardinal;
      NameLen: Cardinal;
      MaxNameLen: Cardinal;
      Name: WideChar;
    end;
    PSymbolInfoW = ^TSymbolInfoW;
    TSymInitializeProc = function(AProcess: THandle; ASearchPath: PWideChar; AInvadeProcess: BOOL): BOOL; stdcall;
    TSymFromAddrProc = function(AProcess: THandle; AAddress: UInt64; ADisplacement: PUInt64; ASymbol: PSymbolInfoW): BOOL; stdcall;
    TSymCleanupProc = function(AProcess: THandle): BOOL; stdcall;
  private
    class var FSymbolLock: TObject;
    class var FSymbolUsers: Integer;
    FCapture: TCaptureProc;
    FDbgHelp: HMODULE;
    FInitialize: TSymInitializeProc;
    FFromAddr: TSymFromAddrProc;
    FCleanup: TSymCleanupProc;
    FOpened: Boolean;
    class constructor CreateClass;
    class destructor DestroyClass;
  public
    constructor Create;
    destructor Destroy; override;
    function Capture(AFrames: PPointer; AMaxFrames: Cardinal; out ACount: Cardinal): Cardinal;
    function OpenSymbols: Cardinal;
    function ResolveSymbol(AAddress: UInt64; out AName: string; out ADisplacement: UInt64): Cardinal;
    function CloseSymbols: Cardinal;
  end;

  TNativeStackInspector = class
  private
    FBackend: INativeStackBackend;
  public
    constructor Create(const ABackend: INativeStackBackend);
    function TryCapture(AMaxFrames: Cardinal; AResolveSymbols: Boolean; out AFrames: TArray<TNativeStackFrame>; out AFailure: TNativeStackFailure): Boolean;
  end;

implementation

const
  MaxStackFrames = 128;
  MaxSymbolName = 1024;

class constructor TNativeWindowsStackBackend.CreateClass;
begin
  FSymbolLock := TObject.Create;
end;

class destructor TNativeWindowsStackBackend.DestroyClass;
begin
  FSymbolLock.Free;
end;

constructor TNativeWindowsStackBackend.Create;
var
  LModule: HMODULE;
begin
  inherited Create;
  LModule := GetModuleHandle('ntdll.dll');
  if LModule <> 0 then FCapture := TCaptureProc(GetProcAddress(LModule, 'RtlCaptureStackBackTrace'));
  if not Assigned(FCapture) then
  begin
    LModule := GetModuleHandle('kernel32.dll');
    if LModule <> 0 then FCapture := TCaptureProc(GetProcAddress(LModule, 'RtlCaptureStackBackTrace'));
  end;
  FDbgHelp := LoadLibraryEx('dbghelp.dll', 0, $00000800);
  if FDbgHelp = 0 then Exit;
  FInitialize := TSymInitializeProc(GetProcAddress(FDbgHelp, 'SymInitializeW'));
  FFromAddr := TSymFromAddrProc(GetProcAddress(FDbgHelp, 'SymFromAddrW'));
  FCleanup := TSymCleanupProc(GetProcAddress(FDbgHelp, 'SymCleanup'));
end;

destructor TNativeWindowsStackBackend.Destroy;
begin
  CloseSymbols;
  if FDbgHelp <> 0 then FreeLibrary(FDbgHelp);
  inherited Destroy;
end;

function TNativeWindowsStackBackend.Capture(AFrames: PPointer; AMaxFrames: Cardinal; out ACount: Cardinal): Cardinal;
begin
  ACount := 0;
  if (AFrames = nil) or (AMaxFrames = 0) or (AMaxFrames > MaxStackFrames) then Exit(ERROR_INVALID_PARAMETER);
  if not Assigned(FCapture) then Exit(ERROR_CALL_NOT_IMPLEMENTED);
  ACount := FCapture(2, AMaxFrames, AFrames, nil);
  if ACount = 0 then Exit(ERROR_NO_MORE_ITEMS);
  Result := ERROR_SUCCESS;
end;

function TNativeWindowsStackBackend.OpenSymbols: Cardinal;
begin
  if not Assigned(FInitialize) or not Assigned(FFromAddr) or not Assigned(FCleanup) then Exit(ERROR_CALL_NOT_IMPLEMENTED);
  TMonitor.Enter(FSymbolLock);
  try
    if FOpened then Exit(ERROR_SUCCESS);
    if (FSymbolUsers = 0) and not FInitialize(GetCurrentProcess, nil, True) then
    begin
      Result := GetLastError;
      if Result = ERROR_SUCCESS then Result := ERROR_INVALID_FUNCTION;
      Exit;
    end;
    Inc(FSymbolUsers);
    FOpened := True;
    Result := ERROR_SUCCESS;
  finally
    TMonitor.Exit(FSymbolLock);
  end;
end;

function TNativeWindowsStackBackend.ResolveSymbol(AAddress: UInt64; out AName: string; out ADisplacement: UInt64): Cardinal;
var
  LInfo: PSymbolInfoW;
  LError: Cardinal;
begin
  AName := '';
  ADisplacement := 0;
  TMonitor.Enter(FSymbolLock);
  try
    if not FOpened then Exit(ERROR_INVALID_HANDLE);
    GetMem(LInfo, SizeOf(TSymbolInfoW) + (MaxSymbolName - 1) * SizeOf(WideChar));
    try
      FillChar(LInfo^, SizeOf(TSymbolInfoW) + (MaxSymbolName - 1) * SizeOf(WideChar), 0);
      LInfo^.SizeOfStruct := SizeOf(TSymbolInfoW);
      LInfo^.MaxNameLen := MaxSymbolName;
      if not FFromAddr(GetCurrentProcess, AAddress, @ADisplacement, LInfo) then
      begin
        LError := GetLastError;
        if LError = ERROR_SUCCESS then LError := NativeStackErrorNotFound;
        Exit(LError);
      end;
      if LInfo^.NameLen > MaxSymbolName then Exit(ERROR_INVALID_DATA);
      SetString(AName, PWideChar(@LInfo^.Name), LInfo^.NameLen);
      Result := ERROR_SUCCESS;
    finally
      FreeMem(LInfo);
    end;
  finally
    TMonitor.Exit(FSymbolLock);
  end;
end;

function TNativeWindowsStackBackend.CloseSymbols: Cardinal;
begin
  TMonitor.Enter(FSymbolLock);
  try
    if not FOpened then Exit(ERROR_SUCCESS);
    FOpened := False;
    Dec(FSymbolUsers);
    if (FSymbolUsers = 0) and not FCleanup(GetCurrentProcess) then
    begin
      Result := GetLastError;
      if Result = ERROR_SUCCESS then Result := ERROR_INVALID_FUNCTION;
      Exit;
    end;
    Result := ERROR_SUCCESS;
  finally
    TMonitor.Exit(FSymbolLock);
  end;
end;

constructor TNativeStackInspector.Create(const ABackend: INativeStackBackend);
begin
  inherited Create;
  if ABackend = nil then raise EArgumentNilException.Create('ABackend');
  FBackend := ABackend;
end;

function TNativeStackInspector.TryCapture(AMaxFrames: Cardinal; AResolveSymbols: Boolean; out AFrames: TArray<TNativeStackFrame>; out AFailure: TNativeStackFailure): Boolean;
var
  LAddresses: TArray<Pointer>;
  LFrames: TArray<TNativeStackFrame>;
  LCount, I, LCode, LCloseCode: Cardinal;
  LName: string;
  LOffset: UInt64;
begin
  Result := False;
  AFrames := nil;
  AFailure := Default(TNativeStackFailure);
  AFailure.Stage := nssCapture;
  if (AMaxFrames = 0) or (AMaxFrames > MaxStackFrames) then
  begin
    AFailure.ErrorCode := ERROR_INVALID_PARAMETER;
    Exit;
  end;
  SetLength(LAddresses, AMaxFrames);
  LCode := FBackend.Capture(@LAddresses[0], AMaxFrames, LCount);
  if LCode <> ERROR_SUCCESS then
  begin
    AFailure.ErrorCode := LCode;
    Exit;
  end;
  if (LCount = 0) or (LCount > AMaxFrames) then
  begin
    AFailure.ErrorCode := ERROR_INVALID_DATA;
    Exit;
  end;
  SetLength(LFrames, LCount);
  for I := 0 to LCount - 1 do
  begin
    if LAddresses[I] = nil then
    begin
      AFailure.ErrorCode := ERROR_INVALID_DATA;
      Exit;
    end;
    LFrames[I].Address := UInt64(NativeUInt(LAddresses[I]));
  end;
  if AResolveSymbols then
  begin
    AFailure.Stage := nssInitializeSymbols;
    LCode := FBackend.OpenSymbols;
    if LCode <> ERROR_SUCCESS then
    begin
      AFailure.ErrorCode := LCode;
      Exit;
    end;
    try
      for I := 0 to LCount - 1 do
      begin
        LCode := FBackend.ResolveSymbol(LFrames[I].Address, LName, LOffset);
        LFrames[I].SymbolError := LCode;
        if LCode = ERROR_SUCCESS then
        begin
          LFrames[I].SymbolName := LName;
          LFrames[I].SymbolDisplacement := LOffset;
          LFrames[I].HasSymbol := True;
        end;
      end;
    finally
      LCloseCode := FBackend.CloseSymbols;
    end;
    if LCloseCode <> ERROR_SUCCESS then
    begin
      AFailure.Stage := nssCleanupSymbols;
      AFailure.ErrorCode := LCloseCode;
      Exit;
    end;
  end;
  AFrames := LFrames;
  AFailure := Default(TNativeStackFailure);
  Result := True;
end;

end.
