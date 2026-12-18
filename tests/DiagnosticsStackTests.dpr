// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program DiagnosticsStackTests;

{$APPTYPE CONSOLE}

uses
  Winapi.Windows, System.SysUtils, NativeProcesses.Diagnostics in '..\NativeProcesses\src\NativeProcesses.Diagnostics.pas';

type
  TMockMode = (mmSuccess, mmRaw, mmInvalidMax, mmCaptureError, mmEmpty, mmTooMany, mmNullAddress, mmOpenError, mmMissingSymbol, mmCloseError);

  TMockStackBackend = class(TInterfacedObject, INativeStackBackend)
  private
    FMode: TMockMode;
    FOpenCalls: Integer;
    FCloseCalls: Integer;
    FResolveCalls: Integer;
  public
    constructor Create(AMode: TMockMode);
    function Capture(AFrames: PPointer; AMaxFrames: Cardinal; out ACount: Cardinal): Cardinal;
    function OpenSymbols: Cardinal;
    function ResolveSymbol(AAddress: UInt64; out AName: string; out ADisplacement: UInt64): Cardinal;
    function CloseSymbols: Cardinal;
    property OpenCalls: Integer read FOpenCalls;
    property CloseCalls: Integer read FCloseCalls;
    property ResolveCalls: Integer read FResolveCalls;
  end;

procedure Check(AValue: Boolean; const AMessage: string);
begin
  if not AValue then raise Exception.Create(AMessage);
end;

constructor TMockStackBackend.Create(AMode: TMockMode);
begin
  inherited Create;
  FMode := AMode;
end;

function TMockStackBackend.Capture(AFrames: PPointer; AMaxFrames: Cardinal; out ACount: Cardinal): Cardinal;
var
  LFrames: PPointer;
begin
  ACount := 0;
  if FMode = mmCaptureError then Exit(ERROR_ACCESS_DENIED);
  if FMode = mmEmpty then Exit(ERROR_SUCCESS);
  if FMode = mmTooMany then
  begin
    ACount := AMaxFrames + 1;
    Exit(ERROR_SUCCESS);
  end;
  LFrames := AFrames;
  LFrames^ := Pointer(NativeUInt($123400));
  ACount := 1;
  if FMode = mmNullAddress then LFrames^ := nil;
  Result := ERROR_SUCCESS;
end;

function TMockStackBackend.OpenSymbols: Cardinal;
begin
  Inc(FOpenCalls);
  if FMode = mmOpenError then Exit(ERROR_CALL_NOT_IMPLEMENTED);
  Result := ERROR_SUCCESS;
end;

function TMockStackBackend.ResolveSymbol(AAddress: UInt64; out AName: string; out ADisplacement: UInt64): Cardinal;
begin
  Inc(FResolveCalls);
  AName := '';
  ADisplacement := 0;
  if FMode = mmMissingSymbol then Exit(NativeStackErrorNotFound);
  AName := 'NativeStack.Test';
  ADisplacement := 8;
  Result := ERROR_SUCCESS;
end;

function TMockStackBackend.CloseSymbols: Cardinal;
begin
  Inc(FCloseCalls);
  if FMode = mmCloseError then Exit(ERROR_INVALID_HANDLE);
  Result := ERROR_SUCCESS;
end;

procedure TestMode(AMode: TMockMode; AResolve, AExpectedSuccess: Boolean; AStage: TNativeStackStage; ACode: Cardinal);
var
  LMock: TMockStackBackend;
  LBackend: INativeStackBackend;
  LInspector: TNativeStackInspector;
  LFrames: TArray<TNativeStackFrame>;
  LFailure: TNativeStackFailure;
  LSuccess: Boolean;
  LMaxFrames: Cardinal;
begin
  LMock := TMockStackBackend.Create(AMode);
  LBackend := LMock;
  LInspector := TNativeStackInspector.Create(LBackend);
  try
    LMaxFrames := 4;
    if AMode = mmInvalidMax then LMaxFrames := 129;
    LSuccess := LInspector.TryCapture(LMaxFrames, AResolve, LFrames, LFailure);
    Check(LSuccess = AExpectedSuccess, 'Unexpected success state');
    Check((LFailure.Stage = AStage) and (LFailure.ErrorCode = ACode), 'Incorrect failure stage/code');
    if AExpectedSuccess then
    begin
      Check((Length(LFrames) = 1) and (LFrames[0].Address = $123400), 'Captured address invalid');
      if AResolve then
      begin
        Check(LMock.ResolveCalls = 1, 'Resolve not called');
        if AMode = mmMissingSymbol then
          Check((not LFrames[0].HasSymbol) and (LFrames[0].SymbolError = NativeStackErrorNotFound), 'Unresolved symbol not reported')
        else
          Check(LFrames[0].HasSymbol and (LFrames[0].SymbolName = 'NativeStack.Test') and (LFrames[0].SymbolDisplacement = 8), 'Resolved symbol invalid');
      end
      else
        Check(not LFrames[0].HasSymbol, 'Raw capture unexpectedly resolved symbols');
    end
    else
      Check(Length(LFrames) = 0, 'Failed capture leaked partial results');
    if AResolve and (AMode in [mmSuccess, mmMissingSymbol, mmCloseError]) then
      Check((LMock.OpenCalls = 1) and (LMock.CloseCalls = 1), 'Symbol ownership mismatch');
    if (AMode = mmOpenError) then Check((LMock.OpenCalls = 1) and (LMock.CloseCalls = 0), 'Failed open was closed');
  finally
    LInspector.Free;
  end;
end;

begin
  try
    TestMode(mmSuccess, True, True, nssNone, 0);
    TestMode(mmRaw, False, True, nssNone, 0);
    TestMode(mmMissingSymbol, True, True, nssNone, 0);
    TestMode(mmInvalidMax, False, False, nssCapture, ERROR_INVALID_PARAMETER);
    TestMode(mmCaptureError, False, False, nssCapture, ERROR_ACCESS_DENIED);
    TestMode(mmEmpty, False, False, nssCapture, ERROR_INVALID_DATA);
    TestMode(mmTooMany, False, False, nssCapture, ERROR_INVALID_DATA);
    TestMode(mmNullAddress, False, False, nssCapture, ERROR_INVALID_DATA);
    TestMode(mmOpenError, True, False, nssInitializeSymbols, ERROR_CALL_NOT_IMPLEMENTED);
    TestMode(mmCloseError, True, False, nssCleanupSymbols, ERROR_INVALID_HANDLE);
    Writeln('PASS: DiagnosticsStackTests');
  except
    on E: Exception do
    begin
      Writeln('FAIL: ', E.Message);
      Halt(1);
    end;
  end;
end.
