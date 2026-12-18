// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program TokenMitigationTests;

{$APPTYPE CONSOLE}

uses
  Winapi.Windows, System.SysUtils, NativeProcesses.Tokens in '..\NativeProcesses\src\NativeProcesses.Tokens.pas', NativeProcesses.Mitigations in '..\NativeProcesses\src\NativeProcesses.Mitigations.pas';

type
  TTokenBufferMode = (Normal, ProbeBadLength, GrowOnce, Denied, ZeroSize, TooLarge,
    ShortSuccess, LongSuccess, NonGrowing, EndlessGrowth, SidOverallocate, SidTailPointer);

  TMockToken = class(TInterfacedObject, INativeTokenBackend)
  public
    CloseCount: Integer;
    CorruptSid: Boolean;
    BufferMode: TTokenBufferMode;
    ElevationQueries: Integer;
    function OpenProcessToken(AProcess: THandle; AAccess: Cardinal; out AToken: THandle): Cardinal;
    function QueryToken(AToken: THandle; AInfoClass: Cardinal; ABuffer: Pointer; ABufferLength: Cardinal; out AReturnLength: Cardinal): Cardinal;
    procedure CloseToken(AToken: THandle);
  end;

  TMockMitigations = class(TInterfacedObject, INativeMitigationBackend)
  public
    function Query(AProcessHandle: THandle; APolicy: Cardinal; out AFlags: Cardinal): Cardinal;
  end;

function TMockToken.OpenProcessToken(AProcess: THandle; AAccess: Cardinal; out AToken: THandle): Cardinal;
begin
  if (AProcess <> 99) or (AAccess <> TOKEN_QUERY) then raise Exception.Create('Unexpected token open');
  AToken := 123;
  Result := ERROR_SUCCESS;
end;

function TMockToken.QueryToken(AToken: THandle; AInfoClass: Cardinal; ABuffer: Pointer; ABufferLength: Cardinal; out AReturnLength: Cardinal): Cardinal;
var
  SidPointer: NativeUInt;
  SidOffset, Rid: Cardinal;
begin
  if AToken <> 123 then raise Exception.Create('Unexpected token handle');
  if (AInfoClass <> 1) and (AInfoClass <> 20) and (AInfoClass <> 25) and (AInfoClass <> 29) then
    raise Exception.Create('Unexpected token class');
  if AInfoClass = 20 then
  begin
    Inc(ElevationQueries);
    AReturnLength := 4;
    if ABuffer = nil then
    begin
      case BufferMode of
        TTokenBufferMode.ZeroSize: AReturnLength := 0;
        TTokenBufferMode.TooLarge: AReturnLength := 65537;
        TTokenBufferMode.GrowOnce: AReturnLength := 1;
      end;
      if BufferMode = TTokenBufferMode.ProbeBadLength then Exit(ERROR_BAD_LENGTH);
      Exit(ERROR_INSUFFICIENT_BUFFER);
    end;
    case BufferMode of
      TTokenBufferMode.Denied: Exit(ERROR_ACCESS_DENIED);
      TTokenBufferMode.NonGrowing:
        begin AReturnLength := ABufferLength; Exit(ERROR_INSUFFICIENT_BUFFER); end;
      TTokenBufferMode.EndlessGrowth:
        begin AReturnLength := ABufferLength + 4; Exit(ERROR_BAD_LENGTH); end;
    end;
    if ABufferLength < 4 then Exit(ERROR_INSUFFICIENT_BUFFER);
    PCardinal(ABuffer)^ := 1;
    if BufferMode = TTokenBufferMode.ShortSuccess then AReturnLength := 3;
    if BufferMode = TTokenBufferMode.LongSuccess then AReturnLength := ABufferLength + 1;
    Exit(ERROR_SUCCESS);
  end;
  if (AInfoClass = 1) or (AInfoClass = 25) then AReturnLength := 32 else AReturnLength := 4;
  if (ABuffer = nil) or (ABufferLength < AReturnLength) then
  begin
    if (AInfoClass in [1, 25]) and
      (BufferMode in [TTokenBufferMode.SidOverallocate, TTokenBufferMode.SidTailPointer]) then AReturnLength := 40;
    Exit(ERROR_INSUFFICIENT_BUFFER);
  end;
  FillChar(ABuffer^, ABufferLength, 0);
  if AInfoClass = 1 then Rid := 18 else Rid := 8192;
  if (AInfoClass = 1) or (AInfoClass = 25) then
  begin
    SidOffset := 16;
    if BufferMode = TTokenBufferMode.SidTailPointer then SidPointer := NativeUInt(ABuffer) + AReturnLength
    else if CorruptSid then SidPointer := NativeUInt(ABuffer) + ABufferLength + 8
    else SidPointer := NativeUInt(ABuffer) + SidOffset;
    Move(SidPointer, ABuffer^, SizeOf(SidPointer));
    PByte(NativeUInt(ABuffer) + SidOffset)^ := 1;
    PByte(NativeUInt(ABuffer) + SidOffset + 1)^ := 1;
    if AInfoClass = 1 then PByte(NativeUInt(ABuffer) + SidOffset + 7)^ := 5 else PByte(NativeUInt(ABuffer) + SidOffset + 7)^ := 16;
    PCardinal(NativeUInt(ABuffer) + SidOffset + 8)^ := Rid;
  end
  else if AInfoClass = 20 then PCardinal(ABuffer)^ := 1;
  Result := ERROR_SUCCESS;
end;

procedure TMockToken.CloseToken(AToken: THandle);
begin
  if AToken <> 123 then raise Exception.Create('Wrong token closed');
  Inc(CloseCount);
end;

function TMockMitigations.Query(AProcessHandle: THandle; APolicy: Cardinal; out AFlags: Cardinal): Cardinal;
begin
  if AProcessHandle <> 99 then raise Exception.Create('Unexpected process handle');
  AFlags := 0;
  if APolicy = 2 then
  begin
    AFlags := 1;
    Exit(ERROR_SUCCESS);
  end;
  AFlags := $FFFFFFFF;
  Result := ERROR_NOT_SUPPORTED;
end;

var
  PolicyCalls: array[0..15] of Integer;
  FailingPolicy: Integer;
  FailureCode: Cardinal;
  ReturnZeroFlags: Boolean;
  PermanentByte: Byte;

function PolicyQuery(AProcess: THandle; APolicy: Cardinal; ABuffer: Pointer; ALength: NativeUInt): BOOL; stdcall;
var
  I: NativeUInt;
begin
  if (AProcess <> 99) or (APolicy > 15) or (ABuffer = nil) then raise Exception.Create('Mitigation callback contract');
  if APolicy = 0 then
  begin
    if ALength <> 8 then raise Exception.Create('DEP buffer must include BOOLEAN plus padding');
  end
  else if ALength <> 4 then raise Exception.Create('DWORD policy buffer size');
  for I := 0 to ALength - 1 do
    if PByte(NativeUInt(ABuffer) + I)^ <> 0 then raise Exception.Create('Policy buffer not initialized');
  Inc(PolicyCalls[APolicy]);
  FillChar(ABuffer^, ALength, $FF);
  if Integer(APolicy) = FailingPolicy then
  begin
    SetLastError(FailureCode);
    Exit(False);
  end;
  if ReturnZeroFlags then PCardinal(ABuffer)^ := 0
  else PCardinal(ABuffer)^ := $80000000 or APolicy;
  if APolicy = 0 then PByte(NativeUInt(ABuffer) + 4)^ := PermanentByte;
  Result := True;
end;

procedure CheckPolicy(const AValue: TNativeMitigationValue; APolicy: Cardinal);
begin
  if not AValue.Available or (AValue.ErrorCode <> ERROR_SUCCESS) or
    (AValue.Flags <> ($80000000 or APolicy)) or (PolicyCalls[APolicy] <> 1) then
    raise Exception.CreateFmt('Policy %d snapshot mismatch', [APolicy]);
end;

procedure CheckMitigationBuffers;
var
  Backend: INativeMitigationBackend;
  DepBackend: INativeDepMitigationBackend;
  Inspector: TNativeMitigationInspector;
  Snapshot: TNativeMitigationSnapshot;
  Flags: Cardinal;
  Permanent: Boolean;
  Policy: Integer;
begin
  FillChar(PolicyCalls, SizeOf(PolicyCalls), 0);
  FailingPolicy := 14;
  FailureCode := ERROR_ACCESS_DENIED;
  ReturnZeroFlags := False;
  PermanentByte := $FF;
  Backend := TWin32MitigationBackend.Create(PolicyQuery);
  Inspector := TNativeMitigationInspector.Create(Backend);
  try
    Snapshot := Inspector.Capture(99);
    CheckPolicy(Snapshot.DynamicCode, 2);
    CheckPolicy(Snapshot.ExtensionPoints, 6);
    CheckPolicy(Snapshot.ControlFlowGuard, 7);
    CheckPolicy(Snapshot.Signature, 8);
    CheckPolicy(Snapshot.ImageLoad, 10);
    CheckPolicy(Snapshot.DEP, 0);
    if not Snapshot.DepPermanent then raise Exception.Create('DEP BOOLEAN was treated as Win32 BOOL');
    CheckPolicy(Snapshot.ASLR, 1);
    CheckPolicy(Snapshot.StrictHandle, 3);
    CheckPolicy(Snapshot.SystemCallDisable, 4);
    CheckPolicy(Snapshot.FontDisable, 9);
    CheckPolicy(Snapshot.PayloadRestriction, 12);
    CheckPolicy(Snapshot.ChildProcess, 13);
    CheckPolicy(Snapshot.UserShadowStack, 15);
    if Snapshot.SideChannelIsolation.Available or (Snapshot.SideChannelIsolation.Flags <> 0) or
      (Snapshot.SideChannelIsolation.ErrorCode <> ERROR_ACCESS_DENIED) then
      raise Exception.Create('Failed policy exposed partial flags');
    for Policy in [5, 11] do
      if (PolicyCalls[Policy] <> 0) or (Backend.Query(99, Policy, Flags) <> ERROR_NOT_SUPPORTED) or
        (Flags <> 0) then raise Exception.Create('Unknown or mask policy used DWORD buffer');
    if (Backend.Query(99, High(Cardinal), Flags) <> ERROR_NOT_SUPPORTED) or (Flags <> 0) then
      raise Exception.Create('Unknown policy forwarded');
    if not Supports(Backend, INativeDepMitigationBackend, DepBackend) then raise Exception.Create('DEP interface missing');
    FailingPolicy := 0;
    if (DepBackend.QueryDep(99, Flags, Permanent) <> ERROR_ACCESS_DENIED) or (Flags <> 0) or Permanent then
      raise Exception.Create('DEP failure leaked flags or permanent value');
    Snapshot := Inspector.Capture(99);
    if Snapshot.DEP.Available or (Snapshot.DEP.Flags <> 0) or Snapshot.DepPermanent or
      (Snapshot.DEP.ErrorCode <> ERROR_ACCESS_DENIED) then raise Exception.Create('DEP failure reported as enabled');
    FailureCode := ERROR_SUCCESS;
    if DepBackend.QueryDep(99, Flags, Permanent) <> ERROR_GEN_FAILURE then raise Exception.Create('DEP false success');
    FailingPolicy := 1;
    if Backend.Query(99, 1, Flags) <> ERROR_GEN_FAILURE then raise Exception.Create('DWORD false success');
    FailingPolicy := -1;
    if (Backend.Query(99, 0, Flags) <> ERROR_SUCCESS) or (Flags <> $80000000) then
      raise Exception.Create('Legacy DEP query did not use full buffer');
    ReturnZeroFlags := True;
    PermanentByte := 0;
    Snapshot := Inspector.Capture(99);
    if not Snapshot.DEP.Available or (Snapshot.DEP.Flags <> 0) or Snapshot.DepPermanent or
      not Snapshot.ASLR.Available or (Snapshot.ASLR.Flags <> 0) then
      raise Exception.Create('Available zero flags confused with unavailable policy');
  finally Inspector.Free; end;
  DepBackend := nil;
  Backend := TWin32MitigationBackend.Create(nil);
  if (Backend.Query(99, 1, Flags) <> ERROR_CALL_NOT_IMPLEMENTED) or (Flags <> 0) then
    raise Exception.Create('Missing policy API reported as available');
  Supports(Backend, INativeDepMitigationBackend, DepBackend);
  if (DepBackend.QueryDep(99, Flags, Permanent) <> ERROR_CALL_NOT_IMPLEMENTED) or
    (Flags <> 0) or Permanent then raise Exception.Create('Missing DEP API reported as available');
end;

procedure Run;
var
  Token: TMockToken;
  TokenBackend: INativeTokenBackend;
  TokenInspector: TNativeTokenInspector;
  Snapshot: TNativeTokenSnapshot;
  MitigationBackend: INativeMitigationBackend;
  MitigationInspector: TNativeMitigationInspector;
  Mitigations: TNativeMitigationSnapshot;
begin
  Token := TMockToken.Create;
  TokenBackend := Token;
  TokenInspector := TNativeTokenInspector.Create(TokenBackend);
  try
    Snapshot := TokenInspector.Capture(99);
    if (Snapshot.UserError <> 0) or (Snapshot.UserSid <> 'S-1-5-18') then raise Exception.Create('Token user mismatch');
    if (Snapshot.IntegrityError <> 0) or (Snapshot.IntegrityRid <> 8192) then raise Exception.Create('Integrity mismatch');
    if (Snapshot.ElevationError <> 0) or not Snapshot.Elevated then raise Exception.Create('Elevation mismatch');
    if (Snapshot.AppContainerError <> 0) or Snapshot.AppContainer then raise Exception.Create('AppContainer mismatch');
    if Token.CloseCount <> 1 then raise Exception.Create('Token ownership mismatch');
    Token.CorruptSid := True;
    Snapshot := TokenInspector.Capture(99);
    if (Snapshot.UserError <> ERROR_INVALID_DATA) or (Snapshot.IntegrityError <> ERROR_INVALID_DATA) then
      raise Exception.Create('Out-of-buffer SID pointer accepted');
    if Token.CloseCount <> 2 then raise Exception.Create('Token leaked on malformed payload');
  finally
    TokenInspector.Free;
  end;
  MitigationBackend := TMockMitigations.Create;
  MitigationInspector := TNativeMitigationInspector.Create(MitigationBackend);
  try
    Mitigations := MitigationInspector.Capture(99);
    if not Mitigations.DynamicCode.Available or (Mitigations.DynamicCode.Flags <> 1) then raise Exception.Create('Dynamic code policy mismatch');
    if Mitigations.ControlFlowGuard.Available or (Mitigations.ControlFlowGuard.ErrorCode <> ERROR_NOT_SUPPORTED) then
      raise Exception.Create('Unsupported mitigation reported as available');
    if (Mitigations.ControlFlowGuard.Flags <> 0) or Mitigations.DEP.Available or Mitigations.DepPermanent or
      (Mitigations.DEP.ErrorCode <> ERROR_NOT_SUPPORTED) then raise Exception.Create('Legacy backend availability contract');
  finally
    MitigationInspector.Free;
  end;
end;

procedure CheckTokenBuffers;
var
  Mode: TTokenBufferMode;
  Token: TMockToken;
  Backend: INativeTokenBackend;
  Inspector: TNativeTokenInspector;
  Snapshot: TNativeTokenSnapshot;
begin
  for Mode := Low(TTokenBufferMode) to High(TTokenBufferMode) do
  begin
    Token := TMockToken.Create;
    Token.BufferMode := Mode;
    Backend := Token;
    Inspector := TNativeTokenInspector.Create(Backend);
    try
      Snapshot := Inspector.Capture(99);
      if Mode in [TTokenBufferMode.Normal, TTokenBufferMode.ProbeBadLength, TTokenBufferMode.GrowOnce,
        TTokenBufferMode.SidOverallocate, TTokenBufferMode.SidTailPointer] then
      begin
        if (Snapshot.ElevationError <> 0) or not Snapshot.Elevated then
          raise Exception.Create('Valid token sizing response rejected');
      end
      else
      begin
        if Snapshot.Elevated then raise Exception.Create('Failed token query exposed elevation');
        if Mode = TTokenBufferMode.Denied then
        begin
          if Snapshot.ElevationError <> ERROR_ACCESS_DENIED then raise Exception.Create('Token access error lost');
        end
        else if Mode = TTokenBufferMode.ShortSuccess then
        begin
          if Snapshot.ElevationError <> ERROR_INVALID_DATA then raise Exception.Create('Short token DWORD accepted');
        end
        else if Snapshot.ElevationError <> ERROR_BAD_LENGTH then raise Exception.Create('Invalid token length accepted');
      end;
      if Mode = TTokenBufferMode.SidTailPointer then
      begin
        if (Snapshot.UserError <> ERROR_INVALID_DATA) or (Snapshot.IntegrityError <> ERROR_INVALID_DATA) then
          raise Exception.Create('SID beyond returned bytes accepted');
      end
      else if (Snapshot.UserError <> 0) or (Snapshot.IntegrityError <> 0) then
        raise Exception.Create('Token field failure affected SID fields');
      if Snapshot.AppContainerError <> 0 then raise Exception.Create('Token field failure affected AppContainer');
      if (Token.CloseCount <> 1) or (Token.ElevationQueries > 5) then
        raise Exception.Create('Token resize ownership or retry bound');
    finally Inspector.Free; end;
  end;
end;

begin
  try
    Run;
    CheckMitigationBuffers;
    CheckTokenBuffers;
    Writeln('PASS: token sizing 24/122, bounded resize, lifetime and 14 mitigation contracts');
  except
    on E: Exception do
    begin
      Writeln(ErrOutput, 'FAIL: ', E.Message);
      ExitCode := 1;
    end;
  end;
end.
