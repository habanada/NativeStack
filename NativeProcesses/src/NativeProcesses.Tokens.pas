// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeProcesses.Tokens;

interface

uses
  Winapi.Windows, System.SysUtils;

type
  INativeTokenBackend = interface
    ['{7841C933-C991-4D99-B88B-C4EAD6993258}']
    function OpenProcessToken(AProcess: THandle; AAccess: Cardinal; out AToken: THandle): Cardinal;
    function QueryToken(AToken: THandle; AInfoClass: Cardinal; ABuffer: Pointer; ABufferLength: Cardinal; out AReturnLength: Cardinal): Cardinal;
    procedure CloseToken(AToken: THandle);
  end;

  TWin32TokenBackend = class(TInterfacedObject, INativeTokenBackend)
  public
    function OpenProcessToken(AProcess: THandle; AAccess: Cardinal; out AToken: THandle): Cardinal;
    function QueryToken(AToken: THandle; AInfoClass: Cardinal; ABuffer: Pointer; ABufferLength: Cardinal; out AReturnLength: Cardinal): Cardinal;
    procedure CloseToken(AToken: THandle);
  end;

  TNativeTokenSnapshot = record
    UserSid: string;
    IntegritySid: string;
    IntegrityRid: Cardinal;
    Elevated: Boolean;
    AppContainer: Boolean;
    UserError: Cardinal;
    IntegrityError: Cardinal;
    ElevationError: Cardinal;
    AppContainerError: Cardinal;
  end;

  TNativeTokenInspector = class
  private
    FBackend: INativeTokenBackend;
    function ReadBuffer(AToken: THandle; AInfoClass: Cardinal; out ABuffer: TBytes; out AValidBytes: Cardinal): Cardinal;
    class function ReadSid(const ABuffer: TBytes; AValidBytes: Cardinal; out ASid: string; out ALastRid: Cardinal): Boolean; static;
    class function SidText(const ABuffer: TBytes; AValidBytes: Cardinal; AOffset: NativeUInt; out ALastRid: Cardinal): string; static;
  public
    constructor Create(const ABackend: INativeTokenBackend);
    function Capture(AProcess: THandle): TNativeTokenSnapshot;
    function CaptureToken(AToken: THandle): TNativeTokenSnapshot;
  end;

implementation

const
  TokenUserClass = 1;
  TokenElevationClass = 20;
  TokenIntegrityClass = 25;
  TokenAppContainerClass = 29;
  MaxTokenInformationBytes = 65536;

function ApiOpenProcessToken(AProcess: THandle; AAccess: Cardinal; out AToken: THandle): BOOL; stdcall; external 'advapi32.dll' name 'OpenProcessToken';
function ApiGetTokenInformation(AToken: THandle; AInfoClass: Cardinal; ABuffer: Pointer; ABufferLength: Cardinal; out AReturnLength: Cardinal): BOOL; stdcall; external 'advapi32.dll' name 'GetTokenInformation';

function TWin32TokenBackend.OpenProcessToken(AProcess: THandle; AAccess: Cardinal; out AToken: THandle): Cardinal;
begin
  AToken := 0;
  if ApiOpenProcessToken(AProcess, AAccess, AToken) then Exit(ERROR_SUCCESS);
  Result := GetLastError;
end;

function TWin32TokenBackend.QueryToken(AToken: THandle; AInfoClass: Cardinal; ABuffer: Pointer; ABufferLength: Cardinal; out AReturnLength: Cardinal): Cardinal;
begin
  AReturnLength := 0;
  if ApiGetTokenInformation(AToken, AInfoClass, ABuffer, ABufferLength, AReturnLength) then Exit(ERROR_SUCCESS);
  Result := GetLastError;
end;

procedure TWin32TokenBackend.CloseToken(AToken: THandle);
begin
  if AToken <> 0 then Winapi.Windows.CloseHandle(AToken);
end;

constructor TNativeTokenInspector.Create(const ABackend: INativeTokenBackend);
begin
  inherited Create;
  if ABackend = nil then raise EArgumentNilException.Create('ABackend');
  FBackend := ABackend;
end;

function TNativeTokenInspector.ReadBuffer(AToken: THandle; AInfoClass: Cardinal; out ABuffer: TBytes; out AValidBytes: Cardinal): Cardinal;
var
  Required, Size: Cardinal;
  Attempt: Integer;
begin
  ABuffer := nil;
  AValidBytes := 0;
  Required := 0;
  Result := FBackend.QueryToken(AToken, AInfoClass, nil, 0, Required);
  if Result = ERROR_SUCCESS then
  begin
    if Required = 0 then Exit(ERROR_INVALID_DATA);
  end
  else if (Result <> ERROR_INSUFFICIENT_BUFFER) and (Result <> ERROR_BAD_LENGTH) then Exit;
  if (Required = 0) or (Required > MaxTokenInformationBytes) then Exit(ERROR_BAD_LENGTH);
  Size := Required;
  for Attempt := 1 to 4 do
  begin
    SetLength(ABuffer, Size);
    Required := 0;
    Result := FBackend.QueryToken(AToken, AInfoClass, @ABuffer[0], Size, Required);
    if Result = ERROR_SUCCESS then
    begin
      if (Required = 0) or (Required > Size) then
        Result := ERROR_BAD_LENGTH
      else
      begin
        // Keep the allocation stable because TOKEN_USER contains absolute pointers.
        AValidBytes := Required;
      end;
      if Result <> ERROR_SUCCESS then ABuffer := nil;
      Exit;
    end;
    ABuffer := nil;
    if (Result <> ERROR_INSUFFICIENT_BUFFER) and (Result <> ERROR_BAD_LENGTH) then Exit;
    if (Required <= Size) or (Required > MaxTokenInformationBytes) then Exit(ERROR_BAD_LENGTH);
    Size := Required;
  end;
  Result := ERROR_BAD_LENGTH;
end;

class function TNativeTokenInspector.SidText(const ABuffer: TBytes; AValidBytes: Cardinal; AOffset: NativeUInt; out ALastRid: Cardinal): string;
var
  Count, I: Integer;
  Authority: UInt64;
  Rid: Cardinal;
  Base: NativeUInt;
begin
  Result := '';
  ALastRid := 0;
  Base := AValidBytes;
  if Base > NativeUInt(Length(ABuffer)) then Exit;
  if (AOffset > Base) or (Base - AOffset < 8) then Exit;
  if ABuffer[AOffset] <> 1 then Exit;
  Count := ABuffer[AOffset + 1];
  if (Count > 15) or (Base - AOffset < NativeUInt(8 + Count * 4)) then Exit;
  Authority := 0;
  for I := 0 to 5 do Authority := (Authority shl 8) or ABuffer[AOffset + 2 + NativeUInt(I)];
  Result := 'S-1-' + UIntToStr(Authority);
  for I := 0 to Count - 1 do
  begin
    Move(ABuffer[AOffset + 8 + NativeUInt(I) * 4], Rid, SizeOf(Rid));
    Result := Result + '-' + UIntToStr(UInt64(Rid));
    ALastRid := Rid;
  end;
end;

class function TNativeTokenInspector.ReadSid(const ABuffer: TBytes; AValidBytes: Cardinal; out ASid: string; out ALastRid: Cardinal): Boolean;
var
  Start, Value: NativeUInt;
begin
  ASid := '';
  ALastRid := 0;
  if (AValidBytes > Cardinal(Length(ABuffer))) or (AValidBytes < SizeOf(Pointer)) then Exit(False);
  Move(ABuffer[0], Value, SizeOf(Value));
  Start := NativeUInt(@ABuffer[0]);
  if (Value < Start) or (Value - Start >= AValidBytes) then Exit(False);
  ASid := SidText(ABuffer, AValidBytes, Value - Start, ALastRid);
  Result := ASid <> '';
end;

function TNativeTokenInspector.Capture(AProcess: THandle): TNativeTokenSnapshot;
var
  Token: THandle;
  Error: Cardinal;
begin
  Token := 0;
  Error := FBackend.OpenProcessToken(AProcess, TOKEN_QUERY, Token);
  if Error <> ERROR_SUCCESS then raise Exception.CreateFmt('OpenProcessToken failed: %d', [Error]);
  if Token = 0 then raise EArgumentException.Create('Token backend returned null handle');
  try
    Result := CaptureToken(Token);
  finally
    FBackend.CloseToken(Token);
  end;
end;

function TNativeTokenInspector.CaptureToken(AToken: THandle): TNativeTokenSnapshot;
var
  Buffer: TBytes;
  Rid, Value, ValidBytes: Cardinal;
begin
  Result := Default(TNativeTokenSnapshot);
  Result.UserError := ReadBuffer(AToken, TokenUserClass, Buffer, ValidBytes);
  if (Result.UserError = ERROR_SUCCESS) and not ReadSid(Buffer, ValidBytes, Result.UserSid, Rid) then Result.UserError := ERROR_INVALID_DATA;
  Result.IntegrityError := ReadBuffer(AToken, TokenIntegrityClass, Buffer, ValidBytes);
  if Result.IntegrityError = ERROR_SUCCESS then
  begin
    if not ReadSid(Buffer, ValidBytes, Result.IntegritySid, Result.IntegrityRid) then
      Result.IntegrityError := ERROR_INVALID_DATA;
  end;
  Result.ElevationError := ReadBuffer(AToken, TokenElevationClass, Buffer, ValidBytes);
  if Result.ElevationError = ERROR_SUCCESS then
  begin
    if ValidBytes <> SizeOf(Cardinal) then Result.ElevationError := ERROR_INVALID_DATA
    else
    begin
      Move(Buffer[0], Value, SizeOf(Value));
      Result.Elevated := Value <> 0;
    end;
  end;
  Result.AppContainerError := ReadBuffer(AToken, TokenAppContainerClass, Buffer, ValidBytes);
  if Result.AppContainerError = ERROR_SUCCESS then
  begin
    if ValidBytes <> SizeOf(Cardinal) then Result.AppContainerError := ERROR_INVALID_DATA
    else
    begin
      Move(Buffer[0], Value, SizeOf(Value));
      Result.AppContainer := Value <> 0;
    end;
  end;
end;

end.
