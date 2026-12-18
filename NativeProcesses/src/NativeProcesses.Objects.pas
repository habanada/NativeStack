// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeProcesses.Objects;

interface

uses
  Winapi.Windows, System.SysUtils, NativeProcesses.NtApi.ObjectQuery;

{$ALIGN 8}

type
  TNativeObjectBasicInfo = record
    Attributes: Cardinal;
    GrantedAccess: Cardinal;
    HandleCount: Cardinal;
    PointerCount: Cardinal;
    Reserved: array[0..9] of Cardinal;
  end;

  TNativeObjectInspector = class
  private
    FBackend: INtObjectQuery;
    function QueryBuffer(AHandle: THandle; AInfoClass: Cardinal): TBytes;
  public
    constructor Create(const ABackend: INtObjectQuery);
    function QueryTypeName(AHandle: THandle): string;
    function QueryBasicInfo(AHandle: THandle): TNativeObjectBasicInfo;
  end;

implementation

uses
  NativeProcesses.NtApi.Types;

const
  NtObjectBasicInformation = 0;
  NtObjectTypeInformation = 2;
  MaxObjectInformationBytes = 65536;

constructor TNativeObjectInspector.Create(const ABackend: INtObjectQuery);
begin
  inherited Create;
  if ABackend = nil then raise EArgumentNilException.Create('ABackend');
  FBackend := ABackend;
end;

function TNativeObjectInspector.QueryBuffer(AHandle: THandle; AInfoClass: Cardinal): TBytes;
var
  Size, Required, NextSize: Cardinal;
  Status: TNtStatus;
begin
  Size := 256;
  if AInfoClass = NtObjectBasicInformation then Size := SizeOf(TNativeObjectBasicInfo);
  repeat
    SetLength(Result, Size);
    Required := 0;
    Status := FBackend.QueryObject(AHandle, AInfoClass, @Result[0], Size, Required);
    if NtSucceeded(Status) then
    begin
      if Required > Size then raise EArgumentException.Create('Object query returned invalid length');
      Exit;
    end;
    if (Status <> NtStatusInfoLengthMismatch) and (Status <> NtStatusBufferTooSmall) and (Status <> NtStatusBufferOverflow) then
      raise Exception.CreateFmt('NtQueryObject(%d): 0x%.8x', [AInfoClass, Cardinal(Status)]);
    if AInfoClass = NtObjectBasicInformation then
      raise EArgumentException.Create('Object basic information requires the fixed structure size');
    if Size >= MaxObjectInformationBytes then raise EArgumentException.Create('Object query exceeded buffer limit');
    NextSize := Size * 2;
    if Required > NextSize then NextSize := Required;
    if NextSize > MaxObjectInformationBytes then NextSize := MaxObjectInformationBytes;
    Size := NextSize;
  until False;
end;

function TNativeObjectInspector.QueryBasicInfo(AHandle: THandle): TNativeObjectBasicInfo;
var
  Buffer: TBytes;
begin
  Buffer := QueryBuffer(AHandle, NtObjectBasicInformation);
  if Length(Buffer) < SizeOf(Result) then raise EArgumentException.Create('Truncated object basic information');
  Move(Buffer[0], Result, SizeOf(Result));
end;

function TNativeObjectInspector.QueryTypeName(AHandle: THandle): string;
var
  Buffer: TBytes;
  Name: TNtUnicodeString;
  Start, Pos, Bytes: NativeUInt;
begin
  if SizeOf(TNtUnicodeString) <> 16 then raise Exception.Create('Unexpected Win64 UNICODE_STRING ABI');
  Buffer := QueryBuffer(AHandle, NtObjectTypeInformation);
  if Length(Buffer) < SizeOf(Name) then raise EArgumentException.Create('Truncated object type information');
  Move(Buffer[0], Name, SizeOf(Name));
  Bytes := NativeUInt(Length(Buffer));
  Start := NativeUInt(@Buffer[0]);
  Pos := NativeUInt(Name.Buffer);
  if ((Name.Length and 1) <> 0) or (Name.Length > Name.MaximumLength) then
    raise EArgumentException.Create('Invalid object type string length');
  if Name.Length = 0 then Exit('');
  if (Pos < Start) or (NativeUInt(Name.Length) > Bytes) or (Pos - Start > Bytes - Name.Length) then
    raise EArgumentException.Create('Object type string points outside owned buffer');
  SetString(Result, PWideChar(Pos), Name.Length div 2);
end;

end.
