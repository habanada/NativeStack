// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeProcesses.HandleDetails.Protocol;

interface

{$B-}

uses
  System.SysUtils, NativeProcesses.HandleDetails;

const
  NativeHandleWireMagic = Cardinal($3144484E);
  NativeHandleWireVersion = 1;
  NativeHandleMaxPayload = 65536;
  NativeHandleMaxReply = NativeHandleMaxPayload * 2 + 256;

type
  TNativeHandleRequest = packed record
    Magic: Cardinal;
    Version, Flags: Word;
    RequestId, HandleValue: UInt64;
  end;
  TNativeHandleFrame = packed record
    Magic: Cardinal;
    Version, Stage: Word;
    RequestId: UInt64;
    State, NtStatus, Win32Error, PayloadBytes: Cardinal;
  end;

function NativeHandleFrame(AStage: Word; ARequestId: UInt64; const AStatus: TNativeHandleFieldStatus;
  const APayload: TBytes): TBytes;
function ParseNativeHandleFrames(const ABytes: TBytes; ARequestId: UInt64;
  var ADetail: TNativeHandleDetail; out AStages: Integer): Boolean;

implementation

uses
  NativeProcesses.Objects;

function NativeHandleFrame(AStage: Word; ARequestId: UInt64; const AStatus: TNativeHandleFieldStatus;
  const APayload: TBytes): TBytes;
var Header: TNativeHandleFrame;
begin
  if Length(APayload) > NativeHandleMaxPayload then raise EArgumentOutOfRangeException.Create('Handle frame payload');
  Header := Default(TNativeHandleFrame);
  Header.Magic := NativeHandleWireMagic;
  Header.Version := NativeHandleWireVersion;
  Header.Stage := AStage;
  Header.RequestId := ARequestId;
  Header.State := Ord(AStatus.State);
  Header.NtStatus := AStatus.NtStatus;
  Header.Win32Error := AStatus.Win32Error;
  Header.PayloadBytes := Length(APayload);
  SetLength(Result, SizeOf(Header) + Length(APayload));
  Move(Header, Result[0], SizeOf(Header));
  if Length(APayload) <> 0 then Move(APayload[0], Result[SizeOf(Header)], Length(APayload));
end;

function ParseNativeHandleFrames(const ABytes: TBytes; ARequestId: UInt64;
  var ADetail: TNativeHandleDetail; out AStages: Integer): Boolean;
var
  Offset, Size, Payload: Integer;
  Header: TNativeHandleFrame;
  Status: TNativeHandleFieldStatus;
  Text: string;
begin
  Result := False;
  AStages := 0;
  Offset := 0;
  if Length(ABytes) > NativeHandleMaxReply then Exit;
  while Length(ABytes) - Offset >= SizeOf(Header) do
  begin
    Move(ABytes[Offset], Header, SizeOf(Header));
    if (Header.Magic <> NativeHandleWireMagic) or (Header.Version <> NativeHandleWireVersion) or
      (Header.Stage <> AStages + 1) or (Header.Stage > 3) or (Header.RequestId <> ARequestId) or
      (Header.State = 0) or (Header.State > Ord(High(TNativeHandleFieldState))) or
      (Header.PayloadBytes > NativeHandleMaxPayload) then Exit;
    Size := SizeOf(Header) + Integer(Header.PayloadBytes);
    if Length(ABytes) - Offset < Size then Break;
    Status.State := TNativeHandleFieldState(Header.State);
    Status.NtStatus := Header.NtStatus;
    Status.Win32Error := Header.Win32Error;
    Payload := Offset + SizeOf(Header);
    if Status.State = TNativeHandleFieldState.Available then
    begin
      if (Status.NtStatus <> 0) or (Status.Win32Error <> 0) then Exit;
      if Header.Stage = 1 then
      begin
        if Header.PayloadBytes <> SizeOf(TNativeObjectBasicInfo) then Exit;
        Move(ABytes[Payload], ADetail.Basic, SizeOf(ADetail.Basic));
      end
      else
      begin
        if (Header.PayloadBytes = 0) or ((Header.PayloadBytes and 1) <> 0) then Exit;
        SetLength(Text, Header.PayloadBytes div 2);
        Move(ABytes[Payload], PWideChar(Text)^, Header.PayloadBytes);
        if Header.Stage = 2 then ADetail.TypeName := Text else ADetail.ObjectName := Text;
      end;
    end
    else
    begin
      if Header.PayloadBytes <> 0 then Exit;
      if (Status.State in [TNativeHandleFieldState.Unnamed, TNativeHandleFieldState.Skipped]) and
        (Header.Stage <> 3) then Exit;
    end;
    case Header.Stage of
      1: ADetail.BasicStatus := Status;
      2: ADetail.TypeStatus := Status;
      3: ADetail.NameStatus := Status;
    end;
    Inc(AStages);
    Inc(Offset, Size);
  end;
  if (AStages = 3) and (Offset <> Length(ABytes)) then Exit;
  Result := True;
end;

end.
