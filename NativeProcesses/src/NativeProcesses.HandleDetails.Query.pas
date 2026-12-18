// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeProcesses.HandleDetails.Query;

interface

{$B-}

uses
  Winapi.Windows, System.SysUtils, System.Classes, NativeProcesses.HandleDetails, NativeProcesses.NtApi.ObjectQuery;

function QueryNativeHandleField(const ABackend: INtObjectQuery; AHandle: THandle; AClass: Cardinal;
  out APayload: TBytes): TNativeHandleFieldStatus;
procedure RunNativeHandleWorker(const ABackend: INtObjectQuery = nil);

implementation

uses
  NativeProcesses.NtApi.Types, NativeProcesses.Objects, NativeProcesses.HandleDetails.Protocol;

// IsProcessInJob writes a Win32 BOOL (4 bytes), not a Delphi ByteBool.
function NativeHandleIsProcessInJob(AProcess, AJob: THandle; var AInJob: BOOL): BOOL; stdcall;
  external 'kernel32.dll' name 'IsProcessInJob';

function QueryNativeHandleField(const ABackend: INtObjectQuery; AHandle: THandle; AClass: Cardinal;
  out APayload: TBytes): TNativeHandleFieldStatus;
var
  Buffer: TBytes;
  Status: TNtStatus;
  Size, Required, Actual, Next: Cardinal;
  Name: TNtUnicodeString;
  Base, Address: NativeUInt;
  I: Integer;
begin
  if (SizeOf(Pointer) <> 8) or (SizeOf(TNtUnicodeString) <> 16) then
    raise ENotSupportedException.Create('Handle fields require Win64');
  if ABackend = nil then raise EArgumentNilException.Create('ABackend');
  if AClass > 2 then raise EArgumentOutOfRangeException.Create('Object information class');
  APayload := nil;
  Result := Default(TNativeHandleFieldStatus);
  Result.State := TNativeHandleFieldState.Failed;
  Size := 256;
  // ObjectBasicInformation requires the exact fixed structure size.
  if AClass = 0 then Size := SizeOf(TNativeObjectBasicInfo);
  for I := 1 to 10 do
  begin
    SetLength(Buffer, Size);
    Required := 0;
    Status := ABackend.QueryObject(AHandle, AClass, @Buffer[0], Size, Required);
    Result.NtStatus := Cardinal(Status);
    if Status = 0 then
    begin
      Actual := Required;
      if Actual = 0 then Actual := Size;
      if Actual > Size then Break;
      if AClass = 0 then
      begin
        if Actual < SizeOf(TNativeObjectBasicInfo) then Break;
        APayload := Copy(Buffer, 0, SizeOf(TNativeObjectBasicInfo));
      end
      else
      begin
        if Actual < SizeOf(Name) then Break;
        Move(Buffer[0], Name, SizeOf(Name));
        if ((Name.Length and 1) <> 0) or ((Name.MaximumLength and 1) <> 0) or
          (Name.Length > Name.MaximumLength) then Break;
        if Name.Length = 0 then
        begin
          if AClass = 1 then Result.State := TNativeHandleFieldState.Unnamed
          else Result.State := TNativeHandleFieldState.Malformed;
          Exit;
        end;
        Base := NativeUInt(@Buffer[0]);
        Address := NativeUInt(Name.Buffer);
        if ((Address and 1) <> 0) or (Address < Base + SizeOf(Name)) or (Name.Length > Actual) or
          (Address - Base > Actual - Name.Length) then Break;
        SetLength(APayload, Name.Length);
        Move(Pointer(Address)^, APayload[0], Name.Length);
      end;
      Result.State := TNativeHandleFieldState.Available;
      Exit;
    end;
    if not ((Status = NtStatusInfoLengthMismatch) or (Status = NtStatusBufferTooSmall) or
      (Status = NtStatusBufferOverflow)) then
    begin
      case Cardinal(Status) of
        $C0000022: Result.State := TNativeHandleFieldState.AccessDenied;
        $C0000008: Result.State := TNativeHandleFieldState.Gone;
        $C0000002, $C0000003, $C00000BB: Result.State := TNativeHandleFieldState.Unsupported;
      end;
      Exit;
    end;
    if AClass = 0 then Break;
    if (Size >= NativeHandleMaxPayload) or (Required > NativeHandleMaxPayload) then Break;
    Next := Size * 2;
    if Required > Next then Next := Required;
    if Next > NativeHandleMaxPayload then Next := NativeHandleMaxPayload;
    Size := Next;
  end;
  Result.State := TNativeHandleFieldState.Malformed;
  Result.Win32Error := ERROR_INVALID_DATA;
end;

procedure RunNativeHandleWorker(const ABackend: INtObjectQuery);
var
  Request: TNativeHandleRequest;
  Backend: INtObjectQuery;
  Payload, Frame: TBytes;
  Status: TNativeHandleFieldStatus;
  Input, Output: THandle;
  Count, Offset: DWORD;
  Stage: Integer;
  InJob: BOOL;
begin
  if SizeOf(Pointer) <> 8 then raise ENotSupportedException.Create('Handle worker requires Win64');
  Input := GetStdHandle(STD_INPUT_HANDLE);
  Output := GetStdHandle(STD_OUTPUT_HANDLE);
  if (GetFileType(Input) <> FILE_TYPE_PIPE) or (GetFileType(Output) <> FILE_TYPE_PIPE) or
    not NativeHandleIsProcessInJob(GetCurrentProcess, 0, InJob) or not InJob then
    raise EArgumentException.Create('Handle worker requires private pipes and an assigned job');
  Offset := 0;
  while Offset < SizeOf(Request) do
  begin
    if not ReadFile(Input, PByte(NativeUInt(@Request) + Offset)^, SizeOf(Request) - Offset, Count, nil) or
      (Count = 0) then raise EReadError.Create('Handle worker request truncated');
    Inc(Offset, Count);
  end;
  if (Request.Magic <> NativeHandleWireMagic) or (Request.Version <> NativeHandleWireVersion) or
    ((Request.Flags and not 1) <> 0) or (Request.HandleValue = 0) or
    (Request.HandleValue >= High(NativeUInt) - 16) then
    raise EArgumentException.Create('Invalid handle worker request');
  Backend := ABackend;
  try
    if Backend = nil then Backend := TNtdllObjectQuery.Create;
    for Stage := 1 to 3 do
    begin
      if Stage = 1 then Status := QueryNativeHandleField(Backend, THandle(Request.HandleValue), 0, Payload)
      else if Stage = 2 then Status := QueryNativeHandleField(Backend, THandle(Request.HandleValue), 2, Payload)
      else if (Request.Flags and 1) <> 0 then
        Status := QueryNativeHandleField(Backend, THandle(Request.HandleValue), 1, Payload)
      else
      begin
        Status := Default(TNativeHandleFieldStatus);
        Status.State := TNativeHandleFieldState.Skipped;
        Payload := nil;
      end;
      Frame := NativeHandleFrame(Stage, Request.RequestId, Status, Payload);
      Offset := 0;
      while Offset < Cardinal(Length(Frame)) do
      begin
        if not WriteFile(Output, Frame[Offset], Length(Frame) - Integer(Offset), Count, nil) or
          (Count = 0) then raise EWriteError.Create('Handle worker response failed');
        Inc(Offset, Count);
      end;
    end;
  finally CloseHandle(THandle(Request.HandleValue)); end;
end;

end.
