// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeProcesses.NtApi.Buffer;

interface

uses
  System.SysUtils, NativeProcesses.NtApi.Provider;

function QueryNativeSystemBuffer(const AProvider: INtSystemInformation; AInfoClass: Cardinal; AInitialBytes: Cardinal = 1048576; AMaxBytes: Cardinal = 67108864): TBytes;

implementation

uses
  NativeProcesses.NtApi.Types;

function QueryNativeSystemBuffer(const AProvider: INtSystemInformation; AInfoClass, AInitialBytes, AMaxBytes: Cardinal): TBytes;
var
  Requested, Required, NextSize: Cardinal;
  Status: TNtStatus;
begin
  if AProvider = nil then raise EArgumentNilException.Create('AProvider');
  if (AInitialBytes = 0) or (AMaxBytes < AInitialBytes) or (AMaxBytes > Cardinal(High(Integer))) then
    raise EArgumentOutOfRangeException.Create('Buffer limits');
  Requested := AInitialBytes;
  repeat
    SetLength(Result, Requested);
    Required := 0;
    Status := AProvider.QuerySystemInformation(AInfoClass, @Result[0], Requested, Required);
    if NtSucceeded(Status) then
    begin
      if (Required > Requested) then raise Exception.Create('Native provider returned an invalid length');
      if (Required > 0) and (AInfoClass <> NtSystemProcessInformation) then SetLength(Result, Required);
      Exit;
    end;
    if (Status <> NtStatusInfoLengthMismatch) and (Status <> NtStatusBufferTooSmall) and (Status <> NtStatusBufferOverflow) then
      raise Exception.CreateFmt('NtQuerySystemInformation(%d): 0x%.8x', [AInfoClass, Cardinal(Status)]);
    if Requested = AMaxBytes then raise Exception.Create('Native system query exceeded its configured buffer limit');
    if Requested > AMaxBytes div 2 then NextSize := AMaxBytes else NextSize := Requested * 2;
    if Required > NextSize then
    begin
      if Required > AMaxBytes then NextSize := AMaxBytes
      else if Required > AMaxBytes - 65536 then NextSize := AMaxBytes
      else NextSize := Required + 65536;
    end;
    Requested := NextSize;
  until False;
end;

end.
