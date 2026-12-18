// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeProcesses.NtApi.Types;

interface

uses
  System.SysUtils;

type
  TNtStatus = Longint;

  TNtUnicodeString = record
    Length: Word;
    MaximumLength: Word;
    Buffer: PWideChar;
  end;

  TSystemProcessInformationHeader = record
    NextEntryOffset: Cardinal;
    NumberOfThreads: Cardinal;
    WorkingSetPrivateSize: Int64;
    HardFaultCount: Cardinal;
    NumberOfThreadsHighWatermark: Cardinal;
    CycleTime: UInt64;
    CreateTime: Int64;
    UserTime: Int64;
    KernelTime: Int64;
    ImageName: TNtUnicodeString;
    BasePriority: Longint;
    UniqueProcessId: NativeUInt;
    InheritedFromUniqueProcessId: NativeUInt;
    HandleCount: Cardinal;
    SessionId: Cardinal;
  end;
  PSystemProcessInformationHeader = ^TSystemProcessInformationHeader;

const
  NtSystemProcessInformation = 5;
  NtStatusSuccess = 0;
  NtStatusInfoLengthMismatch = TNtStatus(-1073741820);
  NtStatusBufferTooSmall = TNtStatus(-1073741789);
  NtStatusBufferOverflow = TNtStatus(-2147483643);

function NtSucceeded(const AStatus: TNtStatus): Boolean;

implementation

function NtSucceeded(const AStatus: TNtStatus): Boolean;
begin
  Result := AStatus >= 0;
end;

end.
