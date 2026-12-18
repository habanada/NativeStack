// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeProcesses.NtApi.Process;

interface

uses
  Winapi.Windows, NativeProcesses.NtApi.Types;

{$ALIGN 8}

type
  TNtObjectAttributes = record
    Length: Cardinal;
    RootDirectory: THandle;
    ObjectName: Pointer;
    Attributes: Cardinal;
    SecurityDescriptor: Pointer;
    SecurityQualityOfService: Pointer;
  end;

  TNtClientId = record
    UniqueProcess: THandle;
    UniqueThread: THandle;
  end;

  TNtProcessBasicInformation = record
    ExitStatus: TNtStatus;
    PebBaseAddress: Pointer;
    AffinityMask: NativeUInt;
    BasePriority: Longint;
    UniqueProcessId: NativeUInt;
    InheritedFromUniqueProcessId: NativeUInt;
  end;

  PNtProcessBasicInformation = ^TNtProcessBasicInformation;

  INtProcessQuery = interface
    ['{0767B553-70E6-43B3-A1EF-B89640BF8D84}']
    function OpenProcess(AProcessId: NativeUInt; ADesiredAccess: Cardinal; out AHandle: THandle): TNtStatus;
    function QueryInformation(AHandle: THandle; AInfoClass: Cardinal; ABuffer: Pointer; ABufferLength: Cardinal; out AReturnLength: Cardinal): TNtStatus;
    function CloseProcess(AHandle: THandle): TNtStatus;
    function GetBackendName: string;
    property BackendName: string read GetBackendName;
  end;

const
  NtProcessBasicInformation = 0;

implementation

end.
