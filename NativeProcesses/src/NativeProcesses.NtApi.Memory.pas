// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeProcesses.NtApi.Memory;

interface

uses
  Winapi.Windows, NativeProcesses.NtApi.Types;

{$ALIGN 8}

type
  TNtMemoryBasicInformation = record
    BaseAddress: Pointer;
    AllocationBase: Pointer;
    AllocationProtect: Cardinal;
    RegionSize: NativeUInt;
    State: Cardinal;
    Protect: Cardinal;
    MemoryType: Cardinal;
  end;

  PNtMemoryBasicInformation = ^TNtMemoryBasicInformation;

  INtMemoryQuery = interface
    ['{3778A29B-21A2-4CB5-A72D-38BBAB6DD014}']
    function QueryVirtualMemory(AHandle: THandle; AAddress: Pointer; AInfoClass: Cardinal; ABuffer: Pointer; ABufferLength: NativeUInt; out AReturnLength: NativeUInt): TNtStatus;
    function ReadVirtualMemory(AHandle: THandle; AAddress: Pointer; ABuffer: Pointer; AByteCount: NativeUInt; out ABytesRead: NativeUInt): TNtStatus;
    function GetBackendName: string;
    property BackendName: string read GetBackendName;
  end;

const
  NtMemoryBasicInformation = 0;

implementation

end.
