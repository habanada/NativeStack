// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeProcesses.NtApi.Provider;

interface

uses
  NativeProcesses.NtApi.Types;

type
  INtSystemInformation = interface
    ['{B5E29151-A1D8-4EBC-8CB5-B87620F41943}']
    function QuerySystemInformation(const AInfoClass: Cardinal; ABuffer: Pointer; const ABufferLength: Cardinal; out AReturnLength: Cardinal): TNtStatus;
    function GetBackendName: string;
    property BackendName: string read GetBackendName;
  end;

implementation

end.
