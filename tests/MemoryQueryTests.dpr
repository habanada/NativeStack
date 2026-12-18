// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program MemoryQueryTests;

{$APPTYPE CONSOLE}

uses
  Winapi.Windows, System.SysUtils, NativeProcesses.NtApi.Types in '..\NativeProcesses\src\NativeProcesses.NtApi.Types.pas',
  NativeProcesses.NtApi.Memory in '..\NativeProcesses\src\NativeProcesses.NtApi.Memory.pas', NativeProcesses.Memory in '..\NativeProcesses\src\NativeProcesses.Memory.pas';

type
  TMockMemoryQuery = class(TInterfacedObject, INtMemoryQuery)
  public
    function QueryVirtualMemory(AHandle: THandle; AAddress: Pointer; AInfoClass: Cardinal; ABuffer: Pointer; ABufferLength: NativeUInt; out AReturnLength: NativeUInt): TNtStatus;
    function ReadVirtualMemory(AHandle: THandle; AAddress: Pointer; ABuffer: Pointer; AByteCount: NativeUInt; out ABytesRead: NativeUInt): TNtStatus;
    function GetBackendName: string;
  end;

function TMockMemoryQuery.QueryVirtualMemory(AHandle: THandle; AAddress: Pointer; AInfoClass: Cardinal; ABuffer: Pointer; ABufferLength: NativeUInt; out AReturnLength: NativeUInt): TNtStatus;
var
  LInfo: PNtMemoryBasicInformation;
begin
  if (AHandle <> 456) or (NativeUInt(AAddress) <> $10000) or (AInfoClass <> NtMemoryBasicInformation) or
    (ABufferLength < SizeOf(TNtMemoryBasicInformation)) then raise Exception.Create('Invalid region request');
  LInfo := ABuffer;
  LInfo^ := Default(TNtMemoryBasicInformation);
  LInfo^.BaseAddress := Pointer(NativeUInt($10000));
  LInfo^.AllocationBase := Pointer(NativeUInt($10000));
  LInfo^.RegionSize := $2000;
  LInfo^.State := MEM_COMMIT;
  LInfo^.Protect := PAGE_READWRITE;
  AReturnLength := SizeOf(TNtMemoryBasicInformation);
  Result := NtStatusSuccess;
end;

function TMockMemoryQuery.ReadVirtualMemory(AHandle: THandle; AAddress: Pointer; ABuffer: Pointer; AByteCount: NativeUInt; out ABytesRead: NativeUInt): TNtStatus;
begin
  if (AHandle <> 456) or (NativeUInt(AAddress) <> $10000) or (AByteCount <> 4) then
    raise Exception.Create('Invalid read request');
  PByte(ABuffer)^ := 123;
  PByte(NativeUInt(ABuffer) + 1)^ := 45;
  ABytesRead := 2;
  Result := NtStatusSuccess;
end;

function TMockMemoryQuery.GetBackendName: string;
begin
  Result := 'mock';
end;

procedure Run;
var
  LInspector: TNativeMemoryInspector;
  LRegion: TNativeMemoryRegion;
  LBytes: TBytes;
begin
  LInspector := TNativeMemoryInspector.Create(TMockMemoryQuery.Create);
  try
    LRegion := LInspector.QueryRegion(456, $10000);
    if (LRegion.RegionSize <> $2000) or (LRegion.State <> MEM_COMMIT) then
      raise Exception.Create('Region fields mismatch');
    LBytes := LInspector.ReadBytes(456, $10000, 4);
    if (Length(LBytes) <> 2) or (LBytes[0] <> 123) or (LBytes[1] <> 45) then
      raise Exception.Create('Partial read length mismatch');
  finally
    LInspector.Free;
  end;
end;

begin
  try
    Run;
    Writeln('PASS: query region, partial read, bounded read size');
  except
    on E: Exception do
    begin
      Writeln(ErrOutput, 'FAIL: ', E.Message);
      ExitCode := 1;
    end;
  end;
end.
