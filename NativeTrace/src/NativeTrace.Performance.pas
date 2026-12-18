// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeTrace.Performance;

interface

{$SCOPEDENUMS ON}

uses
  NativeTrace.Events;

type
  TNativePerformanceKind = (HardFault, CpuSample, VirtualAlloc, VirtualFree);
  TNativePerformanceSignal = record
    Kind: TNativePerformanceKind;
    Timestamp: Int64;
    ProcessId: Cardinal;
    ThreadId: Cardinal;
    Address: UInt64;
    Size: UInt64;
    FileKey: UInt64;
    ReadOffset: UInt64;
    InitialTime: Int64;
    MemoryFlags: Cardinal;
    HasMemoryFlags: Boolean;
    SampleCount: Word;
    SampleFlags: Byte;
    SamplePriority: Byte;
    ProcessorIndex: Word;
  end;

  TNativeTracePerformance = class
  public
    class function IsCandidate(const AEvent: TNativeTraceEvent): Boolean; static;
    class function TryParse(const AEvent: TNativeTraceEvent;
      out ASignal: TNativePerformanceSignal): Boolean; static;
  end;

const
  NativeTraceMemoryGuid: TGUID = '{3D6FA8D3-FE05-11D0-9DDA-00C04FD7BA7C}';
  NativeTracePerfInfoGuid: TGUID = '{CE1DBFB4-137E-4DA6-87B0-3F59AA102CBC}';

implementation

uses
  System.SysUtils;

class function TNativeTracePerformance.IsCandidate(const AEvent: TNativeTraceEvent): Boolean;
begin
  Result := (IsEqualGUID(AEvent.ProviderId, NativeTraceMemoryGuid) and
    (AEvent.Descriptor.Opcode in [32, 98, 99])) or
    (IsEqualGUID(AEvent.ProviderId, NativeTracePerfInfoGuid) and (AEvent.Descriptor.Opcode = 46));
end;

class function TNativeTracePerformance.TryParse(const AEvent: TNativeTraceEvent;
  out ASignal: TNativePerformanceSignal): Boolean;
var
  Width, Required, I: Integer;
  Signal: TNativePerformanceSignal;
  function ReadValue(AOffset, ABytes: Integer): UInt64;
  begin
    Result := 0;
    Move(AEvent.UserData[AOffset], Result, ABytes);
  end;
begin
  Result := False;
  ASignal := Default(TNativePerformanceSignal);
  if not IsCandidate(AEvent) or (AEvent.Descriptor.Version <> 2) then Exit;
  // Known classic layouts only. Header PID/TID can identify an emitter, not the target.
  if ((AEvent.HeaderFlags and $0100) = 0) or ((AEvent.HeaderFlags and $000C) <> 0) then Exit;
  for I := 0 to High(AEvent.ExtendedData) do
    if AEvent.ExtendedData[I].ExtType = 11 then Exit;
  case AEvent.HeaderFlags and $0060 of
    $0020: Width := 4;
    $0040: Width := 8;
  else Exit;
  end;
  if AEvent.Descriptor.Opcode = 32 then Required := 24 + Width * 2
  else if AEvent.Descriptor.Opcode = 46 then Required := Width + 8
  else Required := Width * 2 + 8;
  if Length(AEvent.UserData) <> Required then
    if not ((AEvent.Descriptor.Opcode in [98, 99]) and
      (Length(AEvent.UserData) = Required - 4)) then Exit;
  Signal := Default(TNativePerformanceSignal);
  Signal.Timestamp := AEvent.TimeStamp;
  Signal.ProcessorIndex := AEvent.ProcessorIndex;
  case AEvent.Descriptor.Opcode of
    32:
      begin
        Signal.Kind := TNativePerformanceKind.HardFault;
        Move(AEvent.UserData[0], Signal.InitialTime, 8);
        Signal.ReadOffset := ReadValue(8, 8);
        Signal.Address := ReadValue(16, Width);
        Signal.FileKey := ReadValue(16 + Width, Width);
        Signal.ThreadId := Cardinal(ReadValue(16 + Width * 2, 4));
        Signal.Size := ReadValue(20 + Width * 2, 4);
      end;
    46:
      begin
        Signal.Kind := TNativePerformanceKind.CpuSample;
        Signal.Address := ReadValue(0, Width);
        Signal.ThreadId := Cardinal(ReadValue(Width, 4));
        Signal.SampleCount := Word(ReadValue(Width + 4, 2));
        Signal.SampleFlags := AEvent.UserData[Width + 6];
        Signal.SamplePriority := AEvent.UserData[Width + 7];
      end;
    98, 99:
      begin
        Signal.Kind := TNativePerformanceKind.VirtualAlloc;
        if AEvent.Descriptor.Opcode = 99 then Signal.Kind := TNativePerformanceKind.VirtualFree;
        Signal.Address := ReadValue(0, Width);
        Signal.Size := ReadValue(Width, Width);
        Signal.ProcessId := Cardinal(ReadValue(Width * 2, 4));
        Signal.HasMemoryFlags := Length(AEvent.UserData) = Required;
        if Signal.HasMemoryFlags then Signal.MemoryFlags := Cardinal(ReadValue(Width * 2 + 4, 4));
        if (Signal.ProcessId = 0) or (Signal.ProcessId = High(Cardinal)) then Exit;
        if Signal.Size > High(UInt64) - Signal.Address then Exit;
        if (Width = 4) and (Signal.Address + Signal.Size > UInt64($100000000)) then Exit;
      end;
  end;
  if Signal.Kind in [TNativePerformanceKind.HardFault, TNativePerformanceKind.CpuSample] then
    if (Signal.ThreadId = High(Cardinal)) or
      ((Signal.ThreadId = 0) and (Signal.Kind = TNativePerformanceKind.HardFault)) then Exit;
  ASignal := Signal;
  Result := True;
end;

end.
