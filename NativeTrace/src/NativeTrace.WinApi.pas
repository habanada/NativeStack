// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeTrace.WinApi;

interface

uses
  Winapi.Windows;

type
  TTraceHandle = UInt64;

  TTraceWnodeHeader = record
    BufferSize: Cardinal;
    ProviderId: Cardinal;
    HistoricalContext: UInt64;
    TimeStamp: Int64;
    Guid: TGUID;
    ClientContext: Cardinal;
    Flags: Cardinal;
  end;

  TEventTraceProperties = record
    Wnode: TTraceWnodeHeader;
    BufferSize: Cardinal;
    MinimumBuffers: Cardinal;
    MaximumBuffers: Cardinal;
    MaximumFileSize: Cardinal;
    LogFileMode: Cardinal;
    FlushTimer: Cardinal;
    EnableFlags: Cardinal;
    AgeLimit: Longint;
    NumberOfBuffers: Cardinal;
    FreeBuffers: Cardinal;
    EventsLost: Cardinal;
    BuffersWritten: Cardinal;
    LogBuffersLost: Cardinal;
    RealTimeBuffersLost: Cardinal;
    LoggerThreadId: THandle;
    LogFileNameOffset: Cardinal;
    LoggerNameOffset: Cardinal;
  end;
  PEventTraceProperties = ^TEventTraceProperties;

  TNativeTraceEnableParameters = record
    Version: Cardinal;
    EnableProperty: Cardinal;
    ControlFlags: Cardinal;
    SourceId: TGUID;
    EnableFilterDesc: Pointer;
    FilterDescCount: Cardinal;
  end;

const
  TraceWnodeFlagTracedGuid = $00020000;
  TraceRealTimeMode = $00000100;
  TraceSystemLoggerMode = $02000000;
  TraceControlQuery = 0;
  TraceControlStop = 1;
  TraceProviderEnable = 1;
  TraceProviderDisable = 0;
  TraceEnableParametersVersion2 = 2;
  TraceEnableProcessStartKey = $00000080;

function StartTraceW(out AHandle: TTraceHandle; AName: PWideChar; AProperties: PEventTraceProperties): Cardinal; stdcall; external 'advapi32.dll' name 'StartTraceW';
function ControlTraceW(AHandle: TTraceHandle; AName: PWideChar; AProperties: PEventTraceProperties; AControlCode: Cardinal): Cardinal; stdcall; external 'advapi32.dll' name 'ControlTraceW';
function EnableTraceEx2(AHandle: TTraceHandle; AProviderId: PGUID; AControlCode: Cardinal; ALevel: Byte; AMatchAnyKeyword, AMatchAllKeyword: UInt64; ATimeout: Cardinal; AParameters: Pointer): Cardinal; stdcall; external 'advapi32.dll' name 'EnableTraceEx2';

implementation

end.
