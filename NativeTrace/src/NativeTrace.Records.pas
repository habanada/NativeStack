// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeTrace.Records;

interface

uses
  Winapi.Windows;

{$ALIGN 8}

type
  TTraceEventDescriptor = record
    Id: Word;
    Version: Byte;
    Channel: Byte;
    Level: Byte;
    Opcode: Byte;
    Task: Word;
    Keyword: UInt64;
  end;

  TTraceEventHeader = record
    Size: Word;
    HeaderType: Word;
    Flags: Word;
    EventProperty: Word;
    ThreadId: Cardinal;
    ProcessId: Cardinal;
    TimeStamp: Int64;
    ProviderId: TGUID;
    Descriptor: TTraceEventDescriptor;
    ProcessorTime: UInt64;
    ActivityId: TGUID;
  end;

  TTraceBufferContext = record
    ProcessorIndex: Word;
    LoggerId: Word;
  end;

  TTraceExtendedDataItem = record
    Reserved1: Word;
    ExtType: Word;
    Linkage: Word;
    DataSize: Word;
    DataPtr: UInt64;
  end;
  PTraceExtendedDataItem = ^TTraceExtendedDataItem;

  TTraceEventRecord = record
    EventHeader: TTraceEventHeader;
    BufferContext: TTraceBufferContext;
    ExtendedDataCount: Word;
    UserDataLength: Word;
    ExtendedData: PTraceExtendedDataItem;
    UserData: Pointer;
    UserContext: Pointer;
  end;
  PTraceEventRecord = ^TTraceEventRecord;

  TLegacyEventTraceHeader = record
    Size: Word;
    FieldTypeFlags: Word;
    Version: Cardinal;
    ThreadId: Cardinal;
    ProcessId: Cardinal;
    TimeStamp: Int64;
    EventGuid: TGUID;
    ProcessorTime: UInt64;
  end;

  TLegacyEventTrace = record
    Header: TLegacyEventTraceHeader;
    InstanceId: Cardinal;
    ParentInstanceId: Cardinal;
    ParentGuid: TGUID;
    MofData: Pointer;
    MofLength: Cardinal;
    ClientContext: Cardinal;
  end;

  TTraceLogfileHeader = record
    BufferSize: Cardinal;
    Version: Cardinal;
    ProviderVersion: Cardinal;
    NumberOfProcessors: Cardinal;
    EndTime: Int64;
    TimerResolution: Cardinal;
    MaximumFileSize: Cardinal;
    LogFileMode: Cardinal;
    BuffersWritten: Cardinal;
    LogInstanceGuid: TGUID;
    LoggerName: PWideChar;
    LogFileName: PWideChar;
    TimeZone: array[0..171] of Byte;
    BootTime: Int64;
    PerfFreq: Int64;
    StartTime: Int64;
    ReservedFlags: Cardinal;
    BuffersLost: Cardinal;
  end;

  TTraceEventRecordCallback = procedure(ARecord: PTraceEventRecord); stdcall;

  TTraceEventLogfileW = record
    LogFileName: PWideChar;
    LoggerName: PWideChar;
    CurrentTime: Int64;
    BuffersRead: Cardinal;
    ProcessTraceMode: Cardinal;
    CurrentEvent: TLegacyEventTrace;
    LogfileHeader: TTraceLogfileHeader;
    BufferCallback: Pointer;
    BufferSize: Cardinal;
    Filled: Cardinal;
    EventsLost: Cardinal;
    EventRecordCallback: TTraceEventRecordCallback;
    IsKernelTrace: Cardinal;
    Context: Pointer;
  end;

const
  TraceModeRealTime = $00000100;
  TraceModeEventRecord = $10000000;
  TraceInvalidProcessHandle = UInt64(High(NativeUInt));

implementation

end.
