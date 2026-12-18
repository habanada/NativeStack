// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program TraceAbiTests;

{$APPTYPE CONSOLE}

uses
  System.SysUtils, NativeTrace.Records in '..\NativeTrace\src\NativeTrace.Records.pas', NativeTrace.WinApi in '..\NativeTrace\src\NativeTrace.WinApi.pas', NativeTrace.Tdh in '..\NativeTrace\src\NativeTrace.Tdh.pas';

procedure AssertSize(const AName: string; AActual, AExpected: NativeUInt);
begin
  if AActual <> AExpected then
    raise Exception.CreateFmt('%s ABI size %d, expected %d', [AName, AActual, AExpected]);
end;

procedure AssertOffset(const AName: string; AActual, AExpected: NativeUInt);
begin
  if AActual <> AExpected then
    raise Exception.CreateFmt('%s ABI offset %d, expected %d', [AName, AActual, AExpected]);
end;

procedure Run;
var
  LRecord: TTraceEventRecord;
  LLogfile: TTraceEventLogfileW;
  LProperties: TEventTraceProperties;
  LTdhInfo: TNativeTraceEventInfoHeader;
  LEnableParameters: TNativeTraceEnableParameters;
begin
  AssertSize('EVENT_DESCRIPTOR', SizeOf(TTraceEventDescriptor), 16);
  AssertSize('EVENT_HEADER', SizeOf(TTraceEventHeader), 80);
  AssertSize('EVENT_TRACE_HEADER', SizeOf(TLegacyEventTraceHeader), 48);
  AssertSize('EVENT_TRACE_PROPERTIES', SizeOf(TEventTraceProperties), 120 - (8 - SizeOf(Pointer)));
  AssertSize('ExtendedDataItem', SizeOf(TTraceExtendedDataItem), 16);
  AssertSize('TRACE_EVENT_INFO header', SizeOf(TNativeTraceEventInfoHeader), 112);
  AssertSize('EVENT_PROPERTY_INFO', SizeOf(TNativeTracePropertyInfo), 24);
  AssertSize('PROPERTY_DATA_DESCRIPTOR', SizeOf(TNativeTracePropertyDescriptor), 16);
  AssertOffset('TRACE_EVENT_INFO.PropertyCount', NativeUInt(@LTdhInfo.PropertyCount) - NativeUInt(@LTdhInfo), 100);
  if SizeOf(Pointer) = 8 then
  begin
    AssertSize('ENABLE_TRACE_PARAMETERS', SizeOf(TNativeTraceEnableParameters), 48);
    AssertOffset('ENABLE_TRACE_PARAMETERS.EnableFilterDesc', NativeUInt(@LEnableParameters.EnableFilterDesc) - NativeUInt(@LEnableParameters), 32);
    AssertSize('EVENT_RECORD', SizeOf(TTraceEventRecord), 112);
    AssertSize('EVENT_TRACE', SizeOf(TLegacyEventTrace), 88);
    AssertSize('TRACE_LOGFILE_HEADER', SizeOf(TTraceLogfileHeader), 280);
    AssertSize('EVENT_TRACE_LOGFILEW', SizeOf(TTraceEventLogfileW), 448);
    AssertOffset('EVENT_RECORD.UserData', NativeUInt(@LRecord.UserData) - NativeUInt(@LRecord), 96);
    AssertOffset('EVENT_TRACE_LOGFILEW.EventRecordCallback', NativeUInt(@@LLogfile.EventRecordCallback) - NativeUInt(@LLogfile), 424);
    AssertOffset('EVENT_TRACE_LOGFILEW.Context', NativeUInt(@LLogfile.Context) - NativeUInt(@LLogfile), 440);
  end;
  AssertOffset('EVENT_RECORD.EventHeader', NativeUInt(@LRecord.EventHeader) - NativeUInt(@LRecord), 0);
  AssertOffset('EVENT_RECORD.ExtendedDataCount', NativeUInt(@LRecord.ExtendedDataCount) - NativeUInt(@LRecord), 84);
  AssertOffset('EVENT_TRACE_PROPERTIES.LoggerNameOffset', NativeUInt(@LProperties.LoggerNameOffset) - NativeUInt(@LProperties), SizeOf(TEventTraceProperties) - 4);
end;

begin
  try
    Run;
    Writeln('PASS: ETW ABI size and offset checks');
  except
    on E: Exception do
    begin
      Writeln(ErrOutput, 'FAIL: ', E.Message);
      ExitCode := 1;
    end;
  end;
end.
