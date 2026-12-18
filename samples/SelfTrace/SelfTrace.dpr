// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program SelfTrace;

{$APPTYPE CONSOLE}

uses
  NativeTrace.Queue in '..\..\NativeTrace\src\NativeTrace.Queue.pas',
  NativeTrace.Records in '..\..\NativeTrace\src\NativeTrace.Records.pas',
  NativeTrace.RecordView in '..\..\NativeTrace\src\NativeTrace.RecordView.pas',
  NativeTrace.Tdh in '..\..\NativeTrace\src\NativeTrace.Tdh.pas',
  NativeTrace.WinApi in '..\..\NativeTrace\src\NativeTrace.WinApi.pas',
  Winapi.Windows, System.SysUtils, System.SyncObjs, NativeTrace.Session in '..\..\NativeTrace\src\NativeTrace.Session.pas', NativeTrace.Consumer in '..\..\NativeTrace\src\NativeTrace.Consumer.pas',
  NativeTrace.Events in '..\..\NativeTrace\src\NativeTrace.Events.pas', NativeTrace.Metadata in '..\..\NativeTrace\src\NativeTrace.Metadata.pas';

function EventRegister(AProviderId: PGUID; ACallback: Pointer; AContext: Pointer; out ARegHandle: UInt64): Cardinal; stdcall; external 'advapi32.dll' name 'EventRegister';
function EventWriteString(ARegHandle: UInt64; ALevel: Byte; AKeyword: UInt64; AMessage: PWideChar): Cardinal; stdcall; external 'advapi32.dll' name 'EventWriteString';
function EventUnregister(ARegHandle: UInt64): Cardinal; stdcall; external 'advapi32.dll' name 'EventUnregister';

var
  ProviderId: TGUID;
  RegHandle: UInt64;
  Session: TNativeTraceSession;
  Consumer: TNativeTraceConsumer;
  Decoder: TNativeTraceMetadataDecoder;
  Stats: TNativeTraceConsumerStats;
  I: Integer;
  LError: Cardinal;
  Received: Int64;
begin
  try
    ProviderId := StringToGUID('{D1AB301A-4C6F-4D7D-B630-C961B1A3C123}');
    RegHandle := 0;
    Received := 0;
    Decoder := TNativeTraceMetadataDecoder.Create;
    try
      Session := TNativeTraceSession.Create('NativeTrace_SelfTest_' + IntToStr(GetCurrentProcessId));
      try
        Session.Start;
        try
          Session.EnableProvider(ProviderId);
          Consumer := TNativeTraceConsumer.Create(Session.SessionName, 1024);
          try
            Consumer.OnEvent := procedure(const AEvent: TNativeTraceEvent)
              var
                Meta: TNativeTraceMetadata;
              begin
                if not IsEqualGUID(AEvent.ProviderId, ProviderId) then Exit;
                TInterlocked.Increment(Received);
                Meta := Decoder.Decode(AEvent);
                Writeln('Captured PID=', AEvent.ProcessId, ' bytes=', Length(AEvent.UserData),
                  ' provider=', Meta.ProviderName, ' schema_status=', Meta.Status);
              end;
            Consumer.Start;
            try
              LError := EventRegister(@ProviderId, nil, nil, RegHandle);
              if LError <> ERROR_SUCCESS then raise Exception.CreateFmt('EventRegister failed: %d', [LError]);
              try
                Sleep(300);
                for I := 1 to 10 do
                begin
                  LError := EventWriteString(RegHandle, 4, 0, PWideChar('NativeTrace verification ' + IntToStr(I)));
                  if LError <> ERROR_SUCCESS then raise Exception.CreateFmt('EventWriteString failed: %d', [LError]);
                end;
                for I := 1 to 50 do
                begin
                  if TInterlocked.CompareExchange(Received, Int64(0), Int64(0)) > 0 then Break;
                  Sleep(100);
                end;
              finally
                EventUnregister(RegHandle);
              end;
            finally
              Consumer.Stop;
            end;
            Stats := Consumer.Snapshot;
            if Received = 0 then raise Exception.Create('No ETW self-test events were delivered');
            Writeln('Accepted=', Stats.Queue.Accepted, ' Dropped=', Stats.Queue.Dropped,
              ' Delivered=', Stats.Delivered, ' Invalid=', Stats.InvalidEvents,
              ' HandlerFailures=', Stats.HandlerFailures, ' ProcessTraceError=', Stats.ProcessTraceError);
          finally
            Consumer.Free;
          end;
        finally
          Session.Stop;
        end;
      finally
        Session.Free;
      end;
    finally
      Decoder.Free;
    end;
  except
    on E: Exception do
    begin
      Writeln(ErrOutput, E.ClassName, ': ', E.Message);
      ExitCode := 1;
    end;
  end;
end.
