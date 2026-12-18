// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program TraceSession;

{$APPTYPE CONSOLE}

uses
  System.SysUtils,
  NativeTrace.Session in '..\..\NativeTrace\src\NativeTrace.Session.pas',
  NativeTrace.WinApi in '..\..\NativeTrace\src\NativeTrace.WinApi.pas';

var
  Session: TNativeTraceSession;
begin
  try
    Session := TNativeTraceSession.Create('NativeTrace.Sample');
    try
      Session.Start;
      Writeln('Session started: ', Session.SessionName);
      Writeln('Press ENTER to stop');
      Readln;
      Session.Stop;
    finally
      Session.Free;
    end;
  except
    on E: Exception do
    begin
      Writeln(ErrOutput, E.ClassName, ': ', E.Message);
      ExitCode := 1;
    end;
  end;
end.
