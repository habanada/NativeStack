// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program StackInspect;

{$APPTYPE CONSOLE}

uses
  Winapi.Windows, System.SysUtils, NativeProcesses.Diagnostics in '..\..\NativeProcesses\src\NativeProcesses.Diagnostics.pas';

var
  LBackend: INativeStackBackend;
  LInspector: TNativeStackInspector;
  LFrames: TArray<TNativeStackFrame>;
  LFailure: TNativeStackFailure;
  LFrame: TNativeStackFrame;
  LResolve: Boolean;
begin
  try
    LResolve := (ParamCount = 0) or not SameText(ParamStr(1), '--raw');
    LBackend := TNativeWindowsStackBackend.Create;
    LInspector := TNativeStackInspector.Create(LBackend);
    try
      if not LInspector.TryCapture(32, LResolve, LFrames, LFailure) then
      begin
        Writeln('ERROR stage=', Ord(LFailure.Stage), ' Win32=', LFailure.ErrorCode);
        Halt(1);
      end;
      Writeln('Current-thread frames=', Length(LFrames));
      for LFrame in LFrames do
      begin
        Write('0x', IntToHex(LFrame.Address, 16));
        if LFrame.HasSymbol then Write(' ', LFrame.SymbolName, '+0x', IntToHex(LFrame.SymbolDisplacement, 1))
        else if LResolve then Write(' symbol_error=', LFrame.SymbolError);
        Writeln;
      end;
    finally
      LInspector.Free;
    end;
  except
    on E: Exception do
    begin
      Writeln('ERROR: ', E.Message);
      Halt(1);
    end;
  end;
end.
