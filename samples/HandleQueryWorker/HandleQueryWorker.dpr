// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program HandleQueryWorker;

{$APPTYPE CONSOLE}

uses
  System.SysUtils, NativeProcesses.HandleDetails.Query;

begin
  // Stdout carries binary frames only, including on exception paths.
  try
    if (ParamCount <> 1) or (ParamStr(1) <> '--worker') then
      raise EArgumentException.Create('Private handle worker');
    RunNativeHandleWorker;
  except
    ExitCode := 1;
  end;
end.
