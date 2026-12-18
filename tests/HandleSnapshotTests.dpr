// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program HandleSnapshotTests;

{$APPTYPE CONSOLE}

uses
  NativeProcesses.NtApi.Buffer in '..\NativeProcesses\src\NativeProcesses.NtApi.Buffer.pas',
  NativeProcesses.NtApi.Provider in '..\NativeProcesses\src\NativeProcesses.NtApi.Provider.pas',
  NativeProcesses.NtApi.Types in '..\NativeProcesses\src\NativeProcesses.NtApi.Types.pas',
  System.SysUtils, NativeProcesses.Handles in '..\NativeProcesses\src\NativeProcesses.Handles.pas';

type
  PNativeWord = ^NativeUInt;

procedure Check(ACondition: Boolean; const AMessage: string);
begin
  if not ACondition then raise Exception.Create(AMessage);
end;

procedure Run;
var
  Buffer: TBytes;
  Entries: TArray<TNativeSystemHandle>;
  I: Integer;
begin
  SetLength(Buffer, 16 + 2 * 40);
  FillChar(Buffer[0], Length(Buffer), 0);
  PNativeWord(@Buffer[0])^ := 2;
  PNativeWord(@Buffer[16 + 8])^ := 1234;
  PNativeWord(@Buffer[16 + 16])^ := 16;
  PCardinal(@Buffer[16 + 24])^ := $12019F;
  PWord(@Buffer[16 + 30])^ := 7;
  PCardinal(@Buffer[16 + 32])^ := 2;
  PNativeWord(@Buffer[56 + 8])^ := 5678;
  PNativeWord(@Buffer[56 + 16])^ := 32;
  Entries := TNativeHandleEnumerator.Parse(Buffer);
  Check(Length(Entries) = 2, 'Two handles expected');
  Check((Entries[0].ProcessId = 1234) and (Entries[0].HandleValue = 16) and (Entries[0].ObjectTypeIndex = 7), 'First handle mismatch');
  Check((Entries[0].GrantedAccess = $12019F) and (Entries[0].Attributes = 2), 'First handle metadata mismatch');
  Entries := TNativeHandleEnumerator.Parse(Buffer, 5678);
  Check((Length(Entries) = 1) and (Entries[0].HandleValue = 32), 'PID filter mismatch');
  PNativeWord(@Buffer[0])^ := 3;
  try
    TNativeHandleEnumerator.Parse(Buffer);
    raise Exception.Create('Truncated snapshot accepted');
  except
    on E: EArgumentException do ;
  end;
  SetLength(Buffer, 16);
  PNativeWord(@Buffer[0])^ := 0;
  Entries := TNativeHandleEnumerator.Parse(Buffer);
  Check(Length(Entries) = 0, 'Empty handle snapshot mismatch');
  SetLength(Buffer, 15);
  for I := 0 to High(Buffer) do Buffer[I] := 0;
  try
    TNativeHandleEnumerator.Parse(Buffer);
    raise Exception.Create('Short header accepted');
  except
    on E: EArgumentException do ;
  end;
end;

begin
  try
    Run;
    Writeln('PASS: extended handle parsing, filtering, empty and truncated buffers');
  except
    on E: Exception do
    begin
      Writeln(ErrOutput, 'FAIL: ', E.Message);
      ExitCode := 1;
    end;
  end;
end.
