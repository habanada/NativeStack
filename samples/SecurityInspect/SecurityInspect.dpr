// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program SecurityInspect;

{$APPTYPE CONSOLE}

uses
  NativeProcesses.NtApi.Buffer in '..\..\NativeProcesses\src\NativeProcesses.NtApi.Buffer.pas',
  NativeProcesses.NtApi.Types in '..\..\NativeProcesses\src\NativeProcesses.NtApi.Types.pas',
  Winapi.Windows, System.SysUtils, NativeProcesses.Handles in '..\..\NativeProcesses\src\NativeProcesses.Handles.pas',
  NativeProcesses.NtApi.Ntdll in '..\..\NativeProcesses\src\NativeProcesses.NtApi.Ntdll.pas', NativeProcesses.NtApi.Provider in '..\..\NativeProcesses\src\NativeProcesses.NtApi.Provider.pas', NativeProcesses.NtApi.ObjectQuery in '..\..\NativeProcesses\src\NativeProcesses.NtApi.ObjectQuery.pas', NativeProcesses.Objects in '..\..\NativeProcesses\src\NativeProcesses.Objects.pas', NativeProcesses.Tokens in '..\..\NativeProcesses\src\NativeProcesses.Tokens.pas', NativeProcesses.Mitigations in '..\..\NativeProcesses\src\NativeProcesses.Mitigations.pas';

const
  NativeProcessQueryLimitedInformation = $1000;

procedure PrintMitigation(const AName: string; const AValue: TNativeMitigationValue);
begin
  Writeln('mitigation=', AName, ' available=', AValue.Available,
    ' flags=0x', IntToHex(AValue.Flags, 8), ' error=', AValue.ErrorCode);
end;

procedure Run;
var
  HandleBackend: INtSystemInformation;
  HandleSnapshot: TNativeHandleSnapshot;
  HandleInspector: TNativeHandleEnumerator;
  ObjectBackend: INtObjectQuery;
  ObjectInspector: TNativeObjectInspector;
  LocalProcessHandle: THandle;
  TokenBackend: INativeTokenBackend;
  TokenInspector: TNativeTokenInspector;
  TokenSnapshot: TNativeTokenSnapshot;
  MitigationBackend: INativeMitigationBackend;
  MitigationInspector: TNativeMitigationInspector;
  Mitigations: TNativeMitigationSnapshot;
begin
  HandleInspector := nil;
  try
    HandleBackend := TNtdllSystemInformation.Create;
    HandleInspector := TNativeHandleEnumerator.Create(HandleBackend);
    HandleSnapshot := HandleInspector.Capture(GetCurrentProcessId);
    Writeln('Own handles: ', Length(HandleSnapshot.Handles));
  except
    on E: Exception do Writeln('Handle snapshot unavailable: ', E.Message);
  end;
  HandleInspector.Free;
  ObjectBackend := TNtdllObjectQuery.Create;
  ObjectInspector := TNativeObjectInspector.Create(ObjectBackend);
  try
    LocalProcessHandle := Winapi.Windows.OpenProcess(NativeProcessQueryLimitedInformation, False, GetCurrentProcessId);
    if LocalProcessHandle <> 0 then
    try
      Writeln('Object type: ', ObjectInspector.QueryTypeName(LocalProcessHandle));
    finally
      Winapi.Windows.CloseHandle(LocalProcessHandle);
    end;
  except
    on E: Exception do Writeln('Object query unavailable: ', E.Message);
  end;
  ObjectInspector.Free;
  TokenBackend := TWin32TokenBackend.Create;
  TokenInspector := TNativeTokenInspector.Create(TokenBackend);
  try
    TokenSnapshot := TokenInspector.Capture(GetCurrentProcess);
    Writeln('User SID: ', TokenSnapshot.UserSid, ' (error ', TokenSnapshot.UserError, ')');
    Writeln('Integrity SID: ', TokenSnapshot.IntegritySid, ' (error ', TokenSnapshot.IntegrityError, ')');
    if TokenSnapshot.ElevationError = ERROR_SUCCESS then
      Writeln('Elevated: ', TokenSnapshot.Elevated, ' (error 0)')
    else Writeln('Elevated: unavailable (error ', TokenSnapshot.ElevationError, ')');
    if TokenSnapshot.AppContainerError = ERROR_SUCCESS then
      Writeln('AppContainer: ', TokenSnapshot.AppContainer, ' (error 0)')
    else Writeln('AppContainer: unavailable (error ', TokenSnapshot.AppContainerError, ')');
  finally
    TokenInspector.Free;
  end;
  MitigationBackend := TWin32MitigationBackend.Create;
  MitigationInspector := TNativeMitigationInspector.Create(MitigationBackend);
  try
    Mitigations := MitigationInspector.Capture(GetCurrentProcess);
    Writeln('Mitigation process PID=', GetCurrentProcessId);
    PrintMitigation('DEP', Mitigations.DEP);
    if Mitigations.DEP.Available then
      Writeln('  enabled=', (Mitigations.DEP.Flags and 1) <> 0, ' permanent=', Mitigations.DepPermanent);
    PrintMitigation('ASLR', Mitigations.ASLR);
    if Mitigations.ASLR.Available then
      Writeln('  bottomUp=', (Mitigations.ASLR.Flags and 1) <> 0,
        ' forceRelocate=', (Mitigations.ASLR.Flags and 2) <> 0,
        ' highEntropy=', (Mitigations.ASLR.Flags and 4) <> 0,
        ' disallowStripped=', (Mitigations.ASLR.Flags and 8) <> 0);
    PrintMitigation('DynamicCode', Mitigations.DynamicCode);
    PrintMitigation('StrictHandle', Mitigations.StrictHandle);
    PrintMitigation('SystemCallDisable', Mitigations.SystemCallDisable);
    PrintMitigation('ExtensionPoints', Mitigations.ExtensionPoints);
    PrintMitigation('CFG', Mitigations.ControlFlowGuard);
    PrintMitigation('Signature', Mitigations.Signature);
    PrintMitigation('FontDisable', Mitigations.FontDisable);
    PrintMitigation('ImageLoad', Mitigations.ImageLoad);
    PrintMitigation('PayloadRestriction', Mitigations.PayloadRestriction);
    PrintMitigation('ChildProcess', Mitigations.ChildProcess);
    PrintMitigation('SideChannelIsolation', Mitigations.SideChannelIsolation);
    PrintMitigation('UserShadowStack', Mitigations.UserShadowStack);
  finally
    MitigationInspector.Free;
  end;
end;

begin
  try
    Run;
  except
    on E: Exception do
    begin
      Writeln(ErrOutput, 'FAIL: ', E.Message);
      ExitCode := 1;
    end;
  end;
end.
