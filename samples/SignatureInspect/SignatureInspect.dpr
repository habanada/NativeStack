// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program SignatureInspect;

{$APPTYPE CONSOLE}

uses
  Winapi.Windows, System.SysUtils, System.TypInfo, NativeProcesses.Signatures;

procedure Require(AValue: Boolean; const AMessage: string);
begin
  if not AValue then raise Exception.Create(AMessage);
end;

function OneLine(const AValue: string): string;
var
  Ch: Char;
begin
  Result := '';
  for Ch in AValue do
    if (Ord(Ch) < 32) or (Ord(Ch) = 127) then Result := Result + '\u' + IntToHex(Ord(Ch), 4)
    else Result := Result + Ch;
end;

function UtcTime(const ATime: TFileTime): string;
var
  Time: TSystemTime;
begin
  Result := 'unavailable';
  if (ATime.dwLowDateTime = 0) and (ATime.dwHighDateTime = 0) then Exit;
  if FileTimeToSystemTime(ATime, Time) then
    Result := Format('%.4d-%.2d-%.2dT%.2d:%.2d:%.2dZ',
      [Time.wYear, Time.wMonth, Time.wDay, Time.wHour, Time.wMinute, Time.wSecond]);
end;

procedure Print(const AReport: TNativeSignatureReport);
var
  Attempt: TNativeSignatureAttempt;
begin
  Writeln('file=', OneLine(AReport.FilePath));
  Writeln('verdict=', GetEnumName(TypeInfo(TNativeSignatureVerdict), Ord(AReport.Verdict)),
    ' presence=', GetEnumName(TypeInfo(TNativeSignaturePresence), Ord(AReport.Presence)),
    ' revocation=', GetEnumName(TypeInfo(TNativeSignatureRevocation), Ord(AReport.Revocation)),
    ' complete=', AReport.Complete, ' stableFile=', AReport.StableFile,
    ' error=', AReport.ErrorCode, ' stage=', AReport.ErrorStage,
    ' catalogAlgorithms=', AReport.CatalogAlgorithmsCompleted);
  for Attempt in AReport.Attempts do
  begin
    Writeln('  source=', GetEnumName(TypeInfo(TNativeSignatureSource), Ord(Attempt.Source)),
      ' index=', Attempt.SignatureIndex, ' verifiedIndex=', Attempt.VerifiedIndex,
      ' nativeStatus=0x', IntToHex(Attempt.NativeStatus, 8),
      ' stateClosed=', Attempt.StateClosed, ' closeStatus=0x', IntToHex(Attempt.CloseStatus, 8),
      ' selectionError=', Attempt.SelectionError);
    if Attempt.CatalogPath <> '' then
      Writeln('    catalog=', OneLine(Attempt.CatalogPath), ' memberHashAlgorithm=', Attempt.CatalogHashAlgorithm);
    if Attempt.Signer.Available then
    begin
      Writeln('    signer=', OneLine(Attempt.Signer.Subject));
      Writeln('    issuer=', OneLine(Attempt.Signer.Issuer));
      Writeln('    certificateSha256=', Attempt.Signer.CertificateSha256);
      Writeln('    counterSignerPresent=', Attempt.Signer.HasCounterSigner,
        ' metadataError=', Attempt.Signer.MetadataError);
      Writeln('    certificateNotBeforeUtc=', UtcTime(Attempt.Signer.CertificateNotBefore),
        ' certificateNotAfterUtc=', UtcTime(Attempt.Signer.CertificateNotAfter));
      Writeln('    verificationAsOfUtc=', UtcTime(Attempt.Signer.VerificationTime));
    end;
  end;
end;

procedure Run;
var
  Inspector: TNativeSignatureInspector;
  Options: TNativeSignatureOptions;
  Report: TNativeSignatureReport;
  Attempt: TNativeSignatureAttempt;
  Path: string;
  I: Integer;
  SelfTest, SignerFound: Boolean;
begin
  Options := TNativeSignatureOptions.Default;
  Path := '';
  SelfTest := False;
  for I := 1 to ParamCount do
    if SameText(ParamStr(I), '--online') then Options.Revocation := TNativeSignatureRevocation.Online
    else if SameText(ParamStr(I), '--self-test') then SelfTest := True
    else if Path = '' then Path := ParamStr(I)
    else raise EArgumentException.Create('Usage: SignatureInspect [file] [--online] [--self-test]');
  if SelfTest and ((Path <> '') or (Options.Revocation <> TNativeSignatureRevocation.CachedOnly)) then
    raise EArgumentException.Create('Self-test uses fixed local files and cached revocation only');
  if Path = '' then
    if SelfTest then Path := IncludeTrailingPathDelimiter(GetEnvironmentVariable('SystemRoot')) + 'System32\wintrust.dll'
    else Path := ParamStr(0);
  Inspector := TNativeSignatureInspector.Create;
  try
    Report := Inspector.InspectFile(Path, Options);
    Print(Report);
    if SelfTest then
    begin
      Require(Report.StableFile and Report.Complete and (Report.ErrorCode = 0) and
        (Report.Presence = TNativeSignaturePresence.Present), 'System signature inspection incomplete');
      SignerFound := False;
      for Attempt in Report.Attempts do
        SignerFound := SignerFound or (Attempt.Signer.Available and (Attempt.Signer.Subject <> '') and
          (Attempt.Signer.MetadataError = 0) and (Length(Attempt.Signer.CertificateSha256) = 64) and Attempt.StateClosed);
      Require(SignerFound, 'Selected signer metadata missing');
      Path := IncludeTrailingPathDelimiter(GetEnvironmentVariable('SystemRoot')) + 'System32\cmd.exe';
      Report := Inspector.InspectFile(Path, Options);
      Print(Report);
      Require(Report.StableFile and Report.Complete and (Report.ErrorCode = 0) and
        (Report.Presence = TNativeSignaturePresence.Present), 'Windows embedded/catalog member inspection incomplete');
      // Offline revocation can be unavailable. Inspectability is distinct from Trusted.
      Report := Inspector.InspectFile(ParamStr(0), Options);
      Print(Report);
      Require(Report.StableFile and Report.Complete and (Report.ErrorCode = 0), 'Own executable inspection incomplete');
      Report := Inspector.InspectFile(ParamStr(0) + '.missing');
      Require((Report.Verdict = TNativeSignatureVerdict.Unavailable) and
        (Report.Presence = TNativeSignaturePresence.Unknown), 'Missing file misclassified');
      Writeln('PASS: local Windows signer metadata, own-file inspection and unavailable-file distinction; trust verdicts reported separately');
    end;
  finally Inspector.Free; end;
end;

begin
  SetTextCodePage(Output, CP_UTF8);
  SetTextCodePage(ErrOutput, CP_UTF8);
  try Run;
  except on E: Exception do begin Writeln(ErrOutput, E.ClassName, ': ', E.Message); ExitCode := 1; end; end;
end.
