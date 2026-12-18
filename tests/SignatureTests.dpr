// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program SignatureTests;

{$APPTYPE CONSOLE}

uses
  Winapi.Windows, System.SysUtils, NativeProcesses.Signatures,
  NativeProcesses.Signatures.Api, NativeProcesses.Signatures.WinTrust;

type
  TMode = (SignedFile, UnsignedFile, CatalogFile, MultipleSignatures, HashFailure,
    CatalogLimit, CloseFailure, CallbackException, SelectionMismatch, RevocationOffline, MalformedHash,
    SignatureLimit, EnumerationFailure);

var
  Mode: TMode;
  VerifyCalls, CloseCalls, Admins, CatalogHandles, CatalogReleases, CatalogStep: Integer;
  CurrentAlgorithm: string;
  Online: Boolean;
  HeldFile: THandle;
  ProviderSigner: TNativeTrustSigner;
  ProviderCert: TNativeTrustCertPrefix;
  CertContext: TNativeCertContext;
  CertInfo: TNativeCertInfoPrefix;

procedure Require(AValue: Boolean; const AMessage: string);
begin
  if not AValue then raise Exception.Create(AMessage);
end;

function Verify(AWindow: HWND; AAction: PGUID; AData: PNativeTrustData): Longint; stdcall;
var
  FileInfo: ^TNativeTrustFile;
  CatalogInfo: ^TNativeTrustCatalog;
begin
  Require((AWindow = HWND(INVALID_HANDLE_VALUE)) and IsEqualGUID(AAction^, NativeAuthenticodeAction), 'UI/action');
  Require((AData^.Size = SizeOf(TNativeTrustData)) and (AData^.UiChoice = 2) and
    ((AData^.ProviderFlags and $80) <> 0) and ((AData^.ProviderFlags and $2000) <> 0), 'Trust policy flags');
  Require(((AData^.ProviderFlags and $1000) = 0) = Online, 'Network policy changed');
  Require(AData^.SignatureSettings^.Size = SizeOf(TNativeTrustSignatureSettings), 'Settings size');
  if AData^.StateAction = 2 then
  begin
    Inc(CloseCalls);
    Require(AData^.StateData = 1234, 'Trust state not retained for close');
    AData^.StateData := 0;
    if Mode = CloseFailure then Exit(5);
    Exit(0);
  end;
  Inc(VerifyCalls);
  AData^.StateData := 1234;
  if AData^.UnionChoice = 1 then
  begin
    FileInfo := AData^.SubjectInfo;
    HeldFile := FileInfo^.FileHandle;
  end;
  if Mode = CallbackException then raise EAbort.Create('Injected verification failure');
  AData^.SignatureSettings^.VerifiedIndex := AData^.SignatureSettings^.Index;
  if Mode = SelectionMismatch then AData^.SignatureSettings^.VerifiedIndex := 7;
  if AData^.UnionChoice = 1 then
  begin
    FileInfo := AData^.SubjectInfo;
    Require((FileInfo^.Size = SizeOf(TNativeTrustFile)) and
      (FileInfo^.FileHandle <> INVALID_HANDLE_VALUE) and (FileInfo^.FileHandle <> 0), 'Pinned file');
    HeldFile := FileInfo^.FileHandle;
    Require(SameText(FileInfo^.Path, ParamStr(0)), 'Path ownership/Unicode');
    if Mode = MultipleSignatures then
    begin
      AData^.SignatureSettings^.SecondaryCount := 1;
      if AData^.SignatureSettings^.Index = 0 then Exit(Longint($80096010));
    end;
    if (Mode = SignatureLimit) and (AData^.SignatureSettings^.Index = 0) then
      AData^.SignatureSettings^.SecondaryCount := High(Cardinal);
    if Mode in [UnsignedFile, CatalogFile, HashFailure, CatalogLimit, MalformedHash, EnumerationFailure] then
      Exit(Longint(NativeTrustNoSignature));
    if Mode = RevocationOffline then Exit(Longint($80092013));
  end
  else
  begin
    CatalogInfo := AData^.SubjectInfo;
    Require((AData^.UnionChoice = 2) and (CatalogInfo^.Size = SizeOf(TNativeTrustCatalog)) and
      (CatalogInfo^.MemberFile = HeldFile) and (CatalogInfo^.Admin = 100), 'Catalog member binding');
    Require((CatalogInfo^.HashSize = 32) and
      (string(CatalogInfo^.MemberTag) = StringOfChar('A', 64)), 'Catalog hash/member tag');
  end;
  Result := 0;
end;

function Acquire(out AAdmin: THandle; ASubsystem: PGUID; AAlgorithm: PWideChar;
  APolicy: Pointer; AFlags: Cardinal): BOOL; stdcall;
begin
  Require(IsEqualGUID(ASubsystem^, NativeCatalogSubsystem) and (AFlags = 0) and (APolicy = nil), 'Catalog acquire');
  CurrentAlgorithm := AAlgorithm;
  Require((CurrentAlgorithm = 'SHA256') or (CurrentAlgorithm = 'SHA1'), 'Hash algorithm');
  CatalogStep := 0;
  Inc(Admins);
  AAdmin := 100;
  Result := True;
end;

function ReleaseAdmin(AAdmin: THandle; AFlags: Cardinal): BOOL; stdcall;
begin
  Require((AAdmin = 100) and (CatalogHandles = 0), 'Catalog admin released before contexts');
  Dec(Admins);
  Result := True;
end;

function Hash(AAdmin, AFile: THandle; var ASize: Cardinal; AHash: PByte; AFlags: Cardinal): BOOL; stdcall;
var
  Required: Cardinal;
begin
  Require((AAdmin = 100) and (AFile = HeldFile) and (AFlags = 0), 'Hash handle mismatch');
  if Mode = HashFailure then begin SetLastError(ERROR_ACCESS_DENIED); Exit(False); end;
  Required := 32;
  if CurrentAlgorithm = 'SHA1' then Required := 20;
  if Mode = MalformedHash then Required := 129;
  if AHash = nil then
  begin ASize := Required; SetLastError(ERROR_INSUFFICIENT_BUFFER); Exit(False); end;
  Require(ASize = Required, 'Hash allocation size');
  FillChar(AHash^, Required, $AA);
  Result := True;
end;

function Enumerate(AAdmin: THandle; AHash: PByte; ASize, AFlags: Cardinal;
  APrevious: PNativeUInt): THandle; stdcall;
begin
  if (Mode = EnumerationFailure) and (CatalogStep = 1) and (APrevious <> nil) then
  begin SetLastError(ERROR_NOT_ENOUGH_MEMORY); Exit(0); end;
  if APrevious <> nil then
  begin
    Require(APrevious^ = 201, 'Previous catalog context');
    Dec(CatalogHandles);
    APrevious^ := 0;
  end;
  Result := 0;
  if (Mode in [CatalogFile, CatalogLimit, EnumerationFailure]) and (CurrentAlgorithm = 'SHA256') and (CatalogStep < 2) then
  begin Result := 201; Inc(CatalogHandles); end
  else SetLastError(NativeSignatureNotFound);
  Inc(CatalogStep);
end;

function ReleaseCatalog(AAdmin, AInfo: THandle; AFlags: Cardinal): BOOL; stdcall;
begin
  Require((AInfo = 201) and (CatalogHandles = 1), 'Catalog release mismatch');
  Dec(CatalogHandles);
  Inc(CatalogReleases);
  Result := True;
end;

function CatalogInfo(AInfo: THandle; ABuffer: PNativeCatalogInfo; AFlags: Cardinal): BOOL; stdcall;
begin
  Require(ABuffer^.Size = SizeOf(TNativeCatalogInfo), 'Catalog info size');
  StringToWideChar('C:\fixture.cat', @ABuffer^.Path[0], Length(ABuffer^.Path));
  Result := True;
end;

function ProviderData(AState: THandle): Pointer; stdcall;
begin
  Require(AState = 1234, 'Provider state');
  Result := Pointer(1);
end;

function GetSigner(AData: Pointer; AIndex: Cardinal; ACounterSigner: BOOL;
  ACounterIndex: Cardinal): PNativeTrustSigner; stdcall;
begin
  Result := nil;
  if Mode in [SignedFile, MultipleSignatures, CloseFailure, SelectionMismatch, RevocationOffline] then
    Result := @ProviderSigner;
end;

function GetCert(ASigner: PNativeTrustSigner; AIndex: Cardinal): PNativeTrustCertPrefix; stdcall;
begin
  Result := @ProviderCert;
end;

function CertName(ACert: Pointer; AType, AFlags: Cardinal; AParameter: Pointer;
  AName: PWideChar; ACount: Cardinal): Cardinal; stdcall;
var
  Name: string;
begin
  Name := 'Publisher ' + #$00C4 + #$00D6 + #$00DC;
  if AFlags = 1 then Name := 'Issuer';
  Result := Length(Name) + 1;
  if AName <> nil then
  begin
    Require(ACount >= Result, 'Certificate name buffer');
    Move(PWideChar(Name)^, AName^, Result * SizeOf(WideChar));
  end;
end;

function CertProperty(ACert: Pointer; AProperty: Cardinal; AData: Pointer; var ASize: Cardinal): BOOL; stdcall;
begin
  Require((AProperty = 107) and (ASize = 32), 'Certificate fingerprint size');
  FillChar(AData^, 32, $11);
  Result := True;
end;

function Api: TNativeSignatureApi;
begin
  Result := Default(TNativeSignatureApi);
  Result.Verify := Verify;
  Result.Acquire := Acquire;
  Result.Release := ReleaseAdmin;
  Result.Hash := Hash;
  Result.EnumCatalog := Enumerate;
  Result.ReleaseCatalog := ReleaseCatalog;
  Result.CatalogInfo := CatalogInfo;
  Result.ProviderData := ProviderData;
  Result.Signer := GetSigner;
  Result.Cert := GetCert;
  Result.CertName := CertName;
  Result.CertProperty := CertProperty;
end;

procedure Check;
var
  Backend: INativeSignatureBackend;
  Inspector: TNativeSignatureInspector;
  Report: TNativeSignatureReport;
  Options: TNativeSignatureOptions;
  Raised: Boolean;
  CurrentMode: TMode;
  Flags: DWORD;
  Data: TNativeTrustData;
begin
  Require((SizeOf(TNativeTrustData) = 88) and (SizeOf(TNativeTrustFile) = 32) and
    (SizeOf(TNativeTrustCatalog) = 72) and (SizeOf(TNativeTrustSignatureSettings) = 32) and
    (SizeOf(TNativeTrustSigner) = 64) and (SizeOf(TNativeCertContext) = 40) and
    (SizeOf(TNativeCertInfoPrefix) = 80) and (SizeOf(TNativeCatalogInfo) = 524) and
    (SizeOf(TNativeTrustCertPrefix) = 16), 'Win64 ABI size');
  Require((NativeUInt(@Data.StateData) - NativeUInt(@Data) = 56) and
    (NativeUInt(@Data.SignatureSettings) - NativeUInt(@Data) = 80), 'WinTrust offsets');
  ProviderSigner := Default(TNativeTrustSigner);
  ProviderSigner.Size := SizeOf(ProviderSigner);
  ProviderSigner.ChainCount := 1;
  ProviderSigner.CounterSignerCount := 1;
  ProviderSigner.VerificationTime.dwLowDateTime := 15;
  ProviderCert.Size := SizeOf(ProviderCert);
  ProviderCert.Cert := @CertContext;
  CertContext.Info := @CertInfo;
  CertInfo.NotBefore.dwLowDateTime := 10;
  CertInfo.NotAfter.dwLowDateTime := 20;
  Backend := TWinTrustSignatureBackend.Create(Api);
  Inspector := TNativeSignatureInspector.Create(Backend);
  try
    for CurrentMode := Low(TMode) to High(TMode) do
    begin
      Mode := CurrentMode;
      Options := TNativeSignatureOptions.Default;
      VerifyCalls := 0; CloseCalls := 0; Admins := 0; CatalogHandles := 0; CatalogReleases := 0;
      Online := Mode = MultipleSignatures;
      if Online then Options.Revocation := TNativeSignatureRevocation.Online;
      if Mode = CatalogLimit then Options.MaxCatalogs := 1;
      if Mode = SignatureLimit then Options.MaxSignatures := 2;
      Raised := False;
      try Report := Inspector.InspectFile(ParamStr(0), Options);
      except on EAbort do Raised := True; end;
      Require((VerifyCalls = CloseCalls) and (Admins = 0) and (CatalogHandles = 0), 'Native state/context leak');
      Require(not GetHandleInformation(HeldFile, Flags), 'File handle leaked');
      if Mode = CallbackException then begin Require(Raised, 'Exception swallowed'); Continue; end;
      Require(Report.StableFile and (Report.FileIdentity.Size > 0), 'File identity');
      case Mode of
        SignedFile, MultipleSignatures:
          begin
            Require((Report.Verdict = TNativeSignatureVerdict.Trusted) and
              (Report.Presence = TNativeSignaturePresence.Present), 'Trusted result');
            Require((Report.Attempts[0].Signer.Subject = 'Publisher ' + #$00C4 + #$00D6 + #$00DC) and
              (Length(Report.Attempts[0].Signer.CertificateSha256) = 64) and
              Report.Attempts[0].Signer.HasCounterSigner, 'Selected signer metadata');
            if Mode = MultipleSignatures then Require(VerifyCalls = 2, 'Secondary signature skipped');
          end;
        UnsignedFile: Require((Report.Verdict = TNativeSignatureVerdict.Unsigned) and
          (Report.Presence = TNativeSignaturePresence.Absent) and (Report.CatalogAlgorithmsCompleted = 2), 'Unsigned result');
        CatalogFile: Require((Report.Verdict = TNativeSignatureVerdict.Trusted) and (VerifyCalls = 3), 'Catalog verification');
        HashFailure: Require((Report.Verdict = TNativeSignatureVerdict.Indeterminate) and
          (Report.ErrorCode = ERROR_ACCESS_DENIED), 'Hash failure became unsigned');
        MalformedHash: Require((Report.Verdict = TNativeSignatureVerdict.Indeterminate) and
          (Report.ErrorCode = ERROR_INVALID_DATA), 'Malformed hash size became unsigned');
        CatalogLimit: Require((Report.Verdict = TNativeSignatureVerdict.Indeterminate) and
          (Report.ErrorCode = ERROR_MORE_DATA) and (CatalogReleases = 1), 'Catalog limit/cleanup');
        SignatureLimit: Require((Report.Verdict = TNativeSignatureVerdict.Indeterminate) and
          (Report.ErrorCode = ERROR_MORE_DATA) and (VerifyCalls = 2), 'Signature count overflow/bound');
        EnumerationFailure: Require((Report.Verdict = TNativeSignatureVerdict.Indeterminate) and
          (Report.ErrorCode = ERROR_NOT_ENOUGH_MEMORY) and (CatalogReleases = 1), 'Enumeration error leaked prior context');
        CloseFailure, SelectionMismatch: Require(Report.Verdict = TNativeSignatureVerdict.Indeterminate, 'Incomplete state trusted');
        RevocationOffline: Require((Report.Verdict = TNativeSignatureVerdict.Indeterminate) and
          (Report.Presence = TNativeSignaturePresence.Present), 'Unavailable revocation became unsigned');
      end;
    end;
    Require(TNativeSignatureInspector.Classify($80096010) = TNativeSignatureVerdict.InvalidDigest, 'Digest status');
    Require(TNativeSignatureInspector.Classify($800B010C) = TNativeSignatureVerdict.Revoked, 'Revocation status');
    Require(TNativeSignatureInspector.Classify($800B0101) = TNativeSignatureVerdict.Expired, 'Expiry status');
    Require(TNativeSignatureInspector.Classify($800B0109) = TNativeSignatureVerdict.Untrusted, 'Root status');
    Require(TNativeSignatureInspector.Classify(1) <> TNativeSignatureVerdict.Trusted, 'Nonzero status trusted');
    Report := Default(TNativeSignatureReport);
    Report.StableFile := True;
    Report.Complete := True;
    Report.CatalogSearched := True;
    Report.CatalogAlgorithmsCompleted := 2;
    SetLength(Report.Attempts, 1);
    Report.Attempts[0].NativeStatus := NativeTrustNoSignature;
    Report.Attempts[0].StateClosed := True;
    Report.Attempts[0].Signer.Available := True;
    TNativeSignatureInspector.Summarize(Report);
    Require(Report.Verdict <> TNativeSignatureVerdict.Unsigned, 'Contradictory signer presence became unsigned');
    Report.Attempts[0].NativeStatus := 0;
    Report.StableFile := False;
    TNativeSignatureInspector.Summarize(Report);
    Require(Report.Verdict <> TNativeSignatureVerdict.Trusted, 'Changed file trusted');
    Report := Inspector.InspectFile(ParamStr(0) + '.missing');
    Require((Report.Verdict = TNativeSignatureVerdict.Unavailable) and
      (Report.Presence = TNativeSignaturePresence.Unknown), 'Missing file became unsigned');
    Options := TNativeSignatureOptions.Default;
    Options.MaxSignatures := 0;
    Raised := False;
    try Inspector.InspectFile(ParamStr(0), Options);
    except on EArgumentOutOfRangeException do Raised := True; end;
    Require(Raised, 'Invalid signature bound accepted');
  finally Inspector.Free; end;
end;

begin
  try
    Check;
    Writeln('PASS: Authenticode ABI, signatures/catalogs, pinned handles, policies, Unicode metadata, bounds and native cleanup');
  except on E: Exception do begin Writeln(ErrOutput, 'FAIL: ', E.Message); ExitCode := 1; end; end;
end.
