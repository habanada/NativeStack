// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeProcesses.Signatures;

interface

{$SCOPEDENUMS ON}
{$B-}

uses
  Winapi.Windows, System.SysUtils;

type
  TNativeSignatureVerdict = (Indeterminate, Trusted, Unsigned, InvalidDigest, Revoked,
    Expired, Untrusted, Unsupported, Unavailable);
  TNativeSignaturePresence = (Unknown, Absent, Present);
  TNativeSignatureSource = (Embedded, Catalog);
  TNativeSignatureRevocation = (CachedOnly, Online);

  TNativeSignatureOptions = record
    Revocation: TNativeSignatureRevocation;
    MaxSignatures: Integer;
    MaxCatalogs: Integer;
    class function Default: TNativeSignatureOptions; static;
    procedure Validate;
  end;

  TNativeSignatureSigner = record
    Available: Boolean;
    Subject: string;
    Issuer: string;
    CertificateSha256: string;
    CertificateNotBefore: TFileTime;
    CertificateNotAfter: TFileTime;
    VerificationTime: TFileTime;
    HasCounterSigner: Boolean;
    MetadataError: Cardinal;
  end;

  TNativeSignatureAttempt = record
    Source: TNativeSignatureSource;
    NativeStatus: Cardinal;
    SignatureIndex: Cardinal;
    SecondarySignatures: Cardinal;
    VerifiedIndex: Cardinal;
    CatalogPath: string;
    CatalogHashAlgorithm: string;
    Signer: TNativeSignatureSigner;
    StateClosed: Boolean;
    CloseStatus: Cardinal;
    SelectionError: Cardinal;
  end;

  TNativeSignatureFileIdentity = record
    VolumeSerial: Cardinal;
    FileIndex: UInt64;
    Size: UInt64;
    LastWriteTime: TFileTime;
  end;

  TNativeSignatureReport = record
    FilePath: string;
    FileIdentity: TNativeSignatureFileIdentity;
    StableFile: Boolean;
    Revocation: TNativeSignatureRevocation;
    Verdict: TNativeSignatureVerdict;
    Presence: TNativeSignaturePresence;
    Complete: Boolean;
    CatalogSearched: Boolean;
    CatalogAlgorithmsCompleted: Cardinal;
    ErrorCode: Cardinal;
    ErrorStage: string;
    Attempts: TArray<TNativeSignatureAttempt>;
  end;

  INativeSignatureBackend = interface
    ['{7E2BD7D8-B427-4869-8B10-E9A542E977F6}']
    function Verify(AFile: THandle; const APath: string;
      const AOptions: TNativeSignatureOptions): TNativeSignatureReport;
  end;

  TNativeSignatureInspector = class
  private
    FBackend: INativeSignatureBackend;
  public
    constructor Create(const ABackend: INativeSignatureBackend = nil);
    function InspectFile(const APath: string): TNativeSignatureReport; overload;
    function InspectFile(const APath: string; const AOptions: TNativeSignatureOptions): TNativeSignatureReport; overload;
    class function Classify(AStatus: Cardinal): TNativeSignatureVerdict; static;
    class procedure Summarize(var AReport: TNativeSignatureReport); static;
  end;

const
  NativeTrustNoSignature = Cardinal($800B0100);

implementation

uses
  NativeProcesses.Signatures.WinTrust;

class function TNativeSignatureOptions.Default: TNativeSignatureOptions;
begin
  Result.Revocation := TNativeSignatureRevocation.CachedOnly;
  Result.MaxSignatures := 16;
  Result.MaxCatalogs := 32;
end;

procedure TNativeSignatureOptions.Validate;
begin
  if (Ord(Revocation) > Ord(High(TNativeSignatureRevocation))) or
    (MaxSignatures < 1) or (MaxSignatures > 64) or (MaxCatalogs < 1) or (MaxCatalogs > 128) then
    raise EArgumentOutOfRangeException.Create('Invalid signature inspection limits/policy');
end;

constructor TNativeSignatureInspector.Create(const ABackend: INativeSignatureBackend);
begin
  inherited Create;
  FBackend := ABackend;
  if FBackend = nil then FBackend := TWinTrustSignatureBackend.Create;
end;

class function TNativeSignatureInspector.Classify(AStatus: Cardinal): TNativeSignatureVerdict;
begin
  case AStatus of
    0: Result := TNativeSignatureVerdict.Trusted;
    NativeTrustNoSignature: Result := TNativeSignatureVerdict.Unsigned;
    $80096010: Result := TNativeSignatureVerdict.InvalidDigest;
    $800B010C, $80092010: Result := TNativeSignatureVerdict.Revoked;
    $800B0101: Result := TNativeSignatureVerdict.Expired;
    $800B0004, $800B0109, $800B010A, $800B0111, $800B0110, $80096004:
      Result := TNativeSignatureVerdict.Untrusted;
    $800B0001, $800B0002, $800B0003: Result := TNativeSignatureVerdict.Unsupported;
  else Result := TNativeSignatureVerdict.Indeterminate;
  end;
end;

class procedure TNativeSignatureInspector.Summarize(var AReport: TNativeSignatureReport);
var
  Attempt: TNativeSignatureAttempt;
  Verdict, Failure: TNativeSignatureVerdict;
  Trusted: Boolean;
begin
  AReport.Presence := TNativeSignaturePresence.Unknown;
  AReport.Verdict := TNativeSignatureVerdict.Indeterminate;
  Trusted := False;
  Failure := TNativeSignatureVerdict.Indeterminate;
  for Attempt in AReport.Attempts do
  begin
    Verdict := Classify(Attempt.NativeStatus);
    if Attempt.Signer.Available or (Verdict in [TNativeSignatureVerdict.Trusted,
      TNativeSignatureVerdict.InvalidDigest, TNativeSignatureVerdict.Revoked,
      TNativeSignatureVerdict.Expired, TNativeSignatureVerdict.Untrusted]) then
      AReport.Presence := TNativeSignaturePresence.Present;
    if not Attempt.StateClosed or (Attempt.CloseStatus <> 0) then AReport.Complete := False;
    if Attempt.SelectionError <> 0 then AReport.Complete := False;
    Trusted := Trusted or (Verdict = TNativeSignatureVerdict.Trusted);
    if (Failure = TNativeSignatureVerdict.Indeterminate) and (Verdict <> TNativeSignatureVerdict.Unsigned) then
      Failure := Verdict;
    if Verdict in [TNativeSignatureVerdict.InvalidDigest, TNativeSignatureVerdict.Revoked] then Failure := Verdict;
  end;
  if not AReport.StableFile then Exit;
  // One trusted signature is sufficient for the selected Windows policy, not proof all signatures passed.
  if Trusted and (AReport.ErrorCode = 0) and AReport.Complete then
    AReport.Verdict := TNativeSignatureVerdict.Trusted
  else if AReport.Complete and (AReport.ErrorCode = 0) then
  begin
    if (Length(AReport.Attempts) = 1) and
      (AReport.Attempts[0].NativeStatus = NativeTrustNoSignature) and
      (AReport.Presence <> TNativeSignaturePresence.Present) and
      AReport.CatalogSearched and (AReport.CatalogAlgorithmsCompleted = 2) then
    begin
      AReport.Verdict := TNativeSignatureVerdict.Unsigned;
      AReport.Presence := TNativeSignaturePresence.Absent;
    end
    else AReport.Verdict := Failure;
  end;
end;

function Identity(const AInfo: TByHandleFileInformation): TNativeSignatureFileIdentity;
begin
  Result.VolumeSerial := AInfo.dwVolumeSerialNumber;
  Result.FileIndex := UInt64(AInfo.nFileIndexHigh) shl 32 or AInfo.nFileIndexLow;
  Result.Size := UInt64(AInfo.nFileSizeHigh) shl 32 or AInfo.nFileSizeLow;
  Result.LastWriteTime := AInfo.ftLastWriteTime;
end;

function TNativeSignatureInspector.InspectFile(const APath: string): TNativeSignatureReport;
begin
  Result := InspectFile(APath, TNativeSignatureOptions.Default);
end;

function TNativeSignatureInspector.InspectFile(const APath: string;
  const AOptions: TNativeSignatureOptions): TNativeSignatureReport;
var
  FileHandle: THandle;
  BeforeInfo, AfterInfo: TByHandleFileInformation;
  Path: string;
  Initial: TNativeSignatureFileIdentity;
begin
  AOptions.Validate;
  if (APath = '') or (Pos(#0, APath) <> 0) then raise EArgumentException.Create('Invalid signature file path');
  Path := ExpandFileName(APath);
  Result := Default(TNativeSignatureReport);
  Result.FilePath := Path;
  Result.Revocation := AOptions.Revocation;
  Result.Verdict := TNativeSignatureVerdict.Unavailable;
  // Deny concurrent write/delete opens. All hashing and verification share this pinned handle.
  FileHandle := CreateFileW(PWideChar(Path), GENERIC_READ, FILE_SHARE_READ, nil, OPEN_EXISTING,
    FILE_ATTRIBUTE_NORMAL, 0);
  if FileHandle = INVALID_HANDLE_VALUE then
  begin Result.ErrorCode := GetLastError; Result.ErrorStage := 'OpenFile'; Exit; end;
  try
    if not GetFileInformationByHandle(FileHandle, BeforeInfo) then
    begin Result.ErrorCode := GetLastError; Result.ErrorStage := 'FileIdentityBefore'; Exit; end;
    Initial := Identity(BeforeInfo);
    if (BeforeInfo.dwFileAttributes and FILE_ATTRIBUTE_DIRECTORY) <> 0 then
    begin Result.ErrorCode := ERROR_DIRECTORY; Result.ErrorStage := 'FileType'; Exit; end;
    Result := FBackend.Verify(FileHandle, Path, AOptions);
    Result.FilePath := Path;
    Result.FileIdentity := Initial;
    Result.Revocation := AOptions.Revocation;
    Result.StableFile := False;
    if not GetFileInformationByHandle(FileHandle, AfterInfo) then
    begin
      Result.ErrorCode := GetLastError;
      Result.ErrorStage := 'FileIdentityAfter';
    end
    else
    begin
      Result.StableFile := (BeforeInfo.dwVolumeSerialNumber = AfterInfo.dwVolumeSerialNumber) and
        (BeforeInfo.nFileIndexHigh = AfterInfo.nFileIndexHigh) and (BeforeInfo.nFileIndexLow = AfterInfo.nFileIndexLow) and
        (BeforeInfo.nFileSizeHigh = AfterInfo.nFileSizeHigh) and (BeforeInfo.nFileSizeLow = AfterInfo.nFileSizeLow) and
        (CompareFileTime(BeforeInfo.ftLastWriteTime, AfterInfo.ftLastWriteTime) = 0);
      if not Result.StableFile then
      begin Result.ErrorCode := ERROR_RETRY; Result.ErrorStage := 'FileChanged'; end;
    end;
    Summarize(Result);
  finally CloseHandle(FileHandle); end;
end;

end.
