// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeProcesses.Signatures.WinTrust;

{$B-}

interface

uses
  Winapi.Windows, System.SysUtils, NativeProcesses.Signatures, NativeProcesses.Signatures.Api;

type
  TWinTrustSignatureBackend = class(TInterfacedObject, INativeSignatureBackend)
  private
    FApi: TNativeSignatureApi;
    FTrustModule, FCryptModule: HMODULE;
    function ReadSigner(AState: THandle): TNativeSignatureSigner;
    function Check(AFile: THandle; const APath: string; const AOptions: TNativeSignatureOptions;
      AIndex: Cardinal; ADiscover: Boolean; AAdmin: THandle; const ACatalog, AAlgorithm: string;
      const AHash: TBytes): TNativeSignatureAttempt;
    procedure Catalogs(AFile: THandle; const APath, AAlgorithm: string;
      const AOptions: TNativeSignatureOptions; var AReport: TNativeSignatureReport; var ACount: Integer);
  public
    constructor Create; overload;
    constructor Create(const AApi: TNativeSignatureApi); overload;
    destructor Destroy; override;
    function Verify(AFile: THandle; const APath: string;
      const AOptions: TNativeSignatureOptions): TNativeSignatureReport;
  end;

implementation

function NativeError: Cardinal;
begin
  Result := GetLastError;
  if Result = 0 then Result := ERROR_GEN_FAILURE;
end;

function HexBytes(const ABytes: TBytes): string;
var
  I: Integer;
begin
  Result := '';
  for I := 0 to High(ABytes) do Result := Result + IntToHex(ABytes[I], 2);
end;

procedure Failure(var AReport: TNativeSignatureReport; AError: Cardinal; const AStage: string);
begin
  AReport.Complete := False;
  if AReport.ErrorCode = 0 then
  begin AReport.ErrorCode := AError; AReport.ErrorStage := AStage; end;
end;

constructor TWinTrustSignatureBackend.Create;
begin
  inherited Create;
  FTrustModule := LoadLibraryExW('wintrust.dll', 0, $00000800);
  if FTrustModule = 0 then RaiseLastOSError;
  FCryptModule := LoadLibraryExW('crypt32.dll', 0, $00000800);
  if FCryptModule = 0 then RaiseLastOSError;
  FApi.Verify := TNativeWinVerifyTrust(GetProcAddress(FTrustModule, 'WinVerifyTrust'));
  FApi.Acquire := TNativeCatalogAcquire(GetProcAddress(FTrustModule, 'CryptCATAdminAcquireContext2'));
  FApi.Release := TNativeCatalogRelease(GetProcAddress(FTrustModule, 'CryptCATAdminReleaseContext'));
  FApi.Hash := TNativeCatalogHash(GetProcAddress(FTrustModule, 'CryptCATAdminCalcHashFromFileHandle2'));
  FApi.EnumCatalog := TNativeCatalogEnum(GetProcAddress(FTrustModule, 'CryptCATAdminEnumCatalogFromHash'));
  FApi.ReleaseCatalog := TNativeCatalogReleaseInfo(GetProcAddress(FTrustModule, 'CryptCATAdminReleaseCatalogContext'));
  FApi.CatalogInfo := TNativeCatalogGetInfo(GetProcAddress(FTrustModule, 'CryptCATCatalogInfoFromContext'));
  FApi.ProviderData := TNativeTrustProviderData(GetProcAddress(FTrustModule, 'WTHelperProvDataFromStateData'));
  FApi.Signer := TNativeTrustGetSigner(GetProcAddress(FTrustModule, 'WTHelperGetProvSignerFromChain'));
  FApi.Cert := TNativeTrustGetCert(GetProcAddress(FTrustModule, 'WTHelperGetProvCertFromChain'));
  FApi.CertName := TNativeCertGetName(GetProcAddress(FCryptModule, 'CertGetNameStringW'));
  FApi.CertProperty := TNativeCertGetProperty(GetProcAddress(FCryptModule, 'CertGetCertificateContextProperty'));
end;

constructor TWinTrustSignatureBackend.Create(const AApi: TNativeSignatureApi);
begin
  inherited Create;
  FApi := AApi;
end;

destructor TWinTrustSignatureBackend.Destroy;
begin
  if FCryptModule <> 0 then FreeLibrary(FCryptModule);
  if FTrustModule <> 0 then FreeLibrary(FTrustModule);
  inherited;
end;

function TWinTrustSignatureBackend.ReadSigner(AState: THandle): TNativeSignatureSigner;
var
  Data: Pointer;
  Signer: PNativeTrustSigner;
  Cert: PNativeTrustCertPrefix;
  Context: PNativeCertContext;
  Hash: TBytes;
  HashSize: Cardinal;
  function Name(AFlags: Cardinal): string;
  var
    Count, Actual: Cardinal;
  begin
    Result := '';
    Count := FApi.CertName(Context, 4, AFlags, nil, nil, 0);
    if (Count = 0) or (Count > 32768) then
    begin Result := ''; Exit; end;
    SetLength(Result, Count);
    Actual := FApi.CertName(Context, 4, AFlags, nil, PWideChar(Result), Count);
    if (Actual = 0) or (Actual > Count) or (Result[Actual] <> #0) then Result := ''
    else SetLength(Result, Actual - 1);
  end;
begin
  Result := Default(TNativeSignatureSigner);
  if (AState = 0) or not Assigned(FApi.ProviderData) or not Assigned(FApi.Signer) or
    not Assigned(FApi.Cert) or not Assigned(FApi.CertName) or not Assigned(FApi.CertProperty) then
  begin Result.MetadataError := ERROR_PROC_NOT_FOUND; Exit; end;
  Data := FApi.ProviderData(AState);
  if Data = nil then begin Result.MetadataError := NativeSignatureNotFound; Exit; end;
  Signer := FApi.Signer(Data, 0, False, 0);
  if (Signer = nil) or (Signer^.Size < SizeOf(TNativeTrustSigner)) or (Signer^.ChainCount = 0) then
  begin Result.MetadataError := NativeSignatureNotFound; Exit; end;
  Cert := FApi.Cert(Signer, 0);
  if (Cert = nil) or (Cert^.Size < SizeOf(TNativeTrustCertPrefix)) or (Cert^.Cert = nil) then
  begin Result.MetadataError := NativeSignatureNotFound; Exit; end;
  Context := PNativeCertContext(Cert^.Cert);
  if Context^.Info = nil then begin Result.MetadataError := ERROR_INVALID_DATA; Exit; end;
  Result.Available := True;
  Result.VerificationTime := Signer^.VerificationTime;
  Result.HasCounterSigner := Signer^.CounterSignerCount <> 0;
  Result.CertificateNotBefore := Context^.Info^.NotBefore;
  Result.CertificateNotAfter := Context^.Info^.NotAfter;
  Result.Subject := Name(0);
  Result.Issuer := Name(1);
  if (Result.Subject = '') or (Result.Issuer = '') then Result.MetadataError := NativeSignatureNotFound;
  SetLength(Hash, 32);
  HashSize := Length(Hash);
  if FApi.CertProperty(Context, 107, @Hash[0], HashSize) then
  begin
    if HashSize = 32 then Result.CertificateSha256 := HexBytes(Hash)
    else Result.MetadataError := ERROR_INVALID_DATA;
  end
  else Result.MetadataError := NativeError;
end;

function TWinTrustSignatureBackend.Check(AFile: THandle; const APath: string;
  const AOptions: TNativeSignatureOptions; AIndex: Cardinal; ADiscover: Boolean;
  AAdmin: THandle; const ACatalog, AAlgorithm: string; const AHash: TBytes): TNativeSignatureAttempt;
var
  Data: TNativeTrustData;
  FileInfo: TNativeTrustFile;
  CatalogInfo: TNativeTrustCatalog;
  Settings: TNativeTrustSignatureSettings;
  Tag: string;
  Action: TGUID;
begin
  Result := Default(TNativeSignatureAttempt);
  Result.Source := TNativeSignatureSource.Embedded;
  Result.SignatureIndex := AIndex;
  Result.CatalogPath := ACatalog;
  Result.CatalogHashAlgorithm := AAlgorithm;
  Action := NativeAuthenticodeAction;
  Data := Default(TNativeTrustData);
  FileInfo := Default(TNativeTrustFile);
  CatalogInfo := Default(TNativeTrustCatalog);
  Settings := Default(TNativeTrustSignatureSettings);
  Settings.Size := SizeOf(Settings);
  Settings.Index := AIndex;
  Settings.Flags := 1;
  if ADiscover then Settings.Flags := Settings.Flags or 2;
  Data.Size := SizeOf(Data);
  Data.UiChoice := 2;
  Data.ProviderFlags := $00000080 or $00002000;
  if AOptions.Revocation = TNativeSignatureRevocation.CachedOnly then
    Data.ProviderFlags := Data.ProviderFlags or $00001000;
  Data.StateAction := 1;
  Data.SignatureSettings := @Settings;
  if ACatalog = '' then
  begin
    FileInfo.Size := SizeOf(FileInfo);
    FileInfo.Path := PWideChar(APath);
    FileInfo.FileHandle := AFile;
    Data.UnionChoice := 1;
    Data.SubjectInfo := @FileInfo;
  end
  else
  begin
    Result.Source := TNativeSignatureSource.Catalog;
    Tag := HexBytes(AHash);
    CatalogInfo.Size := SizeOf(CatalogInfo);
    CatalogInfo.CatalogPath := PWideChar(ACatalog);
    CatalogInfo.MemberTag := PWideChar(Tag);
    CatalogInfo.MemberPath := PWideChar(APath);
    CatalogInfo.MemberFile := AFile;
    CatalogInfo.Hash := @AHash[0];
    CatalogInfo.HashSize := Length(AHash);
    CatalogInfo.Admin := AAdmin;
    Data.UnionChoice := 2;
    Data.SubjectInfo := @CatalogInfo;
  end;
  try
    Result.NativeStatus := Cardinal(FApi.Verify(HWND(INVALID_HANDLE_VALUE), @Action, @Data));
    Result.SecondarySignatures := Settings.SecondaryCount;
    Result.VerifiedIndex := Settings.VerifiedIndex;
    if (Result.NativeStatus = 0) and (Settings.VerifiedIndex <> AIndex) then
      Result.SelectionError := ERROR_INVALID_DATA;
    Result.Signer := ReadSigner(Data.StateData);
  finally
    Data.StateAction := 2;
    Result.CloseStatus := Cardinal(FApi.Verify(HWND(INVALID_HANDLE_VALUE), @Action, @Data));
    Result.StateClosed := Result.CloseStatus = 0;
  end;
end;

procedure AddAttempt(var AReport: TNativeSignatureReport; const AAttempt: TNativeSignatureAttempt);
var
  Count: Integer;
begin
  Count := Length(AReport.Attempts);
  SetLength(AReport.Attempts, Count + 1);
  AReport.Attempts[Count] := AAttempt;
  if not AAttempt.StateClosed then Failure(AReport, AAttempt.CloseStatus, 'WinTrustClose');
  if AAttempt.SelectionError <> 0 then Failure(AReport, AAttempt.SelectionError, 'SignatureSelection');
end;

procedure TWinTrustSignatureBackend.Catalogs(AFile: THandle; const APath, AAlgorithm: string;
  const AOptions: TNativeSignatureOptions; var AReport: TNativeSignatureReport; var ACount: Integer);
var
  Admin, Catalog, Next, Previous: THandle;
  Hash: TBytes;
  HashSize, Required, Error: Cardinal;
  Info: TNativeCatalogInfo;
  CatalogPath: string;
  Offset: Int64;
  Attempt: TNativeSignatureAttempt;
  I, SignatureCount: Integer;
begin
  Admin := 0;
  if not FApi.Acquire(Admin, @NativeCatalogSubsystem, PWideChar(AAlgorithm), nil, 0) then
  begin Failure(AReport, NativeError, 'CatalogAcquire:' + AAlgorithm); Exit; end;
  try
    Offset := 0;
    if not SetFilePointerEx(AFile, Offset, nil, FILE_BEGIN) then
    begin Failure(AReport, NativeError, 'CatalogFileSeek'); Exit; end;
    Required := 0;
    SetLastError(0);
    if not FApi.Hash(Admin, AFile, Required, nil, 0) and (GetLastError <> ERROR_INSUFFICIENT_BUFFER) then
    begin Failure(AReport, NativeError, 'CatalogHashSize:' + AAlgorithm); Exit; end;
    if ((AAlgorithm = 'SHA256') and (Required <> 32)) or
      ((AAlgorithm = 'SHA1') and (Required <> 20)) then
    begin Failure(AReport, ERROR_INVALID_DATA, 'CatalogHashBounds'); Exit; end;
    SetLength(Hash, Required);
    HashSize := Required;
    if not SetFilePointerEx(AFile, Offset, nil, FILE_BEGIN) then
    begin Failure(AReport, NativeError, 'CatalogFileSeek'); Exit; end;
    if not FApi.Hash(Admin, AFile, HashSize, @Hash[0], 0) then
    begin Failure(AReport, NativeError, 'CatalogHash:' + AAlgorithm); Exit; end;
    if HashSize <> Required then
    begin Failure(AReport, ERROR_INVALID_DATA, 'CatalogHashLength'); Exit; end;
    SetLength(Hash, HashSize);
    Catalog := 0;
    try
      while True do
      begin
        SetLastError(0);
        Previous := Catalog;
        if Catalog = 0 then Next := FApi.EnumCatalog(Admin, @Hash[0], HashSize, 0, nil)
        else Next := FApi.EnumCatalog(Admin, @Hash[0], HashSize, 0, @Previous);
        Error := GetLastError;
        // On an enumeration error the previous context can remain owned by the caller.
        if (Next = 0) and (Previous <> 0) and not ((Error = 0) or (Error = NativeSignatureNotFound) or
          (Error = ERROR_NO_MORE_ITEMS) or (Error = NativeSignatureCryptNotFound)) then
          if not FApi.ReleaseCatalog(Admin, Previous, 0) then
            Failure(AReport, NativeError, 'CatalogReleaseAfterError');
        // Enumeration consumes the previous context; only a current returned context is owned.
        Catalog := Next;
        if Catalog = 0 then
        begin
          if not ((Error = 0) or (Error = NativeSignatureNotFound) or (Error = ERROR_NO_MORE_ITEMS) or
            (Error = NativeSignatureCryptNotFound)) then
            Failure(AReport, Error, 'CatalogEnumeration:' + AAlgorithm)
          else Inc(AReport.CatalogAlgorithmsCompleted);
          Break;
        end;
        if ACount >= AOptions.MaxCatalogs then
        begin Failure(AReport, ERROR_MORE_DATA, 'CatalogLimit'); Break; end;
        Inc(ACount);
        Info := Default(TNativeCatalogInfo);
        Info.Size := SizeOf(Info);
        if not FApi.CatalogInfo(Catalog, @Info, 0) then
        begin Failure(AReport, NativeError, 'CatalogInfo'); Break; end;
        if Info.Path[High(Info.Path)] <> #0 then
        begin Failure(AReport, ERROR_INVALID_DATA, 'CatalogPathBounds'); Break; end;
        CatalogPath := PWideChar(@Info.Path[0]);
        if CatalogPath = '' then
        begin Failure(AReport, ERROR_INVALID_DATA, 'CatalogPathEmpty'); Break; end;
        Attempt := Check(AFile, APath, AOptions, 0, True, Admin, CatalogPath, AAlgorithm, Hash);
        AddAttempt(AReport, Attempt);
        if Attempt.SecondarySignatures >= Cardinal(AOptions.MaxSignatures) then
          Failure(AReport, ERROR_MORE_DATA, 'CatalogSignatureLimit');
        SignatureCount := AOptions.MaxSignatures;
        if Attempt.SecondarySignatures < Cardinal(SignatureCount) then
          SignatureCount := Integer(Attempt.SecondarySignatures) + 1;
        for I := 1 to SignatureCount - 1 do
          AddAttempt(AReport, Check(AFile, APath, AOptions, I, False, Admin, CatalogPath, AAlgorithm, Hash));
      end;
    finally
      if (Catalog <> 0) and not FApi.ReleaseCatalog(Admin, Catalog, 0) then
        Failure(AReport, NativeError, 'CatalogRelease');
    end;
  finally
    if not FApi.Release(Admin, 0) then Failure(AReport, NativeError, 'CatalogAdminRelease');
  end;
end;

function TWinTrustSignatureBackend.Verify(AFile: THandle; const APath: string;
  const AOptions: TNativeSignatureOptions): TNativeSignatureReport;
var
  Attempt: TNativeSignatureAttempt;
  I, Count, CatalogCount: Integer;
begin
  AOptions.Validate;
  Result := Default(TNativeSignatureReport);
  Result.Complete := True;
  if not Assigned(FApi.Verify) then
  begin Failure(Result, ERROR_PROC_NOT_FOUND, 'WinTrustApi'); Exit; end;
  Attempt := Check(AFile, APath, AOptions, 0, True, 0, '', '', nil);
  AddAttempt(Result, Attempt);
  if Attempt.NativeStatus <> NativeTrustNoSignature then
  begin
    if Attempt.SecondarySignatures >= Cardinal(AOptions.MaxSignatures) then
      Failure(Result, ERROR_MORE_DATA, 'SignatureLimit');
    Count := AOptions.MaxSignatures;
    if Attempt.SecondarySignatures < Cardinal(Count) then Count := Integer(Attempt.SecondarySignatures) + 1;
    for I := 1 to Count - 1 do AddAttempt(Result, Check(AFile, APath, AOptions, I, False, 0, '', '', nil));
    Exit;
  end;
  // Never hide an invalid embedded signature behind an unrelated catalog result.
  Result.CatalogSearched := True;
  if not Assigned(FApi.Acquire) or not Assigned(FApi.Release) or not Assigned(FApi.Hash) or
    not Assigned(FApi.EnumCatalog) or not Assigned(FApi.ReleaseCatalog) or not Assigned(FApi.CatalogInfo) then
  begin Failure(Result, ERROR_PROC_NOT_FOUND, 'CatalogApi'); Exit; end;
  CatalogCount := 0;
  Catalogs(AFile, APath, 'SHA256', AOptions, Result, CatalogCount);
  Catalogs(AFile, APath, 'SHA1', AOptions, Result, CatalogCount);
end;

end.
