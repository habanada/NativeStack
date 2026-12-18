// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeProcesses.Signatures.Api;

interface

uses
  Winapi.Windows;

{$ALIGN 8}

type
  TNativeTrustFile = record
    Size: Cardinal;
    Path: PWideChar;
    FileHandle: THandle;
    KnownSubject: PGUID;
  end;
  TNativeTrustCatalog = record
    Size, Version: Cardinal;
    CatalogPath, MemberTag, MemberPath: PWideChar;
    MemberFile: THandle;
    Hash: PByte;
    HashSize: Cardinal;
    CatalogContext: Pointer;
    Admin: THandle;
  end;
  TNativeTrustSignatureSettings = record
    Size, Index, Flags, SecondaryCount, VerifiedIndex: Cardinal;
    CryptoPolicy: Pointer;
  end;
  PNativeTrustSignatureSettings = ^TNativeTrustSignatureSettings;
  TNativeTrustData = record
    Size: Cardinal;
    PolicyCallback, SipClient: Pointer;
    UiChoice, RevocationChecks, UnionChoice: Cardinal;
    SubjectInfo: Pointer;
    StateAction: Cardinal;
    StateData: THandle;
    UrlReference: PWideChar;
    ProviderFlags, UiContext: Cardinal;
    SignatureSettings: PNativeTrustSignatureSettings;
  end;
  PNativeTrustData = ^TNativeTrustData;
  TNativeCatalogInfo = record
    Size: Cardinal;
    Path: array[0..259] of WideChar;
  end;
  PNativeCatalogInfo = ^TNativeCatalogInfo;

  TNativeTrustSigner = record
    Size: Cardinal;
    VerificationTime: TFileTime;
    ChainCount: Cardinal;
    Chain: Pointer;
    SignerType: Cardinal;
    SignerInfo: Pointer;
    ErrorCode, CounterSignerCount: Cardinal;
    CounterSigners, ChainContext: Pointer;
  end;
  PNativeTrustSigner = ^TNativeTrustSigner;
  TNativeTrustCertPrefix = record
    Size: Cardinal;
    Cert: Pointer;
  end;
  PNativeTrustCertPrefix = ^TNativeTrustCertPrefix;
  TNativeCertBlob = record
    Size: Cardinal;
    Data: PByte;
  end;
  TNativeCertAlgorithm = record
    ObjectId: PAnsiChar;
    Parameters: TNativeCertBlob;
  end;
  TNativeCertInfoPrefix = record
    Version: Cardinal;
    Serial: TNativeCertBlob;
    Algorithm: TNativeCertAlgorithm;
    Issuer: TNativeCertBlob;
    NotBefore, NotAfter: TFileTime;
  end;
  PNativeCertInfoPrefix = ^TNativeCertInfoPrefix;
  TNativeCertContext = record
    Encoding: Cardinal;
    Encoded: PByte;
    EncodedSize: Cardinal;
    Info: PNativeCertInfoPrefix;
    Store: THandle;
  end;
  PNativeCertContext = ^TNativeCertContext;

  TNativeWinVerifyTrust = function(AWindow: HWND; AAction: PGUID; AData: PNativeTrustData): Longint; stdcall;
  TNativeCatalogAcquire = function(out AAdmin: THandle; ASubsystem: PGUID; AAlgorithm: PWideChar;
    APolicy: Pointer; AFlags: Cardinal): BOOL; stdcall;
  TNativeCatalogRelease = function(AAdmin: THandle; AFlags: Cardinal): BOOL; stdcall;
  TNativeCatalogHash = function(AAdmin, AFile: THandle; var ASize: Cardinal; AHash: PByte; AFlags: Cardinal): BOOL; stdcall;
  TNativeCatalogEnum = function(AAdmin: THandle; AHash: PByte; ASize, AFlags: Cardinal; APrevious: PNativeUInt): THandle; stdcall;
  TNativeCatalogReleaseInfo = function(AAdmin, AInfo: THandle; AFlags: Cardinal): BOOL; stdcall;
  TNativeCatalogGetInfo = function(AInfo: THandle; ABuffer: PNativeCatalogInfo; AFlags: Cardinal): BOOL; stdcall;
  TNativeTrustProviderData = function(AState: THandle): Pointer; stdcall;
  TNativeTrustGetSigner = function(AData: Pointer; AIndex: Cardinal; ACounterSigner: BOOL;
    ACounterIndex: Cardinal): PNativeTrustSigner; stdcall;
  TNativeTrustGetCert = function(ASigner: PNativeTrustSigner; AIndex: Cardinal): PNativeTrustCertPrefix; stdcall;
  TNativeCertGetName = function(ACert: Pointer; AType, AFlags: Cardinal; AParameter: Pointer;
    AName: PWideChar; ACount: Cardinal): Cardinal; stdcall;
  TNativeCertGetProperty = function(ACert: Pointer; AProperty: Cardinal; AData: Pointer;
    var ASize: Cardinal): BOOL; stdcall;

  TNativeSignatureApi = record
    Verify: TNativeWinVerifyTrust;
    Acquire: TNativeCatalogAcquire;
    Release: TNativeCatalogRelease;
    Hash: TNativeCatalogHash;
    EnumCatalog: TNativeCatalogEnum;
    ReleaseCatalog: TNativeCatalogReleaseInfo;
    CatalogInfo: TNativeCatalogGetInfo;
    ProviderData: TNativeTrustProviderData;
    Signer: TNativeTrustGetSigner;
    Cert: TNativeTrustGetCert;
    CertName: TNativeCertGetName;
    CertProperty: TNativeCertGetProperty;
  end;

const
  NativeSignatureNotFound = Cardinal(1168);
  NativeSignatureCryptNotFound = Cardinal($80092004);
  NativeAuthenticodeAction: TGUID = '{00AAC56B-CD44-11D0-8CC2-00C04FC295EE}';
  NativeCatalogSubsystem: TGUID = '{F750E6C3-38EE-11D1-85E5-00C04FC295EE}';

implementation

end.
