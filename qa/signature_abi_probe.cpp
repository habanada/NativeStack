// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
#include <windows.h>
#include <wintrust.h>
#include <mscat.h>
#include <wincrypt.h>
#include <cstddef>
#include <cstdio>

static_assert(sizeof(WINTRUST_DATA) == 88);
static_assert(sizeof(WINTRUST_FILE_INFO) == 32);
static_assert(sizeof(WINTRUST_CATALOG_INFO) == 72);
static_assert(sizeof(WINTRUST_SIGNATURE_SETTINGS) == 32);
static_assert(sizeof(CRYPT_PROVIDER_SGNR) == 64);
static_assert(sizeof(CERT_CONTEXT) == 40);
static_assert(sizeof(CATALOG_INFO) == 524);
static_assert(offsetof(WINTRUST_DATA, hWVTStateData) == 56);
static_assert(offsetof(WINTRUST_DATA, dwProvFlags) == 72);
static_assert(offsetof(WINTRUST_DATA, pSignatureSettings) == 80);
static_assert(offsetof(WINTRUST_CATALOG_INFO, hCatAdmin) == 64);
static_assert(offsetof(CRYPT_PROVIDER_SGNR, sftVerifyAsOf) == 4);
static_assert(offsetof(CRYPT_PROVIDER_SGNR, pasCertChain) == 16);
static_assert(offsetof(CRYPT_PROVIDER_CERT, pCert) == 8);
static_assert(offsetof(CERT_CONTEXT, pCertInfo) == 24);
static_assert(offsetof(CERT_INFO, NotBefore) == 64);
static_assert(offsetof(CERT_INFO, NotAfter) == 72);
static_assert(WTD_CACHE_ONLY_URL_RETRIEVAL == 0x1000);
static_assert(WTD_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT == 0x80);
static_assert(CERT_SHA256_HASH_PROP_ID == 107);

int main() {
    std::puts("PASS: Windows SDK WinTrust/catalog/signer/certificate ABI offsets and policy constants");
}
