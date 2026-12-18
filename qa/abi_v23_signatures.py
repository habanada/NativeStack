# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Selahattin Erkoc
"""Win64 ABI and optional read-only, cache-only Windows trust probes. No certificate store edits."""
import ctypes as c
from ctypes import wintypes as w
from pathlib import Path
import sys
import uuid

D = c.c_uint32
P = c.c_void_p
H = c.c_size_t

class Guid(c.Structure):
    _fields_ = [('data', c.c_ubyte * 16)]
    @classmethod
    def from_text(cls, text):
        return cls.from_buffer_copy(uuid.UUID(text).bytes_le)

class Settings(c.Structure):
    _fields_ = [('size', D), ('index', D), ('flags', D), ('secondary', D), ('verified', D), ('policy', P)]

class File(c.Structure):
    _fields_ = [('size', D), ('path', c.c_wchar_p), ('file', H), ('subject', P)]

class Catalog(c.Structure):
    _fields_ = [('size', D), ('version', D), ('path', c.c_wchar_p), ('tag', c.c_wchar_p),
                ('member_path', c.c_wchar_p), ('file', H), ('hash', P), ('hash_size', D), ('context', P), ('admin', H)]

class Data(c.Structure):
    _fields_ = [('size', D), ('callback', P), ('sip', P), ('ui', D), ('revoke', D), ('choice', D),
                ('subject', P), ('action', D), ('state', H), ('url', P), ('flags', D), ('ui_context', D), ('settings', P)]

class Signer(c.Structure):
    _fields_ = [('size', D), ('time', w.FILETIME), ('count', D), ('chain', P), ('type', D),
                ('info', P), ('error', D), ('counter_count', D), ('counters', P), ('context', P)]

class Cert(c.Structure):
    _fields_ = [('size', D), ('context', P)]

class CatalogInfo(c.Structure):
    _fields_ = [('size', D), ('path', c.c_wchar * 260)]

assert c.sizeof(P) == 8
for structure, size in [(Settings, 32), (File, 32), (Catalog, 72), (Data, 88), (Signer, 64), (CatalogInfo, 524)]:
    assert c.sizeof(structure) == size, (structure, c.sizeof(structure))
assert Data.state.offset == 56 and Data.settings.offset == 80 and Data.flags.offset == 72
assert Catalog.admin.offset == 64 and Signer.chain.offset == 16 and Cert.context.offset == 8
print('PASS: independent ctypes WinTrust, catalog and provider-signer ABI')

if '--live' not in sys.argv:
    sys.exit(0)

trust = c.WinDLL('wintrust', use_last_error=True)
kernel = c.WinDLL('kernel32', use_last_error=True)
crypt = c.WinDLL('crypt32', use_last_error=True)

def bind(dll, name, args, result):
    fn = getattr(dll, name)
    fn.argtypes, fn.restype = args, result
    return fn

open_file = bind(kernel, 'CreateFileW', [c.c_wchar_p, D, D, P, D, D, H], H)
close_file = bind(kernel, 'CloseHandle', [H], w.BOOL)
seek = bind(kernel, 'SetFilePointerEx', [H, c.c_int64, P, D], w.BOOL)
verify = bind(trust, 'WinVerifyTrust', [H, c.POINTER(Guid), c.POINTER(Data)], c.c_int32)
acquire = bind(trust, 'CryptCATAdminAcquireContext2', [c.POINTER(H), c.POINTER(Guid), c.c_wchar_p, P, D], w.BOOL)
release = bind(trust, 'CryptCATAdminReleaseContext', [H, D], w.BOOL)
hash_file = bind(trust, 'CryptCATAdminCalcHashFromFileHandle2', [H, H, c.POINTER(D), P, D], w.BOOL)
enum = bind(trust, 'CryptCATAdminEnumCatalogFromHash', [H, P, D, D, c.POINTER(H)], H)
release_catalog = bind(trust, 'CryptCATAdminReleaseCatalogContext', [H, H, D], w.BOOL)
catalog_info = bind(trust, 'CryptCATCatalogInfoFromContext', [H, c.POINTER(CatalogInfo), D], w.BOOL)
provider = bind(trust, 'WTHelperProvDataFromStateData', [H], P)
get_signer = bind(trust, 'WTHelperGetProvSignerFromChain', [P, D, w.BOOL, D], c.POINTER(Signer))
get_cert = bind(trust, 'WTHelperGetProvCertFromChain', [c.POINTER(Signer), D], c.POINTER(Cert))
cert_name = bind(crypt, 'CertGetNameStringW', [P, D, D, P, c.c_wchar_p, D], D)
action = Guid.from_text('00AAC56B-CD44-11D0-8CC2-00C04FC295EE')
subsystem = Guid.from_text('F750E6C3-38EE-11D1-85E5-00C04FC295EE')

def check(subject, choice, index=0):
    settings = Settings(c.sizeof(Settings), index, 3 if index == 0 else 1)
    data = Data()
    data.size, data.ui, data.choice, data.action, data.flags = c.sizeof(Data), 2, choice, 1, 0x3080
    data.subject, data.settings = c.addressof(subject), c.addressof(settings)
    try:
        status = verify(H(-1).value, c.byref(action), c.byref(data)) & 0xFFFFFFFF
        signer_name = ''
        if data.state:
            prov = provider(data.state)
            signer = get_signer(prov, 0, False, 0) if prov else None
            cert = get_cert(signer, 0) if signer and signer.contents.count else None
            if cert and cert.contents.context:
                count = cert_name(cert.contents.context, 4, 0, None, None, 0)
                assert count <= 32768
                text = c.create_unicode_buffer(count)
                if count:
                    cert_name(cert.contents.context, 4, 0, None, text, count)
                    signer_name = text.value
        print(f'  choice={choice} index={index} nativeStatus=0x{status:08X} secondary={settings.secondary} signer={signer_name}')
        assert status != 0 or settings.verified == index
        return status, settings.secondary
    finally:
        data.action = 2
        assert verify(H(-1).value, c.byref(action), c.byref(data)) == 0, 'WinTrust close failed'

system_root = Path(__import__('os').environ['SystemRoot'])
candidates = [system_root/'System32/wintrust.dll', system_root/'System32/kernel32.dll', system_root/'System32/drivers/acpi.sys', system_root/'System32/drivers/ndis.sys', system_root/'System32/drivers/fileinfo.sys', system_root/'System32/ntdll.dll', system_root/'System32/cmd.exe', Path(__file__).resolve().parent/'fixtures/signature-abi/probe.exe']
for path in candidates:
    if not path.exists():
        continue
    print(f'PROBE: {path.name}')
    handle = open_file(str(path), 0x80000000, 1, None, 3, 0x80, 0)
    assert handle != H(-1).value, c.get_last_error()
    try:
        file_info = File(c.sizeof(File), str(path), handle)
        status, secondary = check(file_info, 1)
        assert secondary <= 16
        for index in range(1, secondary + 1):
            check(file_info, 1, index)
        if status != 0x800B0100:
            continue
        for algorithm in ['SHA256', 'SHA1']:
            admin = H()
            assert acquire(c.byref(admin), c.byref(subsystem), algorithm, None, 0), c.get_last_error()
            try:
                size = D()
                assert seek(handle, 0, None, 0)
                c.set_last_error(0)
                ok = hash_file(admin, handle, c.byref(size), None, 0)
                assert ok or c.get_last_error() == 122, c.get_last_error()
                assert 0 < size.value <= 128
                digest = (c.c_ubyte * size.value)()
                assert seek(handle, 0, None, 0)
                assert hash_file(admin, handle, c.byref(size), digest, 0), c.get_last_error()
                current = H()
                try:
                    for index in range(33):
                        c.set_last_error(0)
                        current.value = enum(admin, digest, size, 0, c.byref(current) if current.value else None)
                        if not current.value:
                            assert c.get_last_error() in (0, 1168, 259, 0x80092004), c.get_last_error()
                            break
                        info = CatalogInfo(c.sizeof(CatalogInfo))
                        assert catalog_info(current, c.byref(info), 0)
                        tag = bytes(digest).hex().upper()
                        cat = Catalog(c.sizeof(Catalog), 0, info.path, tag, str(path), handle,
                                      c.addressof(digest), size.value, None, admin.value)
                        check(cat, 2)
                finally:
                    if current.value:
                        assert release_catalog(admin, current, 0)
                print(f'  {algorithm}: catalog search ended')
            finally:
                assert release(admin, 0)
    finally:
        assert close_file(handle)
print('PASS: cache-only local Windows trust/catalog API probes; no store or catalog edits')
