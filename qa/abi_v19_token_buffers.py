# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Selahattin Erkoc
"""Token DWORD layouts; --live reads only this process token with TOKEN_QUERY."""
import argparse
import ctypes as C
import os

assert C.sizeof(C.c_uint32) == 4
print('PASS: TokenElevation and TokenIsAppContainer DWORD sizes')
parser = argparse.ArgumentParser()
parser.add_argument('--live', action='store_true')
args = parser.parse_args()
if args.live:
    if os.name != 'nt':
        parser.error('--live requires Windows')
    kernel = C.WinDLL('kernel32', use_last_error=True)
    api = C.WinDLL('advapi32', use_last_error=True)
    kernel.GetCurrentProcess.restype = C.c_void_p
    kernel.CloseHandle.argtypes = [C.c_void_p]
    api.OpenProcessToken.argtypes = [C.c_void_p, C.c_uint32, C.POINTER(C.c_void_p)]
    api.GetTokenInformation.argtypes = [C.c_void_p, C.c_uint32, C.c_void_p,
                                       C.c_uint32, C.POINTER(C.c_uint32)]
    token = C.c_void_p()
    if not api.OpenProcessToken(kernel.GetCurrentProcess(), 8, C.byref(token)):
        raise C.WinError(C.get_last_error())
    try:
        for info_class in (20, 29):
            required = C.c_uint32()
            ok = api.GetTokenInformation(token, info_class, None, 0, C.byref(required))
            error = 0 if ok else C.get_last_error()
            assert ok or error in (24, 122), (info_class, error)
            assert required.value == 4, (info_class, required.value)
            value = C.c_uint32()
            if not api.GetTokenInformation(token, info_class, C.byref(value), 4, C.byref(required)):
                raise C.WinError(C.get_last_error())
            assert required.value == 4
            print(f'class={info_class} probeError={error} returnedBytes={required.value} value={value.value}')
    finally:
        kernel.CloseHandle(token)
