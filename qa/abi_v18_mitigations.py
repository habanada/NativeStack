# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Selahattin Erkoc
"""SDK mitigation layouts; --live queries only this Python process, read-only."""
import argparse
import ctypes as C
import os
import re
from pathlib import Path


class DepPolicy(C.Structure):
    _fields_ = [('flags', C.c_uint32), ('permanent', C.c_ubyte)]


assert C.sizeof(DepPolicy) == 8
assert DepPolicy.permanent.offset == 4
assert C.sizeof(C.c_uint32) == 4
source = (Path(__file__).resolve().parents[1] /
          'NativeProcesses/src/NativeProcesses.Mitigations.pas').read_text(encoding='utf-8-sig')
policies = {'DEP': 0, 'ASLR': 1, 'DynamicCode': 2, 'StrictHandle': 3,
            'SystemCallDisable': 4, 'ExtensionPointDisable': 6, 'ControlFlowGuard': 7,
            'Signature': 8, 'FontDisable': 9, 'ImageLoad': 10, 'PayloadRestriction': 12,
            'ChildProcess': 13, 'SideChannelIsolation': 14, 'UserShadowStack': 15}
for name, number in policies.items():
    assert re.search(r'Policy' + name + r'\s*=\s*' + str(number) + r'\s*;', source), name
print('PASS: DEP DWORD/BOOLEAN size 8, Permanent offset 4, and 14 SDK policy numbers')

parser = argparse.ArgumentParser()
parser.add_argument('--live', action='store_true')
args = parser.parse_args()
if args.live:
    if os.name != 'nt':
        parser.error('--live requires Windows')
    kernel = C.WinDLL('kernel32', use_last_error=True)
    kernel.GetCurrentProcess.restype = C.c_void_p
    kernel.GetProcessMitigationPolicy.argtypes = [C.c_void_p, C.c_uint32, C.c_void_p, C.c_size_t]
    kernel.GetProcessMitigationPolicy.restype = C.c_int
    for name, number in policies.items():
        data = DepPolicy() if number == 0 else C.c_uint32()
        ok = kernel.GetProcessMitigationPolicy(kernel.GetCurrentProcess(), number,
                                               C.byref(data), C.sizeof(data))
        if ok:
            flags = data.flags if number == 0 else data.value
            extra = f' permanent={data.permanent != 0}' if number == 0 else ''
            print(f'{name}: available=True flags=0x{flags:08X}{extra}')
        else:
            error = C.get_last_error()
            assert error != 0, name
            print(f'{name}: available=False error={error}')
