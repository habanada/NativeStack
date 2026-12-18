# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Selahattin Erkoc
import ctypes

class SystemHandleHeaderEx(ctypes.Structure):
    _fields_ = [('NumberOfHandles', ctypes.c_uint64), ('Reserved', ctypes.c_uint64)]

class SystemHandleEntryEx(ctypes.Structure):
    _fields_ = [('ObjectAddress', ctypes.c_uint64), ('UniqueProcessId', ctypes.c_uint64), ('HandleValue', ctypes.c_uint64), ('GrantedAccess', ctypes.c_uint32), ('CreatorBackTraceIndex', ctypes.c_uint16), ('ObjectTypeIndex', ctypes.c_uint16), ('HandleAttributes', ctypes.c_uint32), ('Reserved', ctypes.c_uint32)]

class NtUnicodeString(ctypes.Structure):
    _fields_ = [('Length', ctypes.c_uint16), ('MaximumLength', ctypes.c_uint16), ('Buffer', ctypes.c_uint64)]

expected = {SystemHandleHeaderEx: 16, SystemHandleEntryEx: 40, NtUnicodeString: 16}
for typ, size in expected.items():
    assert ctypes.sizeof(typ) == size, typ.__name__
assert SystemHandleEntryEx.HandleValue.offset == 16
assert SystemHandleEntryEx.GrantedAccess.offset == 24
assert SystemHandleEntryEx.ObjectTypeIndex.offset == 30
assert SystemHandleEntryEx.HandleAttributes.offset == 32
assert NtUnicodeString.Buffer.offset == 8
print('PASS: expected Win64 system-handle and unicode-string ABI layouts')
