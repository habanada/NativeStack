# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Selahattin Erkoc
import ctypes

DWORD = ctypes.c_uint32
BYTE = ctypes.c_uint8

class Tcp4(ctypes.Structure):
    _fields_ = [(name, DWORD) for name in ('State', 'LocalAddress', 'LocalPort', 'RemoteAddress', 'RemotePort', 'OwningPid')]

class Tcp6(ctypes.Structure):
    _fields_ = [('LocalAddress', BYTE * 16), ('LocalScopeId', DWORD), ('LocalPort', DWORD), ('RemoteAddress', BYTE * 16), ('RemoteScopeId', DWORD), ('RemotePort', DWORD), ('State', DWORD), ('OwningPid', DWORD)]

class Udp4(ctypes.Structure):
    _fields_ = [(name, DWORD) for name in ('LocalAddress', 'LocalPort', 'OwningPid')]

class Udp6(ctypes.Structure):
    _fields_ = [('LocalAddress', BYTE * 16), ('LocalScopeId', DWORD), ('LocalPort', DWORD), ('OwningPid', DWORD)]

for cls, expected, fields in ((Tcp4, 24, {'OwningPid': 20}), (Tcp6, 56, {'LocalScopeId': 16, 'RemoteAddress': 24, 'State': 48, 'OwningPid': 52}), (Udp4, 12, {'OwningPid': 8}), (Udp6, 28, {'LocalPort': 20, 'OwningPid': 24})):
    assert ctypes.sizeof(cls) == expected, cls.__name__
    for field, offset in fields.items():
        assert getattr(cls, field).offset == offset, (cls.__name__, field)
print('PASS: IP Helper TCP/UDP PID owner record layouts verified')
