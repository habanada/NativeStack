# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Selahattin Erkoc
"""Check process-detail layouts; --live reads only the current Windows process."""
import ctypes as ct
import os
import sys


class UnicodeString(ct.Structure):
    _fields_ = [('Length', ct.c_uint16), ('MaximumLength', ct.c_uint16),
                ('Buffer', ct.c_void_p)]


class BasicInformation(ct.Structure):
    _fields_ = [('ExitStatus', ct.c_int32), ('PebBaseAddress', ct.c_void_p),
                ('AffinityMask', ct.c_size_t), ('BasePriority', ct.c_int32),
                ('UniqueProcessId', ct.c_size_t), ('ParentProcessId', ct.c_size_t)]


class ObjectAttributes(ct.Structure):
    _fields_ = [('Length', ct.c_uint32), ('RootDirectory', ct.c_void_p),
                ('ObjectName', ct.c_void_p), ('Attributes', ct.c_uint32),
                ('SecurityDescriptor', ct.c_void_p), ('SecurityQualityOfService', ct.c_void_p)]


class ClientId(ct.Structure):
    _fields_ = [('Process', ct.c_void_p), ('Thread', ct.c_void_p)]


assert ct.sizeof(ct.c_void_p) == 8, 'Win64 required'
assert ct.sizeof(UnicodeString) == 16 and UnicodeString.Buffer.offset == 8
assert ct.sizeof(BasicInformation) == 48 and BasicInformation.UniqueProcessId.offset == 32
assert ct.sizeof(ObjectAttributes) == 48 and ObjectAttributes.Attributes.offset == 24
assert ct.sizeof(ClientId) == 16
assert ct.sizeof(ct.c_int64 * 4) == 32
print('PASS: Win64 process basic, times, UNICODE_STRING and open-process layouts')


def live():
    assert os.name == 'nt'
    nt = ct.WinDLL('ntdll')
    kernel = ct.WinDLL('kernel32', use_last_error=True)
    nt.NtOpenProcess.argtypes = [ct.POINTER(ct.c_void_p), ct.c_uint32,
                                ct.POINTER(ObjectAttributes), ct.POINTER(ClientId)]
    nt.NtOpenProcess.restype = ct.c_int32
    nt.NtQueryInformationProcess.argtypes = [ct.c_void_p, ct.c_uint32, ct.c_void_p,
                                           ct.c_uint32, ct.POINTER(ct.c_uint32)]
    nt.NtQueryInformationProcess.restype = ct.c_int32
    nt.NtClose.argtypes = [ct.c_void_p]
    nt.NtClose.restype = ct.c_int32
    attrs = ObjectAttributes()
    attrs.Length = ct.sizeof(attrs)
    client = ClientId(os.getpid(), None)
    handle = ct.c_void_p()
    assert nt.NtOpenProcess(ct.byref(handle), 0x1000, ct.byref(attrs), ct.byref(client)) == 0
    try:
        returned = ct.c_uint32()

        def query(info_class, buffer):
            status = nt.NtQueryInformationProcess(handle, info_class, ct.byref(buffer),
                                                 ct.sizeof(buffer), ct.byref(returned))
            assert status == 0, (info_class, hex(status & 0xffffffff))
            assert returned.value == ct.sizeof(buffer), (info_class, returned.value)

        before = (ct.c_int64 * 4)()
        query(4, before)
        assert before[0] > 0
        basic = BasicInformation()
        query(0, basic)
        assert basic.UniqueProcessId == os.getpid()
        for info_class in (27, 60):
            capacity = 512
            for _ in range(8):
                buffer = ct.create_string_buffer(capacity)
                status = nt.NtQueryInformationProcess(handle, info_class, buffer, capacity, ct.byref(returned))
                if status in (-1073741820, -1073741789, -2147483643):
                    capacity = max(capacity * 2, returned.value)
                    assert capacity <= 1024 * 1024
                    continue
                assert status == 0, (info_class, hex(status & 0xffffffff))
                assert ct.sizeof(UnicodeString) <= returned.value <= capacity
                text = UnicodeString.from_buffer(buffer)
                assert text.Length % 2 == 0 and text.Length <= text.MaximumLength
                offset = text.Buffer - ct.addressof(buffer)
                assert ct.sizeof(UnicodeString) <= offset <= returned.value
                assert text.Length <= returned.value - offset
                assert ct.wstring_at(text.Buffer, text.Length // 2)
                break
            else:
                raise AssertionError('Unbounded query')
        for info_class, field in ((29, ct.c_uint32()), (61, ct.c_uint8())):
            query(info_class, field)
        process_machine, native_machine = ct.c_uint16(), ct.c_uint16()
        kernel.IsWow64Process2.argtypes = [ct.c_void_p, ct.POINTER(ct.c_uint16), ct.POINTER(ct.c_uint16)]
        kernel.IsWow64Process2.restype = ct.c_int32
        assert kernel.IsWow64Process2(handle, ct.byref(process_machine), ct.byref(native_machine))
        assert native_machine.value != 0
        after = (ct.c_int64 * 4)()
        query(4, after)
        assert before[0] == after[0]
        print('PASS: self-process NT queries 0/4/27/29/60/61 with limited-query access and IsWow64Process2')
    finally:
        assert nt.NtClose(handle) == 0


if '--live' in sys.argv:
    live()
