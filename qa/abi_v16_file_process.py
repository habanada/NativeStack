# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Selahattin Erkoc
"""Independent consumed-prefix checks for classic file v2 and process v4."""
import struct

for width, pointer in ((4, 'I'), (8, 'Q')):
    key = 0x11223344
    name = '\\Device\\fixture\\\u00e4.txt\0'
    payload = struct.pack('<' + pointer, key) + name.encode('utf-16-le')
    assert struct.unpack_from('<' + pointer, payload)[0] == key
    assert payload[width:].decode('utf-16-le') == name
    assert len(payload) == width + len(name) * 2
    delete = payload[:width]
    assert len(delete) == width
    process = struct.pack('<' + pointer + 'IIII' + pointer + 'I',
                          key, 42, 4, 1, 0, 0x55667788, 0)
    assert len(process) == 20 + width * 2
    assert struct.unpack_from('<II', process, width) == (42, 4)
    assert struct.unpack_from('<' + pointer, process)[0] == key
    # The unique key and directory table base are not a process creation time.
    assert struct.unpack_from('<' + pointer, process, width + 16)[0] == 0x55667788

print('PASS: file v2 pointer/UTF-16Z and process v4 PID/parent prefixes for both producer widths')
