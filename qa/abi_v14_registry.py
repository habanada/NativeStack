# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Selahattin Erkoc
"""Independent fixed-field layout check for classic Registry_TypeGroup1 v2."""
import struct

for pointer_bytes, pointer_format in ((4, 'I'), (8, 'Q')):
    header_format = '<QII' + pointer_format
    name_offset = struct.calcsize(header_format)
    assert name_offset == 16 + pointer_bytes
    status = 0xC0000022
    index = 0x0A0B0C0D
    key = 0xAABBCCDD if pointer_bytes == 4 else 0x1122334455667788
    name = '\\REGISTRY\\MACHINE\\Gr\u00fcn'
    payload = struct.pack(header_format, 0x0102030405060708, status, index, key)
    payload += (name + '\0').encode('utf-16-le')
    assert struct.unpack_from('<I', payload, 8)[0] == status
    assert struct.unpack_from('<I', payload, 12)[0] == index
    assert struct.unpack_from('<' + pointer_format, payload, 16)[0] == key
    assert payload[name_offset:].decode('utf-16-le') == name + '\0'
    assert len(payload) == name_offset + (len(name) + 1) * 2

print('PASS: classic Registry v2 status/index/key/name offsets for 32-bit and 64-bit payloads')
