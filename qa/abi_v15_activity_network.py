# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Selahattin Erkoc
"""Independent packed-layout checks for classic activity/network consumed fields."""
import struct


def host_offset(offset32, pointer_count, pointer_bytes):
    return offset32 + pointer_count * (pointer_bytes - 4)


for width, pointer in ((4, 'I'), (8, 'Q')):
    pointers = [0x11223300 + i for i in range(7)]
    thread = struct.pack('<II' + pointer * 7 + 'I4B',
                         42, 77, *pointers, 0xAABBCCDD, 1, 2, 3, 4)
    assert len(thread) == host_offset(44, 7, width) == 16 + width * 7
    assert struct.unpack_from('<II', thread, 0) == (42, 77)
    assert struct.unpack_from('<' + pointer, thread, host_offset(28, 5, width))[0] == pointers[5]
    image = struct.pack('<' + pointer * 2 + 'IIII' + pointer + 'IIII',
                        0x11223344, 0x5000, 42, 0x1234, 0x5678, 0,
                        0x88776655, 0, 0, 0, 0)
    assert len(image) == host_offset(44, 3, width) == 32 + width * 3
    assert struct.unpack_from('<I', image, width * 2)[0] == 42
    assert struct.unpack_from('<' + pointer, image, width)[0] == 0x5000
    image += ('\\Device\\fixture.dll\0').encode('utf-16-le')
    assert image[host_offset(44, 3, width):].decode('utf-16-le') == '\\Device\\fixture.dll\0'

for address_bytes in (4, 16):
    destination = bytes(range(1, address_bytes + 1))
    source = bytes(range(128, 128 + address_bytes))
    network = struct.pack('<II', 42, 1024) + destination + source + struct.pack('>HH', 443, 0xABCD)
    assert len(network) == 12 + address_bytes * 2
    assert network[8:8 + address_bytes] == destination
    assert network[8 + address_bytes:8 + address_bytes * 2] == source
    assert struct.unpack_from('>HH', network, 8 + address_bytes * 2) == (443, 0xABCD)

print('PASS: classic v3 thread/image 32/64-bit offsets and v2 IPv4/IPv6 endpoint prefixes')
