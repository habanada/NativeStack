// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
#define WIN32_LEAN_AND_MEAN
#define UNICODE
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <windns.h>
#include <evntcons.h>
#include <tdh.h>
#include <cstdio>
#include <cwchar>
#include <vector>

static_assert(sizeof(void*) == 8 && sizeof(EVENT_DESCRIPTOR) == 16);
static_assert(AF_INET == 2 && AF_INET6 == 23);
static_assert(DNS_TYPE_A == 1 && DNS_TYPE_AAAA == 28 && DNS_QUERY_NO_WIRE_QUERY == 0x10);

int main() {
    GUID provider{0x1c95126e, 0x7eea, 0x49a9, {0xa3,0xfe,0xa3,0x78,0xb0,0x3d,0xdb,0x4d}};
    for (USHORT id : {USHORT(3006), USHORT(3008)}) {
        EVENT_DESCRIPTOR descriptor{}; descriptor.Id = id;
        ULONG size = 0;
        if (TdhGetManifestEventInformation(&provider, &descriptor, nullptr, &size) != ERROR_INSUFFICIENT_BUFFER ||
            size > 65536) return 1;
        std::vector<BYTE> bytes(size);
        auto info = reinterpret_cast<PTRACE_EVENT_INFO>(bytes.data());
        if (TdhGetManifestEventInformation(&provider, &descriptor, info, &size) != ERROR_SUCCESS) return 2;
        int found = 0;
        for (ULONG i = 0; i < info->TopLevelPropertyCount; ++i) {
            const auto& prop = info->EventPropertyInfoArray[i];
            if (prop.NameOffset >= size || (prop.Flags & PropertyStruct)) return 3;
            auto name = reinterpret_cast<const wchar_t*>(bytes.data() + prop.NameOffset);
            USHORT type = 0;
            if (std::wcscmp(name, L"QueryName") == 0 || std::wcscmp(name, L"QueryResults") == 0) type = TDH_INTYPE_UNICODESTRING;
            if (std::wcscmp(name, L"QueryType") == 0 || std::wcscmp(name, L"QueryStatus") == 0) type = TDH_INTYPE_UINT32;
            if (std::wcscmp(name, L"QueryOptions") == 0) type = TDH_INTYPE_UINT64;
            if (type) { if (prop.nonStructType.InType != type) return 4; ++found; }
        }
        if (found != (id == 3006 ? 3 : 5)) return 5;
        std::printf("eventId=%u version=0 selectedFields=%d\n", id, found);
    }
    IN_ADDR v4{}; IN6_ADDR v6{};
    if (InetPtonW(AF_INET, L"192.0.2.1", &v4) != 1 ||
        InetPtonW(AF_INET6, L"::ffff:192.0.2.1", &v6) != 1 ||
        InetPtonW(AF_INET, L"192.0.2.1:443", &v4) != 0) return 6;
    PDNS_RECORDW records = nullptr;
    const auto status = DnsQuery_W(L"localhost", DNS_TYPE_A, DNS_QUERY_NO_WIRE_QUERY, nullptr, &records, nullptr);
    bool loopback = false;
    for (auto item = records; item; item = item->pNext)
        if (item->wType == DNS_TYPE_A && item->Data.A.IpAddress == 0x0100007FUL) loopback = true;
    if (records) DnsRecordListFree(records, DnsFreeRecordList);
    if (status != ERROR_SUCCESS || !loopback) { std::printf("localQueryError=%lu\n", status); return 7; }
    std::puts("PASS: installed DNS manifest types, SDK constants, IP literals and local-only resolver query; no ETW session started");
    return 0;
}
