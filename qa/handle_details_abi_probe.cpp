// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
#include <windows.h>
#include <winternl.h>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <vector>

#pragma pack(push, 1)
struct Request { DWORD magic; WORD version, flags; std::uint64_t id, handle; };
struct Frame { DWORD magic; WORD version, stage; std::uint64_t id; DWORD state, status, error, bytes; };
#pragma pack(pop)
static_assert(sizeof(void*) == 8);
static_assert(sizeof(BOOL) == 4);
static_assert(sizeof(UNICODE_STRING) == 16);
static_assert(sizeof(PUBLIC_OBJECT_BASIC_INFORMATION) == 56);
static_assert(sizeof(STARTUPINFOW) == 104);
static_assert(sizeof(STARTUPINFOEXW) == 112);
static_assert(offsetof(STARTUPINFOEXW, lpAttributeList) == 104);
static_assert(sizeof(JOBOBJECT_EXTENDED_LIMIT_INFORMATION) == 144);
static_assert(sizeof(Request) == 24 && offsetof(Request, handle) == 16);
static_assert(sizeof(Frame) == 32 && offsetof(Frame, bytes) == 28);
static_assert(PROC_THREAD_ATTRIBUTE_HANDLE_LIST == 0x20002);
static_assert(DUPLICATE_SAME_ACCESS == 2);
static_assert(JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE == 0x2000);

int main() {
    HANDLE input = nullptr, output = nullptr, job = nullptr, event = nullptr;
    LPPROC_THREAD_ATTRIBUTE_LIST attributes = nullptr;
    int result = 1;
    do {
        SECURITY_ATTRIBUTES security{sizeof(security), nullptr, TRUE};
        if (!CreatePipe(&input, &output, &security, 4096)) break;
        SIZE_T size = 0;
        InitializeProcThreadAttributeList(nullptr, 1, 0, &size);
        std::vector<unsigned char> storage(size);
        attributes = reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(storage.data());
        if (!InitializeProcThreadAttributeList(attributes, 1, 0, &size)) { attributes = nullptr; break; }
        HANDLE handles[]{input, output};
        const BOOL updated = UpdateProcThreadAttribute(attributes, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
            handles, sizeof(handles), nullptr, nullptr);
        DeleteProcThreadAttributeList(attributes); attributes = nullptr;
        if (!updated) break;
        job = CreateJobObjectW(nullptr, nullptr);
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits{};
        limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_ACTIVE_PROCESS | JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        limits.BasicLimitInformation.ActiveProcessLimit = 1;
        if (!job || !SetInformationJobObject(job, JobObjectExtendedLimitInformation, &limits, sizeof(limits))) break;
        BOOL inJob = FALSE;
        if (!IsProcessInJob(GetCurrentProcess(), nullptr, &inJob)) break;
        wchar_t name[128];
        swprintf_s(name, L"Local\\NativeStackAbi_%lu", GetCurrentProcessId());
        event = CreateEventW(nullptr, TRUE, FALSE, name);
        if (!event) break;
        using Query = NTSTATUS (NTAPI*)(HANDLE, OBJECT_INFORMATION_CLASS, PVOID, ULONG, PULONG);
        auto query = reinterpret_cast<Query>(GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQueryObject"));
        if (!query) break;
        PUBLIC_OBJECT_BASIC_INFORMATION basic{};
        ULONG needed = 0;
        if (query(event, ObjectBasicInformation, &basic, sizeof(basic), &needed) != 0 ||
            needed != sizeof(basic) || basic.GrantedAccess == 0) break;
        unsigned char oversizedBasic[256]{};
        if (static_cast<ULONG>(query(event, ObjectBasicInformation, oversizedBasic,
            sizeof(oversizedBasic), &needed)) != 0xC0000004UL || needed != sizeof(basic)) break;
        std::vector<unsigned char> bytes(65536);
        bool valid = true;
        for (int infoClass : {1, 2}) {
            if (query(event, static_cast<OBJECT_INFORMATION_CLASS>(infoClass), bytes.data(),
                static_cast<ULONG>(bytes.size()), &needed) != 0) { valid = false; break; }
            auto text = reinterpret_cast<UNICODE_STRING*>(bytes.data());
            auto begin = reinterpret_cast<std::uintptr_t>(bytes.data());
            auto address = reinterpret_cast<std::uintptr_t>(text->Buffer);
            if (needed > bytes.size() || text->Length == 0 || (text->Length & 1) ||
                address < begin || text->Length > needed || address - begin > needed - text->Length) {
                valid = false; break;
            }
        }
        if (!valid) break;
        result = 0;
    } while (false);
    DWORD error = GetLastError();
    if (attributes) DeleteProcThreadAttributeList(attributes);
    if (event) CloseHandle(event);
    if (job) CloseHandle(job);
    if (input) CloseHandle(input);
    if (output) CloseHandle(output);
    if (result == 0) std::puts("PASS: SDK handle/wire/startup/job ABI, exact basic query size, inheritance, job limits and event fields");
    else std::printf("FAIL: native handle probe, Win32 error=%lu\n", error);
    return result;
}
