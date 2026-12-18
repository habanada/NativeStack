// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
#include <windows.h>
#include <cstddef>
#include <cstdio>

static_assert(sizeof(void*) == 8 && sizeof(BOOL) == 4);
static_assert(JOB_OBJECT_QUERY == 4);
static_assert(sizeof(JOBOBJECT_BASIC_LIMIT_INFORMATION) == 64);
static_assert(sizeof(JOBOBJECT_EXTENDED_LIMIT_INFORMATION) == 144);
static_assert(sizeof(JOBOBJECT_CPU_RATE_CONTROL_INFORMATION) == 8);
static_assert(offsetof(JOBOBJECT_EXTENDED_LIMIT_INFORMATION, ProcessMemoryLimit) == 112);
static_assert(offsetof(JOBOBJECT_BASIC_LIMIT_INFORMATION, ActiveProcessLimit) == 40);
static_assert(offsetof(JOBOBJECT_CPU_RATE_CONTROL_INFORMATION, CpuRate) == 4);
static_assert(JobObjectExtendedLimitInformation == 9 && JobObjectCpuRateControlInformation == 15);
static_assert(JOB_OBJECT_LIMIT_WORKINGSET == 1 && JOB_OBJECT_LIMIT_PROCESS_TIME == 2);
static_assert(JOB_OBJECT_LIMIT_JOB_TIME == 4 && JOB_OBJECT_LIMIT_ACTIVE_PROCESS == 8);
static_assert(JOB_OBJECT_LIMIT_PROCESS_MEMORY == 0x100 && JOB_OBJECT_LIMIT_JOB_MEMORY == 0x200);

int main() {
    HANDLE job = CreateJobObjectW(nullptr, nullptr);
    if (!job) return 1;
    int result = 1;
    do {
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION set{};
        set.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_ACTIVE_PROCESS |
            JOB_OBJECT_LIMIT_PROCESS_MEMORY | JOB_OBJECT_LIMIT_JOB_MEMORY;
        set.BasicLimitInformation.ActiveProcessLimit = 3;
        set.ProcessMemoryLimit = SIZE_T(512) * 1024 * 1024;
        set.JobMemoryLimit = SIZE_T(1024) * 1024 * 1024;
        if (!SetInformationJobObject(job, JobObjectExtendedLimitInformation, &set, sizeof(set))) break;
        JOBOBJECT_CPU_RATE_CONTROL_INFORMATION cpuSet{};
        cpuSet.ControlFlags = JOB_OBJECT_CPU_RATE_CONTROL_ENABLE | JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP;
        cpuSet.CpuRate = 2500;
        if (!SetInformationJobObject(job, JobObjectCpuRateControlInformation, &cpuSet, sizeof(cpuSet))) break;
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION got{};
        JOBOBJECT_CPU_RATE_CONTROL_INFORMATION cpuGot{};
        DWORD extendedBytes = 0, cpuBytes = 0;
        if (!QueryInformationJobObject(job, JobObjectExtendedLimitInformation, &got, sizeof(got), &extendedBytes) ||
            !QueryInformationJobObject(job, JobObjectCpuRateControlInformation, &cpuGot, sizeof(cpuGot), &cpuBytes)) break;
        std::printf("extendedBytes=%lu cpuBytes=%lu activeLimit=%lu rate=%lu\n",
            extendedBytes, cpuBytes, got.BasicLimitInformation.ActiveProcessLimit, cpuGot.CpuRate);
        if (extendedBytes != sizeof(got) || cpuBytes != sizeof(cpuGot) ||
            got.ProcessMemoryLimit != set.ProcessMemoryLimit || got.JobMemoryLimit != set.JobMemoryLimit ||
            got.BasicLimitInformation.ActiveProcessLimit != 3 || cpuGot.CpuRate != 2500 || cpuGot.ControlFlags != 5) break;
        BOOL member = TRUE;
        if (!IsProcessInJob(GetCurrentProcess(), job, &member) || member) break;
        result = 0;
    } while (false);
    if (result != 0) std::printf("FAIL: job probe, error=%lu\n", GetLastError());
    CloseHandle(job);
    if (result == 0) std::puts("PASS: SDK job ABI, exact query lengths, limits and membership; only a private empty job was configured");
    return result;
}
