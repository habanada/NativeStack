# NativeStack

Two Delphi libraries for Windows process inspection and event tracing, written against the native Windows APIs (NTAPI, ETW, TDH) without third-party components.

| Library | Purpose |
|---|---|
| **NativeTrace** | ETW sessions, event delivery with bounded queues, TDH decoding, decoders for selected kernel and system provider events, DNS events, a recording format with offline replay |
| **NativeProcesses** | Process and thread snapshots, memory regions, handles, jobs, tokens, mitigations, network connections, loaded modules, Authenticode checks, stack capture, and a monitoring layer that keeps process state and metrics |

`NativeTrace` does not depend on `NativeProcesses`. `NativeProcesses` has no ETW dependency in its core; the units named `NativeProcesses.Monitoring.Etw*`, `TraceHealth` and `Pipeline` are the optional adapters that connect the two libraries.

## What is in it

* **Process identity** is always `(PID, CreateTime)`, so a reused PID is never mistaken for the old process.
* **Snapshots** through swappable NTAPI providers: processes and threads (one call, with CPU, memory and I/O fields), memory regions, PSS snapshots, loaded modules, TCP and UDP connections, handles, job limits, process details (image path, command line, architecture, protection), token and mitigation policies. Every field reports `Available`, `Unsupported`, `AccessDenied` or `Failed` with the original NTSTATUS or Win32 code. A failed query never returns a partial result that looks complete.
* **Handle details** can run in an isolated helper process (`HandleQueryWorker.exe`), so a blocking name query does not hang the caller.
* **Authenticode**: `TNativeSignatureInspector` separates "not signed" from "invalid", "revoked", "expired" and "untrusted", checks embedded and catalog signatures, and uses cached revocation information unless online checking is requested.
* **ETW**: sessions with statistics for lost events and buffers, a consumer with a bounded queue and an optional header filter, a schema cache, and decoders for process, thread, image, file, registry, TCP/UDP, DNS, hard fault, sampled profile and virtual memory events.
* **Monitoring layer**: process registry with generations, metrics, I/O aggregation, observation history, subscriptions, a pipeline that fans events out to sinks, and health counters for every place where data can be lost.
* **Recording**: a versioned binary format with checksums that stores observations and raw events, and a replay API that validates the whole file before it delivers anything. Replay never queries a live process, resolver or network.
* **Optional sources**: a WMI process source for supplementary metadata, and DNS correlation with outbound connections inside a time window.

## Requirements

* Windows, **Win64**. Win32 is not supported by the detailed snapshot APIs.
* Delphi 12 or later.
* Some samples start ETW sessions and need administrator rights or the matching ETW permissions. The libraries enable no privilege on their own.

## Build

Open `NativeStack.groupproj` in Delphi and select Win64. The group holds 24 sample programs and 44 test programs, each with its own `.dproj`; the executables go to `bin\64`.

From a command prompt with `dcc64` in the PATH:

```
powershell -File build.ps1                          # builds samples and tests
powershell -File build.ps1 -RunTests                # builds, then runs the test programs
powershell -File build.ps1 -RunTests -RunIntegration
```

The units are in `NativeProcesses\src` and `NativeTrace\src`; add both to the unit search path of your project.

## Tests

The test programs in `tests\` are console programs; each ends with exit code 0 when all its checks pass. `Test-NativeStackAcceptance.ps1` runs them in suites (`-Suite Handles`, `Jobs`, `Dns`, `Recording`, `Signatures`, `Performance`, `Compatibility` and others); with `-IncludeLive` it also starts controlled helper processes and ETW sessions. `Run-NativeStackTests.ps1` runs every test program and writes a report. Reports go to `test-output\`, which is not tracked. The `qa\` folder holds the ABI probes and fixtures the scripts use.

## Samples

| Program | Shows |
|---|---|
| `ProcessList`, `ProcessInspect [PID]` | process list; details of one process |
| `ModuleInspect [PID]`, `MemoryInspect`, `PssInspect [PID]` | loaded modules, memory regions, PSS snapshot |
| `HandleInspect [PID] [--names]`, `HandleQueryWorker` | handles with optional names; the isolated query helper |
| `JobInspect [PID]`, `SecurityInspect`, `NetworkInspect [PID]` | job limits; token and mitigation policies; TCP and UDP connections |
| `SignatureInspect <file> [--online]` | Authenticode and catalog verdict |
| `StackInspect` | stack of the current thread with symbol names |
| `MonitoringDemo` | three snapshots with CPU usage, no ETW needed |
| `LiveMonitoring`, `LiveProcessTrace`, `ProcessReconcile`, `ActivitySubscriptions` | ETW process events, snapshot reconciliation, loss counters, subscriptions |
| `TraceSession`, `SelfTrace` | start an ETW session; trace the sample's own events |
| `ResourceTrace`, `PerformanceTrace`, `DnsTrace` | file, registry and network events; hard faults, profile samples, virtual memory; DNS queries |
| `RecordReplay <file>`, `WmiInspect` | replay a recording; WMI process metadata |

## Limits worth knowing

* `SystemProcessInformation` is an internal Windows structure that depends on the version; the detailed snapshot API checks the 64-bit layout and rejects anything else.
* CPU percentages are normalised over the logical processors and need not add up to 100 percent.
* NTAPI cumulative counters and ETW interval counters are separate sources. Do not add them. A snapshot repairs state it can rebuild, not events that were lost.
* The header PID of classic disk and TCP events can be wrong. The adapters use an explicit PID from the payload unless `AAcceptHeaderProcessId` is set.
* Associations made from thread or PID information are provisional: IDs get reused.
* An observer runs on the thread that calls it. Do not run long analysis inside an ETW delivery thread.
* A recording is not an ETL file and not a full reconstruction of what the system did. CRC32 detects accidental damage, it is no signature.
* Windows decides what a process may see. Protected processes and missing rights show up as `AccessDenied`, not as empty data.

## Status

Alpha. The programming interface can still change before 1.0.

## Acknowledgements

The layouts of many native structures and the behaviour of the NTAPI functions were looked up in [NTAPI Undocumented Functions](http://undocumented.ntinternals.net/) by Tomasz Nowak (copyright 2000 and later, web release with source notes by Antoni Sawicki). The site is a free reference for the Windows NT native API, and this project owes it a lot. No text or code of the site is part of this repository.

The [NtUtils library](https://github.com/diversenok/NtUtilsLibrary) by diversenok (MIT License, copyright 2019-2024) was read as a reference for how native functions are called from Delphi and how their results are interpreted. No code of it is part of this repository.

## Licence

MIT, see `LICENSE`. The libraries use Windows APIs only and contain no third-party code.

NativeStack is an independent project. It is not affiliated with or endorsed by Microsoft. Windows is a trademark of Microsoft Corporation.
