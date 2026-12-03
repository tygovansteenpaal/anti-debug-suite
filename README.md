# Anti-Debug Suite — Windows

Comprehensive anti-analysis library for Windows 10/11. 33 checks across debugger detection, VM detection, and sandbox detection. Ships as a static library you link into your project.

## Checks

### Debugger (10 methods)

| Check | What it catches |
|---|---|
| `IsDebuggerPresent` | Any attached debugger |
| `PEB.BeingDebugged` | Manual PEB read — bypasses API hooks |
| `NtQuery.DebugPort` | Kernel-level debugger port |
| `NtQuery.ProcessFlags` | Debug flags in EPROCESS |
| `NtQuery.DebugObject` | Debug object handle |
| `HeapFlags` | PEB heap anomalies (0x40/0x50 flags) |
| `RemoteDebugger` | Remote debugging session |
| `HardwareBreakpoints` | Dr0–Dr3 set via GetThreadContext |
| `OutputDebugString` | GetLastError trick |
| `CloseHandleException` | Invalid handle exception under debugger |

### VM / Hypervisor (12 methods)

| Check | Catches |
|---|---|
| `CPUID.HypervisorBit` | Any hypervisor |
| `CPUID.HypervisorVendor` | VMware, VBox, Hyper-V, KVM, Xen, Parallels |
| Registry keys | VMware Tools, VBox Guest Additions, Hyper-V |
| Running processes | vmtoolsd, VBoxService, etc. |
| Driver files | vmhgfs.sys, VBoxGuest.sys, etc. |
| MAC OUI | 00:0C:29 (VMware), 08:00:27 (VBox), 00:15:5D (Hyper-V), etc. |
| RDTSC timing | High overhead under hypervisor |
| Screen resolution | 800x600, 1024x768 common in sandboxes |

### Sandbox (11 methods)

| Check | Catches |
|---|---|
| Mouse movement | No cursor activity |
| System uptime | <10 min (freshly spun sandbox) |
| Installed programs | <5 programs |
| Recent files | <3 recent files |
| Sleep acceleration | Cuckoo, Any.run time-warp |
| Username/hostname | SANDBOX, MALWARE, CUCKOO, ANYRUN |
| CPU cores | <2 cores |
| RAM | <2 GB |
| Disk | <60 GB |
| Loaded modules | <15 DLLs |

## Build

```bat
cmake -B build -A x64
cmake --build build --config Release
```

## Integration

```cpp
#include <antidbg.h>

// At startup
auto result = AntiDbg::RunAllChecks();
if (result.debuggerDetected || result.vmDetected || result.sandboxDetected) {
    // exit, sleep forever, or behave differently
    ExitProcess(0);
}

// Active countermeasure — hide calling thread from debugger
AntiDbg::HideThreadFromDebugger();
```

## Demo

```bat
build\Release\antidbg_demo.exe
```

Prints all 33 checks with TRIGGERED / clean status.
