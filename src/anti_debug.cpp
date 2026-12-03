// language: C++17, file: anti_debug.cpp, target: Windows 10/11 x64, MSVC
// Debugger detection — 11 methods covering user/kernel debuggers

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winternl.h>
#include <vector>
#include <string>
#include "anti_debug.h"

// NtQueryInformationProcess prototype
typedef NTSTATUS (NTAPI* PFN_NtQIP)(HANDLE, PROCESSINFOCLASS, PVOID, ULONG, PULONG);

static PFN_NtQIP NtQIP()
{
    static PFN_NtQIP fn = (PFN_NtQIP)GetProcAddress(
        GetModuleHandleW(L"ntdll.dll"), "NtQueryInformationProcess");
    return fn;
}

// NtSetInformationThread
typedef NTSTATUS (NTAPI* PFN_NtSIT)(HANDLE, ULONG, PVOID, ULONG);
static const ULONG ThreadHideFromDebugger = 17;

namespace AntiDebug {

bool CheckIsDebuggerPresent()
{
    return IsDebuggerPresent() != FALSE;
}

bool CheckPEBBeingDebugged()
{
    // PEB is at GS:[0x60] on x64; BeingDebugged is at offset +2
    uint8_t beingDebugged = 0;
#ifdef _WIN64
    __try {
        beingDebugged = *(uint8_t*)(__readgsqword(0x60) + 2);
    } __except(EXCEPTION_EXECUTE_HANDLER) {}
#else
    __try {
        beingDebugged = *(uint8_t*)(__readfsdword(0x30) + 2);
    } __except(EXCEPTION_EXECUTE_HANDLER) {}
#endif
    return beingDebugged != 0;
}

bool CheckNtQueryDebugPort()
{
    auto fn = NtQIP();
    if (!fn) return false;
    HANDLE port = nullptr;
    // ProcessDebugPort = 7
    NTSTATUS s = fn(GetCurrentProcess(), (PROCESSINFOCLASS)7, &port, sizeof(port), nullptr);
    return NT_SUCCESS(s) && port != nullptr;
}

bool CheckNtQueryProcessFlags()
{
    auto fn = NtQIP();
    if (!fn) return false;
    ULONG flags = 0;
    // ProcessDebugFlags = 31 — returns 0 when debugger attached, 1 when not
    NTSTATUS s = fn(GetCurrentProcess(), (PROCESSINFOCLASS)31, &flags, sizeof(flags), nullptr);
    return NT_SUCCESS(s) && flags == 0;
}

bool CheckNtQueryDebugObject()
{
    auto fn = NtQIP();
    if (!fn) return false;
    HANDLE hDbgObj = nullptr;
    // ProcessDebugObjectHandle = 30
    NTSTATUS s = fn(GetCurrentProcess(), (PROCESSINFOCLASS)30, &hDbgObj, sizeof(hDbgObj), nullptr);
    if (NT_SUCCESS(s) && hDbgObj) {
        CloseHandle(hDbgObj);
        return true;
    }
    return false;
}

bool CheckHeapFlags()
{
    __try {
#ifdef _WIN64
        uint8_t* peb  = (uint8_t*)__readgsqword(0x60);
        uint8_t* heap = *(uint8_t**)(peb + 0x30);  // ProcessHeap
        // Flags at +0x70, ForceFlags at +0x74 (Windows 10 x64)
        DWORD flags      = *(DWORD*)(heap + 0x70);
        DWORD forceFlags = *(DWORD*)(heap + 0x74);
#else
        uint8_t* peb  = (uint8_t*)__readfsdword(0x30);
        uint8_t* heap = *(uint8_t**)(peb + 0x18);
        DWORD flags      = *(DWORD*)(heap + 0x40);
        DWORD forceFlags = *(DWORD*)(heap + 0x44);
#endif
        // Normal: flags=2 (HEAP_GROWABLE), forceFlags=0
        // Debugged: flags has 0x40|0x10 set, forceFlags != 0
        return (flags & ~2) != 0 || forceFlags != 0;
    } __except(EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

bool CheckRemoteDebugger()
{
    BOOL present = FALSE;
    CheckRemoteDebuggerPresent(GetCurrentProcess(), &present);
    return present != FALSE;
}

bool CheckHardwareBreakpoints()
{
    CONTEXT ctx = { 0 };
    ctx.ContextFlags = CONTEXT_DEBUG_REGISTERS;
    if (!GetThreadContext(GetCurrentThread(), &ctx)) return false;
    return ctx.Dr0 || ctx.Dr1 || ctx.Dr2 || ctx.Dr3;
}

bool CheckSoftwareBreakpoints(const uint8_t* start, size_t size)
{
    // Scan for INT3 (0xCC) in our own code — a debugger may have planted one
    for (size_t i = 0; i < size; i++) {
        if (start[i] == 0xCC) return true;
    }
    return false;
}

bool CheckOutputDebugString()
{
    // Under a debugger, OutputDebugStringA clears GetLastError().
    // Without debugger, GetLastError() stays non-zero.
    SetLastError(0xDEADBEEF);
    OutputDebugStringA("anti-debug probe");
    return GetLastError() == 0;
}

bool CheckCloseHandleException()
{
    // CloseHandle with an invalid handle raises STATUS_INVALID_HANDLE (0xC0000008)
    // as a first-chance exception, BUT only when a debugger is present.
    // Without a debugger, it returns FALSE with ERROR_INVALID_HANDLE, no exception.
    bool dbg = false;
    __try {
        CloseHandle((HANDLE)0xDEADC0DEDEADC0DEULL);
    } __except(EXCEPTION_EXECUTE_HANDLER) {
        dbg = true;
    }
    return dbg;
}

void HideFromDebugger()
{
    static auto NtSetInformationThread =
        (PFN_NtSIT)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtSetInformationThread");
    if (NtSetInformationThread) {
        NtSetInformationThread(GetCurrentThread(), ThreadHideFromDebugger, nullptr, 0);
    }
}

std::vector<std::string> RunAll()
{
    std::vector<std::string> triggered;

    if (CheckIsDebuggerPresent())       triggered.push_back("IsDebuggerPresent");
    if (CheckPEBBeingDebugged())        triggered.push_back("PEB.BeingDebugged");
    if (CheckNtQueryDebugPort())        triggered.push_back("NtQuery.DebugPort");
    if (CheckNtQueryProcessFlags())     triggered.push_back("NtQuery.ProcessFlags");
    if (CheckNtQueryDebugObject())      triggered.push_back("NtQuery.DebugObject");
    if (CheckHeapFlags())               triggered.push_back("HeapFlags");
    if (CheckRemoteDebugger())          triggered.push_back("RemoteDebugger");
    if (CheckHardwareBreakpoints())     triggered.push_back("HardwareBreakpoints");
    if (CheckOutputDebugString())       triggered.push_back("OutputDebugString");
    if (CheckCloseHandleException())    triggered.push_back("CloseHandleException");

    return triggered;
}

} // namespace AntiDebug
