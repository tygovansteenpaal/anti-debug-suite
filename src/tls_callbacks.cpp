// tls_callbacks.cpp
// TLS callbacks run before main() / DllMain, before the debugger has had a
// chance to set breakpoints on user code.
//
// MSVC TLS callback registration:
//   1. Declare a PIMAGE_TLS_CALLBACK function.
//   2. Place a pointer to it in the .CRT$XLx section (between .CRT$XLA
//      and .CRT$XLZ, which are the sentinel entries the CRT initialises).
//   3. Force the linker to include the TLS directory via __tls_used.
//
// The callback receives DLL_PROCESS_ATTACH, DLL_THREAD_ATTACH, etc.
// We only act on DLL_PROCESS_ATTACH here.

#include "tls_callbacks.h"
#include "anti_debug.h"

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <Windows.h>
#include <intrin.h>
#include <atomic>

// Force the linker to emit a TLS directory (required for TLS callbacks to fire)
#pragma comment(linker, "/INCLUDE:_tls_used")

namespace {

// Shared flag: set to true by the TLS callback if any check fired.
std::atomic<bool> g_earlyDetection{false};

// The actual TLS callback.  Runs in the loader lock context, so keep it lean:
// only fast checks that do not allocate or call complex APIs.
void NTAPI TlsCallback(PVOID /*dllHandle*/, DWORD reason, PVOID /*reserved*/) {
    if (reason != DLL_PROCESS_ATTACH) return;

    // IsDebuggerPresent is safe to call under the loader lock.
    if (IsDebuggerPresent()) {
        g_earlyDetection.store(true, std::memory_order_relaxed);
        return;
    }

    // Manual PEB.BeingDebugged check (no external call, no allocation)
#if defined(_M_X64)
    struct PEB_MINIMAL { BYTE unused[2]; BYTE BeingDebugged; };
    auto* pPEB = reinterpret_cast<PEB_MINIMAL*>(__readgsqword(0x60));
    if (pPEB->BeingDebugged) {
        g_earlyDetection.store(true, std::memory_order_relaxed);
        return;
    }
#elif defined(_M_IX86)
    struct PEB_MINIMAL { BYTE unused[2]; BYTE BeingDebugged; };
    auto* pPEB = reinterpret_cast<PEB_MINIMAL*>(__readfsdword(0x30));
    if (pPEB->BeingDebugged) {
        g_earlyDetection.store(true, std::memory_order_relaxed);
        return;
    }
#endif

    // RDTSC timing: fast, no allocation
    int cpuInfo[4];
    UINT64 t0 = __rdtsc();
    __cpuid(cpuInfo, 0);
    UINT64 t1 = __rdtsc();
    if ((t1 - t0) > 2000) { // very loose threshold for early-stage check
        g_earlyDetection.store(true, std::memory_order_relaxed);
    }
}

// Place the callback pointer in .CRT$XLB so the CRT picks it up.
// The section name must sort between .CRT$XLA (zero entry) and .CRT$XLZ (zero
// entry) for the linker to include it in the TLS callback array.
#pragma data_seg(".CRT$XLB")
PIMAGE_TLS_CALLBACK g_tlsCallbackPtr = TlsCallback;
#pragma data_seg()
#pragma comment(linker, "/SECTION:.CRT$XLB,RD")

} // anonymous namespace

namespace AntiDbg::TLS {

bool EarlyCheckTriggered() {
    return g_earlyDetection.load(std::memory_order_relaxed);
}

} // namespace AntiDbg::TLS
