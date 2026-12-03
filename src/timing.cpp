// timing.cpp
// Timing-based debugger / analysis detection — x64, MSVC C++17
#include "timing.h"

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <Windows.h>
#include <intrin.h>

namespace AntiDbg::Timing {

// Execute a known-cost operation twice and compare RDTSC deltas.
// Under a debugger a single-step or breakpoint inflates the measurement.
bool CheckRDTSCDelta() {
    constexpr UINT64 kThreshold = 500; // cycles; tune per CPU

    // First measurement: two RDTSC reads with a serialising CPUID between them
    int cpuInfo[4];
    UINT64 t0 = __rdtsc();
    __cpuid(cpuInfo, 0);
    UINT64 t1 = __rdtsc();
    UINT64 baseline = t1 - t0;

    // Second measurement; under a debugger an INT3 or trace flag adds overhead
    UINT64 t2 = __rdtsc();
    __cpuid(cpuInfo, 0);
    UINT64 t3 = __rdtsc();
    UINT64 second = t3 - t2;

    // If either measurement is suspiciously large there is overhead present
    return (baseline > kThreshold) || (second > kThreshold);
}

// Compare GetTickCount64 to itself after a very tight busy-wait loop.
// A suspended-process style debugger or a time-accelerated sandbox will
// cause GetTickCount64 to advance unexpectedly fast or not at all.
bool CheckTickCountDrift() {
    constexpr ULONG kBusyMs = 100;
    constexpr ULONG kToleranceMs = 50; // allow +/-50 ms jitter

    ULONGLONG t0 = GetTickCount64();

    // Busy-wait for ~kBusyMs ms using QPC so we don't depend on sleep
    LARGE_INTEGER freq, start, now;
    QueryPerformanceFrequency(&freq);
    QueryPerformanceCounter(&start);
    LONGLONG ticks = (freq.QuadPart * kBusyMs) / 1000LL;
    do {
        QueryPerformanceCounter(&now);
    } while ((now.QuadPart - start.QuadPart) < ticks);

    ULONGLONG t1 = GetTickCount64();
    ULONGLONG elapsed = t1 - t0;

    // Expected ~kBusyMs; outside tolerance means clock manipulation
    return elapsed < (kBusyMs - kToleranceMs) ||
           elapsed > (kBusyMs + kToleranceMs * 5);
}

// QueryPerformanceCounter has very low overhead on physical hardware.
// Under a hypervisor the VMEXIT cost is measurable.
bool CheckQPCOverhead() {
    constexpr int kIterations = 100;
    constexpr LONGLONG kThresholdNs = 2000; // 2 µs per QPC call is suspicious

    LARGE_INTEGER freq, t0, t1;
    QueryPerformanceFrequency(&freq);

    QueryPerformanceCounter(&t0);
    for (int i = 0; i < kIterations; ++i) {
        LARGE_INTEGER tmp;
        QueryPerformanceCounter(&tmp);
        (void)tmp;
    }
    QueryPerformanceCounter(&t1);

    LONGLONG deltaTicks = t1.QuadPart - t0.QuadPart;
    // Convert to nanoseconds: (ticks / freq) * 1e9
    LONGLONG deltaNs = (deltaTicks * 1000000000LL) / freq.QuadPart;
    LONGLONG perCallNs = deltaNs / kIterations;

    return perCallNs > kThresholdNs;
}

// Set a custom unhandled exception filter and measure the time it takes
// to invoke.  Under WinDbg / x64dbg the first-chance exception intercept
// adds visible latency.
static LONG CALLBACK TimingExceptionFilter(EXCEPTION_POINTERS* /*ep*/) {
    return EXCEPTION_CONTINUE_EXECUTION;
}

bool CheckExceptionHandlerTiming() {
    constexpr UINT64 kThresholdCycles = 200000; // ~0.1 ms @ 2 GHz

    auto* prev = SetUnhandledExceptionFilter(TimingExceptionFilter);

    volatile int* null_ptr = nullptr;
    UINT64 t0 = __rdtsc();

    __try {
        // Trigger an access-violation exception
        (void)*null_ptr;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
    }

    UINT64 t1 = __rdtsc();

    SetUnhandledExceptionFilter(prev);

    return (t1 - t0) > kThresholdCycles;
}

bool RunAllTimingChecks(std::vector<std::string>& triggered) {
    bool any = false;

    auto check = [&](bool result, const char* name) {
        if (result) {
            triggered.emplace_back(name);
            any = true;
        }
    };

    check(CheckRDTSCDelta(),             "RDTSC/Delta");
    check(CheckTickCountDrift(),         "TickCount/Drift");
    check(CheckQPCOverhead(),            "QPC/Overhead");
    check(CheckExceptionHandlerTiming(), "ExceptionHandler/Timing");

    return any;
}

} // namespace AntiDbg::Timing
