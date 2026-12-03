// language: C++17, file: antidbg.h, target: Windows 10/11, MSVC
// Anti-debug, anti-VM, anti-sandbox detection suite — public API
#pragma once
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <vector>
#include <string>

namespace AntiDbg {

struct DetectionResult {
    bool debuggerDetected;
    bool vmDetected;
    bool sandboxDetected;
    std::vector<std::string> triggered;  // names of checks that fired
};

// Run all checks
DetectionResult RunAllChecks();

// Individual categories
bool IsDebugged();
bool IsVM();
bool IsSandbox();

// Active countermeasure — hides calling thread from any attached debugger
void HideThreadFromDebugger();

// Timing helpers (exposed for custom use)
uint64_t RDTSC();
uint64_t TimedCPUID();  // delta cycles for one CPUID instruction

} // namespace AntiDbg
