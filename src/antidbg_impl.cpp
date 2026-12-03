// language: C++17, file: antidbg_impl.cpp, target: Windows 10/11, MSVC
// Implements the public AntiDbg:: namespace wrapping all three detection modules

#include "../include/antidbg.h"
#include "anti_debug.h"
#include "anti_vm.h"
#include "anti_sandbox.h"
#include <intrin.h>

namespace AntiDbg {

DetectionResult RunAllChecks()
{
    DetectionResult result = { false, false, false, {} };

    auto dbg = AntiDebug::RunAll();
    auto vm  = AntiVM::RunAll();
    auto sb  = AntiSandbox::RunAll();

    result.debuggerDetected = !dbg.empty();
    result.vmDetected       = !vm.empty();
    result.sandboxDetected  = !sb.empty();

    for (auto& s : dbg) result.triggered.push_back(s);
    for (auto& s : vm)  result.triggered.push_back(s);
    for (auto& s : sb)  result.triggered.push_back(s);

    return result;
}

bool IsDebugged()  { return !AntiDebug::RunAll().empty(); }
bool IsVM()        { return !AntiVM::RunAll().empty(); }
bool IsSandbox()   { return !AntiSandbox::RunAll().empty(); }

void HideThreadFromDebugger() { AntiDebug::HideFromDebugger(); }

uint64_t RDTSC() { return __rdtsc(); }

uint64_t TimedCPUID()
{
    int r[4];
    uint64_t t1 = __rdtsc();
    __cpuid(r, 0);
    uint64_t t2 = __rdtsc();
    return t2 - t1;
}

} // namespace AntiDbg
