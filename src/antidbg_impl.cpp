// antidbg_impl.cpp
// Implements the public AntiDbg API declared in include/antidbg.h
#include "../include/antidbg.h"
#include "anti_debug.h"
#include "anti_vm.h"
#include "anti_sandbox.h"
#include "timing.h"
#include "tls_callbacks.h"

namespace AntiDbg {

DetectionResult RunAllChecks() {
    DetectionResult result{};

    result.debuggerDetected = Debug::RunAllDebuggerChecks(result.triggeredChecks);

    std::vector<std::string> vmChecks;
    result.vmDetected = VM::RunAllVMChecks(vmChecks);
    result.triggeredChecks.insert(result.triggeredChecks.end(),
                                   vmChecks.begin(), vmChecks.end());

    std::vector<std::string> sbChecks;
    result.sandboxDetected = Sandbox::RunAllSandboxChecks(sbChecks);
    result.triggeredChecks.insert(result.triggeredChecks.end(),
                                   sbChecks.begin(), sbChecks.end());

    std::vector<std::string> tmChecks;
    bool timingHit = Timing::RunAllTimingChecks(tmChecks);
    result.triggeredChecks.insert(result.triggeredChecks.end(),
                                   tmChecks.begin(), tmChecks.end());
    result.debuggerDetected = result.debuggerDetected || timingHit;

    if (TLS::EarlyCheckTriggered()) {
        result.debuggerDetected = true;
        result.triggeredChecks.emplace_back("TLS/EarlyDetection");
    }

    return result;
}

bool IsDebugged() {
    std::vector<std::string> dummy;
    bool dbg = Debug::RunAllDebuggerChecks(dummy);
    std::vector<std::string> tmDummy;
    dbg = dbg || Timing::RunAllTimingChecks(tmDummy);
    dbg = dbg || TLS::EarlyCheckTriggered();
    return dbg;
}

bool IsVM() {
    std::vector<std::string> dummy;
    return VM::RunAllVMChecks(dummy);
}

bool IsSandbox() {
    std::vector<std::string> dummy;
    return Sandbox::RunAllSandboxChecks(dummy);
}

void HideFromDebugger() {
    Debug::HideThreadFromDebugger();
}

void EnableTLSProtection() {
    // TLS callbacks are registered at link time and already fired before
    // main().  This function is a no-op at runtime; it exists so callers can
    // document their intent and to serve as a future extension point.
}

} // namespace AntiDbg
