// protected_app.cpp
// Example application that integrates the anti-debug suite.
// Compile as a separate executable that links against antidbg_impl.cpp.

#include "../include/antidbg.h"
#include "../src/tls_callbacks.h"

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <Windows.h>
#include <cstdio>
#include <cstdlib>

// --- Integration pattern --------------------------------------------------
//
// Step 1: Check at startup (after TLS callbacks have already run).
// Step 2: Optionally hide the thread from debuggers.
// Step 3: Scatter additional spot-checks through sensitive code paths.
//
// The example below terminates when analysis is detected; production code
// might instead corrupt internal state, return dummy results, or silently
// phone home before exiting.
// --------------------------------------------------------------------------

static void OnAnalysisDetected(const AntiDbg::DetectionResult& r) {
    // In a real application you would NOT print a message; that tips off the
    // analyst.  Terminate silently, or take a subtle anti-tampering action.
    // We print here only for demonstration purposes.
    printf("[!] Analysis environment detected.\n");
    for (const auto& s : r.triggeredChecks)
        printf("    - %s\n", s.c_str());
    // TerminateProcess gives a clean, immediate exit with no C++ unwinding
    // that might be interceptable in a debugger.
    TerminateProcess(GetCurrentProcess(), 1);
}

static void SensitiveOperation() {
    // Mid-execution spot check: re-run the cheap IsDebugged() poll.
    if (AntiDbg::IsDebugged()) {
        TerminateProcess(GetCurrentProcess(), 1);
    }
    printf("[*] Sensitive operation executed successfully.\n");
}

int main() {
    // --- Active countermeasure: hide this thread immediately ---------------
    AntiDbg::HideFromDebugger();

    // --- Startup check ------------------------------------------------------
    AntiDbg::DetectionResult result = AntiDbg::RunAllChecks();

    if (result.debuggerDetected || result.vmDetected || result.sandboxDetected) {
        OnAnalysisDetected(result);
        // OnAnalysisDetected calls TerminateProcess, so this is unreachable
        // on a hostile host.
    }

    printf("[*] Environment looks clean.\n");
    printf("[*] Debugger: %s  VM: %s  Sandbox: %s\n",
           result.debuggerDetected ? "YES" : "no",
           result.vmDetected       ? "YES" : "no",
           result.sandboxDetected  ? "YES" : "no");

    // --- Protected section ---------------------------------------------------
    SensitiveOperation();

    // --- Periodic checks could be scheduled on a timer thread ---------------
    // For demonstration just do one more inline check.
    if (AntiDbg::IsDebugged() || AntiDbg::IsVM() || AntiDbg::IsSandbox()) {
        TerminateProcess(GetCurrentProcess(), 1);
    }

    printf("[*] Application finished normally.\n");
    return 0;
}
