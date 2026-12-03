// language: C++17, file: main.cpp, target: Windows 10/11, MSVC
// Anti-debug suite demo — runs every check and prints results

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <iostream>
#include <vector>
#include <string>
#include "../include/antidbg.h"
#include "anti_debug.h"
#include "anti_vm.h"
#include "anti_sandbox.h"

static void EnableAnsi()
{
    HANDLE h = GetStdHandle(STD_OUTPUT_HANDLE);
    DWORD m; GetConsoleMode(h, &m);
    SetConsoleMode(h, m | ENABLE_VIRTUAL_TERMINAL_PROCESSING);
}

static void PrintSection(const char* title)
{
    printf("\n\033[96m── %s ─────────────────────────────\033[0m\n", title);
}

static void PrintCheck(const char* name, bool triggered)
{
    if (triggered)
        printf("  \033[91m[TRIGGERED]\033[0m %s\n", name);
    else
        printf("  \033[92m[  clean  ]\033[0m %s\n", name);
}

static void PrintList(const std::vector<std::string>& triggered, const std::vector<std::string>& all)
{
    for (auto& name : all) {
        bool hit = std::find(triggered.begin(), triggered.end(), name) != triggered.end();
        PrintCheck(name.c_str(), hit);
    }
}

int main()
{
    EnableAnsi();

    printf("\033[96m"
           "  ___        _   _ ____       _\n"
           " / _ \\ _ __ | |_(_) __ ) _ __(_) ___ __ _ ___\n"
           "| | | | '_ \\| __| |  _ \\| '__| |/ _ / _` / __|\n"
           "| |_| | | | | |_| | |_) | |  | |  __| (_| \\__ \\\n"
           " \\___/|_| |_|\\__|_|____/|_|  |_|\\___|\\__,_|___/\n"
           "\033[0m\n"
           "Anti-Debug / Anti-VM / Anti-Sandbox Detection Suite\n\n");

    // ── Debugger ──────────────────────────────────────────────────────────────
    PrintSection("Debugger Detection");
    static const std::vector<std::string> dbgChecks = {
        "IsDebuggerPresent", "PEB.BeingDebugged", "NtQuery.DebugPort",
        "NtQuery.ProcessFlags", "NtQuery.DebugObject", "HeapFlags",
        "RemoteDebugger", "HardwareBreakpoints", "OutputDebugString",
        "CloseHandleException"
    };
    auto dbgTriggered = AntiDebug::RunAll();
    PrintList(dbgTriggered, dbgChecks);

    // ── VM ────────────────────────────────────────────────────────────────────
    PrintSection("VM / Hypervisor Detection");
    static const std::vector<std::string> vmChecks = {
        "CPUID.HypervisorBit", "CPUID.HypervisorVendor",
        "Registry.VMware", "Registry.VirtualBox", "Registry.HyperV",
        "Processes.VMware", "Processes.VirtualBox",
        "Files.VMware", "Files.VirtualBox",
        "MAC.VMVendor", "Timing.RDTSC", "Resolution.Suspicious"
    };
    auto vmTriggered = AntiVM::RunAll();
    // Print with actual triggered names (vendor may be embedded in name)
    for (auto& check : vmChecks) {
        bool hit = false;
        for (auto& t : vmTriggered) {
            if (t.find(check.substr(0, 10)) != std::string::npos) { hit = true; break; }
        }
        PrintCheck(check.c_str(), hit);
    }
    if (!vmTriggered.empty()) {
        printf("\n  Triggered details:\n");
        for (auto& t : vmTriggered) printf("    %s\n", t.c_str());
    }

    // ── Sandbox ───────────────────────────────────────────────────────────────
    PrintSection("Sandbox Detection");
    static const std::vector<std::string> sbChecks = {
        "Sandbox.NoMouseMovement", "Sandbox.LowUptime",
        "Sandbox.FewPrograms", "Sandbox.FewRecentFiles",
        "Sandbox.SleepAccelerated", "Sandbox.SuspiciousUsername",
        "Sandbox.SuspiciousHostname", "Sandbox.SingleCore",
        "Sandbox.LowRAM", "Sandbox.SmallDisk", "Sandbox.FewModules"
    };
    auto sbTriggered = AntiSandbox::RunAll();
    PrintList(sbTriggered, sbChecks);

    // ── Summary ───────────────────────────────────────────────────────────────
    PrintSection("Summary");
    int total = (int)(dbgTriggered.size() + vmTriggered.size() + sbTriggered.size());
    if (total == 0) {
        printf("  \033[92m[+] No detections — environment appears clean\033[0m\n");
    } else {
        printf("  \033[91m[!] %d detection(s) triggered\033[0m\n", total);
        printf("      Debugger: %d  |  VM: %d  |  Sandbox: %d\n",
               (int)dbgTriggered.size(), (int)vmTriggered.size(), (int)sbTriggered.size());
    }

    printf("\n");
    return total > 0 ? 1 : 0;
}
