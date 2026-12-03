// language: C++17, file: anti_vm.cpp, target: Windows 10/11, MSVC
// VM and hypervisor detection — CPUID, registry, files, processes, timing

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <tlhelp32.h>
#include <intrin.h>
#include <iphlpapi.h>
#pragma comment(lib, "iphlpapi.lib")
#include <string>
#include <vector>
#include <algorithm>
#include "anti_vm.h"

namespace AntiVM {

// ── CPUID ────────────────────────────────────────────────────────────────────

bool CheckCPUIDHypervisorBit()
{
    int regs[4] = { 0 };
    __cpuid(regs, 1);
    // ECX bit 31 = hypervisor present
    return (regs[2] & (1 << 31)) != 0;
}

std::string GetHypervisorVendor()
{
    int regs[4] = { 0 };
    __cpuid(regs, 0x40000000);
    // Vendor string in EBX, ECX, EDX (12 chars)
    char vendor[13] = { 0 };
    memcpy(vendor,     &regs[1], 4);
    memcpy(vendor + 4, &regs[2], 4);
    memcpy(vendor + 8, &regs[3], 4);
    return std::string(vendor);
}

bool CheckCPUIDVendor()
{
    std::string v = GetHypervisorVendor();
    // Known hypervisor vendor strings
    static const char* vendors[] = {
        "VMwareVMware",   // VMware
        "VBoxVBoxVBox",   // VirtualBox
        "Microsoft Hv",  // Hyper-V
        "KVMKVMKVM",     // KVM
        "XenVMMXenVMM",  // Xen
        "prl hyperv  ",  // Parallels
        nullptr
    };
    for (int i = 0; vendors[i]; i++) {
        if (v == vendors[i]) return true;
    }
    return false;
}

// ── Registry ─────────────────────────────────────────────────────────────────

static bool RegistryKeyExists(const wchar_t* path)
{
    HKEY hKey;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, path, 0, KEY_READ, &hKey) == ERROR_SUCCESS) {
        RegCloseKey(hKey);
        return true;
    }
    return false;
}

bool CheckVMwareRegistry()
{
    return RegistryKeyExists(L"SOFTWARE\\VMware, Inc.\\VMware Tools") ||
           RegistryKeyExists(L"SOFTWARE\\VMware, Inc.") ||
           RegistryKeyExists(L"SYSTEM\\CurrentControlSet\\Services\\vmhgfs") ||
           RegistryKeyExists(L"SYSTEM\\CurrentControlSet\\Services\\vmmouse");
}

bool CheckVBoxRegistry()
{
    return RegistryKeyExists(L"SOFTWARE\\Oracle\\VirtualBox Guest Additions") ||
           RegistryKeyExists(L"SYSTEM\\CurrentControlSet\\Services\\VBoxGuest") ||
           RegistryKeyExists(L"SYSTEM\\CurrentControlSet\\Services\\VBoxMouse") ||
           RegistryKeyExists(L"SYSTEM\\CurrentControlSet\\Services\\VBoxService");
}

bool CheckHyperVRegistry()
{
    return RegistryKeyExists(L"SOFTWARE\\Microsoft\\Virtual Machine\\Guest\\Parameters") ||
           RegistryKeyExists(L"SYSTEM\\CurrentControlSet\\Services\\hvservice");
}

// ── Processes ─────────────────────────────────────────────────────────────────

static bool ProcessRunning(const wchar_t* name)
{
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return false;
    PROCESSENTRY32W pe = { sizeof(pe) };
    bool found = false;
    if (Process32FirstW(snap, &pe)) {
        do {
            if (_wcsicmp(pe.szExeFile, name) == 0) { found = true; break; }
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    return found;
}

bool CheckVMwareProcesses()
{
    static const wchar_t* procs[] = {
        L"vmtoolsd.exe", L"vmwaretray.exe", L"vmwareuser.exe",
        L"vmacthlp.exe", L"vmount2.exe", nullptr
    };
    for (int i = 0; procs[i]; i++) if (ProcessRunning(procs[i])) return true;
    return false;
}

bool CheckVBoxProcesses()
{
    static const wchar_t* procs[] = {
        L"VBoxService.exe", L"VBoxTray.exe", L"VBoxGuest.exe", nullptr
    };
    for (int i = 0; procs[i]; i++) if (ProcessRunning(procs[i])) return true;
    return false;
}

// ── Files ─────────────────────────────────────────────────────────────────────

static bool FileExists(const wchar_t* path)
{
    return GetFileAttributesW(path) != INVALID_FILE_ATTRIBUTES;
}

bool CheckVMwareFiles()
{
    static const wchar_t* files[] = {
        L"C:\\Windows\\System32\\drivers\\vmhgfs.sys",
        L"C:\\Windows\\System32\\drivers\\vmmouse.sys",
        L"C:\\Windows\\System32\\drivers\\vmrawdsk.sys",
        L"C:\\Windows\\System32\\drivers\\vmusbmouse.sys",
        L"C:\\Program Files\\VMware\\VMware Tools\\vmtoolsd.exe",
        nullptr
    };
    for (int i = 0; files[i]; i++) if (FileExists(files[i])) return true;
    return false;
}

bool CheckVBoxFiles()
{
    static const wchar_t* files[] = {
        L"C:\\Windows\\System32\\drivers\\VBoxGuest.sys",
        L"C:\\Windows\\System32\\drivers\\VBoxMouse.sys",
        L"C:\\Windows\\System32\\drivers\\VBoxSF.sys",
        L"C:\\Program Files\\Oracle\\VirtualBox Guest Additions\\VBoxService.exe",
        nullptr
    };
    for (int i = 0; files[i]; i++) if (FileExists(files[i])) return true;
    return false;
}

// ── MAC OUI ───────────────────────────────────────────────────────────────────

bool CheckVMMACAddress()
{
    // Get MAC addresses via GetAdaptersInfo
    static const struct { uint8_t oui[3]; const char* name; } vmOUIs[] = {
        { {0x00, 0x0C, 0x29}, "VMware" },
        { {0x00, 0x50, 0x56}, "VMware" },
        { {0x00, 0x05, 0x69}, "VMware" },
        { {0x08, 0x00, 0x27}, "VirtualBox" },
        { {0x00, 0x03, 0xFF}, "Hyper-V" },
        { {0x00, 0x15, 0x5D}, "Hyper-V" },
        { {0x00, 0x1C, 0x42}, "Parallels" },
    };

    // Use GetAdaptersInfo (IP Helper)
    ULONG bufLen = 0;
    GetAdaptersInfo(nullptr, &bufLen);
    std::vector<uint8_t> buf(bufLen);
    auto* adapter = reinterpret_cast<PIP_ADAPTER_INFO>(buf.data());
    if (GetAdaptersInfo(adapter, &bufLen) != ERROR_SUCCESS) return false;

    while (adapter) {
        if (adapter->AddressLength == 6) {
            for (auto& oui : vmOUIs) {
                if (adapter->Address[0] == oui.oui[0] &&
                    adapter->Address[1] == oui.oui[1] &&
                    adapter->Address[2] == oui.oui[2])
                    return true;
            }
        }
        adapter = adapter->Next;
    }
    return false;
}

// ── Timing ────────────────────────────────────────────────────────────────────

bool CheckRDTSCTiming()
{
    // On physical hardware, CPUID followed by RDTSC takes ~100-300 cycles.
    // VMs typically show >1000 cycles due to hypervisor overhead.
    for (int i = 0; i < 5; i++) {
        int r[4];
        uint64_t t1 = __rdtsc();
        __cpuid(r, 0);
        uint64_t t2 = __rdtsc();
        uint64_t delta = t2 - t1;
        if (delta < 1000) return false;  // physical or barely-virtualized
    }
    return true;
}

// ── Screen resolution ─────────────────────────────────────────────────────────

bool CheckScreenResolution()
{
    // Sandboxes and VMs commonly run at exactly 800x600 or 1024x768
    int w = GetSystemMetrics(SM_CXSCREEN);
    int h = GetSystemMetrics(SM_CYSCREEN);
    return (w == 800  && h == 600)  ||
           (w == 1024 && h == 768)  ||
           (w == 1024 && h == 600);
}

// ── Run all ───────────────────────────────────────────────────────────────────

std::vector<std::string> RunAll()
{
    std::vector<std::string> triggered;
    if (CheckCPUIDHypervisorBit()) triggered.push_back("CPUID.HypervisorBit");
    if (CheckCPUIDVendor())        triggered.push_back("CPUID.HypervisorVendor(" + GetHypervisorVendor() + ")");
    if (CheckVMwareRegistry())     triggered.push_back("Registry.VMware");
    if (CheckVBoxRegistry())       triggered.push_back("Registry.VirtualBox");
    if (CheckHyperVRegistry())     triggered.push_back("Registry.HyperV");
    if (CheckVMwareProcesses())    triggered.push_back("Processes.VMware");
    if (CheckVBoxProcesses())      triggered.push_back("Processes.VirtualBox");
    if (CheckVMwareFiles())        triggered.push_back("Files.VMware");
    if (CheckVBoxFiles())          triggered.push_back("Files.VirtualBox");
    if (CheckVMMACAddress())       triggered.push_back("MAC.VMVendor");
    if (CheckRDTSCTiming())        triggered.push_back("Timing.RDTSC");
    if (CheckScreenResolution())   triggered.push_back("Resolution.Suspicious");
    return triggered;
}

} // namespace AntiVM
