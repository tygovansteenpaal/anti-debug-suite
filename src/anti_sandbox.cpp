// language: C++17, file: anti_sandbox.cpp, target: Windows 10/11, MSVC
// Sandbox detection — behavior-based checks

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <tlhelp32.h>
#include <psapi.h>
#include <shlobj.h>
#include <string>
#include <vector>
#include <algorithm>
#include "anti_sandbox.h"

#pragma comment(lib, "psapi.lib")
#pragma comment(lib, "shell32.lib")

namespace AntiSandbox {

bool CheckMouseActivity()
{
    POINT p1, p2;
    GetCursorPos(&p1);
    Sleep(300);
    GetCursorPos(&p2);
    // Real machine: user moves mouse between checks (usually)
    // Sandbox: cursor stays at exactly the same position
    return (p1.x == p2.x && p1.y == p2.y);
}

bool CheckSystemUptime()
{
    // Sandboxes often have short uptime (< 10 minutes = 600000 ms)
    return GetTickCount64() < 600000ULL;
}

bool CheckInstalledPrograms()
{
    HKEY hKey;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE,
                      L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall",
                      0, KEY_READ, &hKey) != ERROR_SUCCESS)
        return false;

    DWORD count = 0;
    RegQueryInfoKeyW(hKey, nullptr, nullptr, nullptr, &count,
                     nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr);
    RegCloseKey(hKey);

    // Real machines typically have 20+ programs; sandboxes may have <5
    return count < 5;
}

bool CheckRecentFiles()
{
    wchar_t recentPath[MAX_PATH];
    if (FAILED(SHGetFolderPathW(nullptr, CSIDL_RECENT, nullptr, 0, recentPath)))
        return false;

    std::wstring pattern = std::wstring(recentPath) + L"\\*";
    WIN32_FIND_DATAW fd;
    HANDLE h = FindFirstFileW(pattern.c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE) return true;  // no recent folder = suspicious

    int count = 0;
    do { count++; } while (FindNextFileW(h, &fd) && count < 50);
    FindClose(h);

    return count < 3;
}

bool CheckSleepAcceleration()
{
    // Sandboxes speed up Sleep() to analyze malware faster
    DWORD before = GetTickCount();
    Sleep(1000);
    DWORD elapsed = GetTickCount() - before;
    // If elapsed is significantly less than 1000ms, sleep was accelerated
    return elapsed < 500;
}

bool CheckSandboxUsernames()
{
    static const wchar_t* names[] = {
        L"SANDBOX", L"MALWARE", L"VIRUS", L"CUCKOO",
        L"ANALYSIS", L"VMWARE", L"TESTING", L"ANALYST",
        L"SAMPLE", L"MALTEST", nullptr
    };
    wchar_t username[256];
    DWORD sz = 256;
    GetUserNameW(username, &sz);
    _wcsupr_s(username, 256);
    for (int i = 0; names[i]; i++) {
        if (wcsstr(username, names[i])) return true;
    }
    return false;
}

bool CheckSandboxHostnames()
{
    static const wchar_t* names[] = {
        L"SANDBOX", L"CUCKOO", L"MALTEST", L"ANYRUN",
        L"JOESANDBOX", L"TRIAGE", L"VMWARE", nullptr
    };
    wchar_t hostname[256];
    DWORD sz = 256;
    GetComputerNameW(hostname, &sz);
    _wcsupr_s(hostname, 256);
    for (int i = 0; names[i]; i++) {
        if (wcsstr(hostname, names[i])) return true;
    }
    return false;
}

bool CheckCPUCoreCount()
{
    SYSTEM_INFO si;
    GetSystemInfo(&si);
    return si.dwNumberOfProcessors < 2;
}

bool CheckRAMSize()
{
    MEMORYSTATUSEX ms = { sizeof(ms) };
    GlobalMemoryStatusEx(&ms);
    // Less than 2 GB = suspicious (most sandboxes run lean)
    return ms.ullTotalPhys < (2ULL * 1024 * 1024 * 1024);
}

bool CheckDiskSize()
{
    ULARGE_INTEGER total = { 0 };
    GetDiskFreeSpaceExW(L"C:\\", nullptr, &total, nullptr);
    // Less than 60 GB total disk = suspicious
    return total.QuadPart < (60ULL * 1024 * 1024 * 1024);
}

bool CheckLoadedModules()
{
    HMODULE mods[1024];
    DWORD needed = 0;
    EnumProcessModules(GetCurrentProcess(), mods, sizeof(mods), &needed);
    DWORD count = needed / sizeof(HMODULE);
    // Real process has 50+ DLLs typically; sandboxes may inject fewer
    return count < 15;
}

std::vector<std::string> RunAll()
{
    std::vector<std::string> triggered;
    if (CheckMouseActivity())       triggered.push_back("Sandbox.NoMouseMovement");
    if (CheckSystemUptime())        triggered.push_back("Sandbox.LowUptime");
    if (CheckInstalledPrograms())   triggered.push_back("Sandbox.FewPrograms");
    if (CheckRecentFiles())         triggered.push_back("Sandbox.FewRecentFiles");
    if (CheckSleepAcceleration())   triggered.push_back("Sandbox.SleepAccelerated");
    if (CheckSandboxUsernames())    triggered.push_back("Sandbox.SuspiciousUsername");
    if (CheckSandboxHostnames())    triggered.push_back("Sandbox.SuspiciousHostname");
    if (CheckCPUCoreCount())        triggered.push_back("Sandbox.SingleCore");
    if (CheckRAMSize())             triggered.push_back("Sandbox.LowRAM");
    if (CheckDiskSize())            triggered.push_back("Sandbox.SmallDisk");
    if (CheckLoadedModules())       triggered.push_back("Sandbox.FewModules");
    return triggered;
}

} // namespace AntiSandbox
