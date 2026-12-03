// language: C++17, file: anti_sandbox.h, target: Windows 10/11, MSVC
#pragma once
#include <string>
#include <vector>

namespace AntiSandbox {

bool CheckMouseActivity();
bool CheckSystemUptime();
bool CheckInstalledPrograms();
bool CheckRecentFiles();
bool CheckSleepAcceleration();
bool CheckSandboxUsernames();
bool CheckSandboxHostnames();
bool CheckCPUCoreCount();
bool CheckRAMSize();
bool CheckDiskSize();
bool CheckLoadedModules();

std::vector<std::string> RunAll();

} // namespace AntiSandbox
