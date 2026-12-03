// language: C++17, file: anti_vm.h, target: Windows 10/11, MSVC
#pragma once
#include <string>
#include <vector>

namespace AntiVM {

bool CheckCPUIDHypervisorBit();   // CPUID EAX=1 ECX bit 31
bool CheckCPUIDVendor();          // CPUID 0x40000000 vendor string
bool CheckVMwareRegistry();
bool CheckVBoxRegistry();
bool CheckHyperVRegistry();
bool CheckVMwareProcesses();
bool CheckVBoxProcesses();
bool CheckVMwareFiles();
bool CheckVBoxFiles();
bool CheckVMMACAddress();
bool CheckRDTSCTiming();
bool CheckScreenResolution();

std::string GetHypervisorVendor();
std::vector<std::string> RunAll();

} // namespace AntiVM
