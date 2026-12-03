// language: C++17, file: anti_debug.h, target: Windows 10/11, MSVC
#pragma once
#include <windows.h>
#include <string>
#include <vector>

namespace AntiDebug {

bool CheckIsDebuggerPresent();     // IsDebuggerPresent() API
bool CheckPEBBeingDebugged();      // PEB.BeingDebugged manual read (gs:[60h]+2)
bool CheckNtQueryDebugPort();      // NtQueryInformationProcess ProcessDebugPort
bool CheckNtQueryProcessFlags();   // NtQueryInformationProcess ProcessDebugFlags
bool CheckNtQueryDebugObject();    // NtQueryInformationProcess ProcessDebugObjectHandle
bool CheckHeapFlags();             // PEB->ProcessHeap flags (0x40 / 0x50 when debugged)
bool CheckRemoteDebugger();        // CheckRemoteDebuggerPresent
bool CheckHardwareBreakpoints();   // GetThreadContext, check Dr0–Dr3
bool CheckSoftwareBreakpoints(const uint8_t* start, size_t size);  // scan for 0xCC
bool CheckOutputDebugString();     // OutputDebugString + GetLastError trick
bool CheckCloseHandleException();  // CloseHandle(invalid) under debugger raises exception
void HideFromDebugger();           // NtSetInformationThread ThreadHideFromDebugger

std::vector<std::string> RunAll(); // returns list of triggered check names

} // namespace AntiDebug
