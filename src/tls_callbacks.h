#pragma once
#ifndef TLS_CALLBACKS_H
#define TLS_CALLBACKS_H

namespace AntiDbg::TLS {

// Called by the TLS callback before main() / WinMain.
// Returns true if a debugger / VM / sandbox was detected at that early stage.
bool EarlyCheckTriggered();

} // namespace AntiDbg::TLS

#endif // TLS_CALLBACKS_H
