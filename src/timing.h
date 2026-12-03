#pragma once
#ifndef TIMING_H
#define TIMING_H

#include <vector>
#include <string>

namespace AntiDbg::Timing {

bool CheckRDTSCDelta();
bool CheckTickCountDrift();
bool CheckQPCOverhead();
bool CheckExceptionHandlerTiming();
bool RunAllTimingChecks(std::vector<std::string>& triggered);

} // namespace AntiDbg::Timing

#endif // TIMING_H
