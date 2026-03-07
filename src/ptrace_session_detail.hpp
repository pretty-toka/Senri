#pragma once

#include <cstdint>
#include <string>

namespace senri::detail {

inline constexpr const char* kTagRun = "[RUN]";
inline constexpr const char* kTagOk = "[OK ]";
inline constexpr const char* kTagStop = "[STP]";
inline constexpr const char* kTagEvent = "[EVT]";
inline constexpr const char* kTagDelta = "[DLT]";
inline constexpr const char* kTagError = "[ERR]";

std::string to_lower(std::string value);
std::string format_hex(std::uint64_t value, int width = 0);
void log_out(const char* tag, const std::string& message);
void log_err(const std::string& message);

#if defined(__linux__)
std::string read_proc_exe(std::int32_t pid);
std::string ptrace_event_name(unsigned int event);
#endif

}  // namespace senri::detail
