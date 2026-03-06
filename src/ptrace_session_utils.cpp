#include "ptrace_session_detail.hpp"

#include <algorithm>
#include <cctype>
#include <iomanip>
#include <iostream>
#include <sstream>

#if defined(__linux__)
#include <cstdio>
#include <sys/ptrace.h>
#include <unistd.h>
#endif

namespace senri::detail {

std::string to_lower(std::string value) {
    std::transform(value.begin(), value.end(), value.begin(), [](unsigned char c) {
        return static_cast<char>(std::tolower(c));
    });
    return value;
}

std::string format_hex(std::uint64_t value, int width) {
    std::ostringstream oss;
    oss << "0x" << std::hex;
    if (width > 0) {
        oss << std::setw(width) << std::setfill('0');
    }
    oss << value;
    return oss.str();
}

void log_out(const char* tag, const std::string& message) {
    std::cout << tag << " " << message << "\n";
}

void log_err(const std::string& message) {
    std::cerr << kTagError << " " << message << "\n";
}

#if defined(__linux__)
std::string read_proc_exe(std::int32_t pid) {
    char link_path[64];
    std::snprintf(link_path, sizeof(link_path), "/proc/%d/exe", pid);

    char exe_path[4096];
    const ssize_t len = readlink(link_path, exe_path, sizeof(exe_path) - 1);
    if (len <= 0) {
        return {};
    }
    exe_path[len] = '\0';
    return std::string(exe_path);
}

std::string ptrace_event_name(unsigned int event) {
    switch (event) {
        case PTRACE_EVENT_FORK:
            return "fork";
        case PTRACE_EVENT_VFORK:
            return "vfork";
        case PTRACE_EVENT_CLONE:
            return "clone";
        case PTRACE_EVENT_EXEC:
            return "exec";
        case PTRACE_EVENT_EXIT:
            return "exit";
        default:
            return "unknown";
    }
}
#endif

}  // namespace senri::detail
