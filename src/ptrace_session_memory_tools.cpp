#include "senri/ptrace_session.hpp"

#include "ptrace_session_detail.hpp"

#include <algorithm>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

namespace senri {

namespace {

void restore_breakpoint_bytes(
    const std::unordered_map<std::uintptr_t, std::uint8_t>& breakpoints,
    std::uintptr_t address,
    std::vector<std::uint8_t>& bytes) {
    for (const auto& [bp_address, original] : breakpoints) {
        if (bp_address >= address && bp_address < (address + bytes.size())) {
            bytes[bp_address - address] = original;
        }
    }
}

}  // namespace

bool PtraceSession::dump_memory(std::uintptr_t address, std::size_t size, const std::string& path) {
    if (!ensure_stopped("dump memory")) {
        return false;
    }
    if (size == 0) {
        detail::log_err("dump size must be greater than zero");
        return false;
    }
    if (path.empty()) {
        detail::log_err("dump path is empty");
        return false;
    }

    std::vector<std::uint8_t> bytes;
    if (!read_memory(address, size, bytes)) {
        return false;
    }
    restore_breakpoint_bytes(breakpoints_, address, bytes);

    std::ofstream output(path, std::ios::binary);
    if (!output.is_open()) {
        std::ostringstream oss;
        oss << "cannot open `" << path << "` for writing";
        detail::log_err(oss.str());
        return false;
    }
    output.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
    if (!output) {
        std::ostringstream oss;
        oss << "failed to write `" << path << "`";
        detail::log_err(oss.str());
        return false;
    }

    std::ostringstream oss;
    oss << "dumped " << bytes.size() << " byte(s) from " << detail::format_hex(address) << " to `" << path << "`";
    detail::log_out(detail::kTagOk, oss.str());
    return true;
}

bool PtraceSession::find_memory(std::uintptr_t address, std::size_t size, const std::vector<std::uint8_t>& needle) {
    if (!ensure_stopped("find memory")) {
        return false;
    }
    if (size == 0) {
        detail::log_err("search size must be greater than zero");
        return false;
    }
    if (needle.empty()) {
        detail::log_err("search pattern is empty");
        return false;
    }
    if (needle.size() > size) {
        detail::log_err("search pattern is larger than search range");
        return false;
    }

    std::vector<std::uint8_t> bytes;
    if (!read_memory(address, size, bytes)) {
        return false;
    }
    restore_breakpoint_bytes(breakpoints_, address, bytes);

    std::vector<std::uintptr_t> matches;
    for (std::size_t offset = 0; offset + needle.size() <= bytes.size(); ++offset) {
        if (std::equal(needle.begin(), needle.end(), bytes.begin() + static_cast<std::ptrdiff_t>(offset))) {
            matches.push_back(address + offset);
        }
    }

    if (matches.empty()) {
        detail::log_out(detail::kTagOk, "no matches found");
        return true;
    }

    std::ostringstream header;
    header << "found " << matches.size() << " match(es)";
    detail::log_out(detail::kTagOk, header.str());
    for (const std::uintptr_t match : matches) {
        std::cout << "  " << detail::format_hex(match) << "\n";
    }
    return true;
}

}  // namespace senri
