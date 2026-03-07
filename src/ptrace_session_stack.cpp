#include "senri/ptrace_session.hpp"

#include "ptrace_session_detail.hpp"

#include <algorithm>
#include <cerrno>
#include <cctype>
#include <cstddef>
#include <cstring>
#include <cstdio>
#include <fstream>
#include <iostream>
#include <optional>
#include <sstream>
#include <string>
#include <vector>

#if defined(__linux__)
#include <sys/ptrace.h>
#include <sys/user.h>
#endif

namespace senri {

namespace {

#if defined(__linux__)
struct SymbolMatch {
    std::string name;
    std::uintptr_t address;
};

bool paths_match(const std::string& lhs, const std::string& rhs) {
    if (lhs == rhs) {
        return true;
    }
    if (lhs.size() > rhs.size() && lhs.rfind(rhs + " (deleted)", 0) == 0) {
        return true;
    }
    if (rhs.size() > lhs.size() && rhs.rfind(lhs + " (deleted)", 0) == 0) {
        return true;
    }
    return false;
}

bool address_belongs_to_target(const PtraceSession& session, std::uintptr_t runtime_address) {
    std::ostringstream maps_path;
    maps_path << "/proc/" << session.pid() << "/maps";

    std::ifstream maps(maps_path.str());
    if (!maps.is_open()) {
        return false;
    }

    std::string line;
    while (std::getline(maps, line)) {
        std::istringstream iss(line);
        std::string range;
        std::string perms;
        std::string offset_hex;
        std::string dev;
        std::string inode;
        if (!(iss >> range >> perms >> offset_hex >> dev >> inode)) {
            continue;
        }

        std::string path;
        std::getline(iss, path);
        if (!path.empty() && path[0] == ' ') {
            path.erase(path.begin(), std::find_if(path.begin(), path.end(), [](unsigned char c) {
                return !std::isspace(c);
            }));
        }
        if (path.empty() || !paths_match(path, session.target_path())) {
            continue;
        }

        const std::size_t dash = range.find('-');
        if (dash == std::string::npos) {
            continue;
        }

        try {
            const auto start = static_cast<std::uintptr_t>(std::stoull(range.substr(0, dash), nullptr, 16));
            const auto end = static_cast<std::uintptr_t>(std::stoull(range.substr(dash + 1), nullptr, 16));
            if (runtime_address >= start && runtime_address < end) {
                return true;
            }
        } catch (...) {
            continue;
        }
    }
    return false;
}

std::optional<SymbolMatch> find_nearest_symbol(const std::string& target_path, std::uintptr_t target_address) {
    std::ostringstream command;
    command << "nm -an " << "'" << target_path << "'" << " 2>/dev/null";
    FILE* pipe = popen(command.str().c_str(), "r");
    if (pipe == nullptr) {
        return std::nullopt;
    }

    std::optional<SymbolMatch> match;
    char line[1024];
    while (std::fgets(line, sizeof(line), pipe) != nullptr) {
        std::istringstream iss(line);
        std::string address_hex;
        std::string type;
        std::string name;
        if (!(iss >> address_hex >> type >> name)) {
            continue;
        }
        if (type == "U" || type == "u" || address_hex == "0000000000000000") {
            continue;
        }

        try {
            const auto address = static_cast<std::uintptr_t>(std::stoull(address_hex, nullptr, 16));
            if (address > target_address) {
                break;
            }
            match = SymbolMatch{name, address};
        } catch (...) {
            continue;
        }
    }
    pclose(pipe);
    return match;
}

std::string describe_address(const PtraceSession& session, std::uintptr_t runtime_address) {
    if (!session.is_active()) {
        return detail::format_hex(runtime_address);
    }
    if (!address_belongs_to_target(session, runtime_address)) {
        return detail::format_hex(runtime_address);
    }

    std::uintptr_t symbol_address = runtime_address;
    if (session.is_pie_binary() && session.executable_base().has_value() && runtime_address >= *session.executable_base()) {
        symbol_address = runtime_address - *session.executable_base();
    }

    const auto symbol = find_nearest_symbol(session.target_path(), symbol_address);
    if (!symbol.has_value()) {
        return detail::format_hex(runtime_address);
    }

    std::ostringstream oss;
    oss << detail::format_hex(runtime_address) << " <" << symbol->name;
    const auto offset = symbol_address - symbol->address;
    if (offset != 0) {
        oss << "+0x" << std::hex << offset << std::dec;
    }
    oss << ">";
    return oss.str();
}
#endif

}  // namespace

bool PtraceSession::collect_backtrace(std::vector<StackFrame>& frames) {
#if defined(__linux__)
    if (!ensure_stopped("backtrace")) {
        return false;
    }

    user_regs_struct regs {};
    if (ptrace(PTRACE_GETREGS, tracee_tid(), nullptr, &regs) == -1) {
        std::ostringstream oss;
        oss << "PTRACE_GETREGS failed: " << std::strerror(errno);
        detail::log_err(oss.str());
        return false;
    }

    std::optional<std::uintptr_t> current_return_address;
    std::vector<std::uint8_t> return_bytes;
    if (read_memory(static_cast<std::uintptr_t>(regs.rsp), sizeof(std::uint64_t), return_bytes) &&
        return_bytes.size() >= sizeof(std::uint64_t)) {
        std::uint64_t value = 0;
        for (std::size_t i = 0; i < sizeof(std::uint64_t); ++i) {
            value |= static_cast<std::uint64_t>(return_bytes[i]) << (8 * i);
        }
        current_return_address = static_cast<std::uintptr_t>(value);
    }

    frames.clear();
    frames.push_back(StackFrame{
        0,
        static_cast<std::uintptr_t>(regs.rip),
        static_cast<std::uintptr_t>(regs.rbp),
        static_cast<std::uintptr_t>(regs.rsp),
        current_return_address,
        describe_address(*this, static_cast<std::uintptr_t>(regs.rip)),
    });

    std::uintptr_t frame = static_cast<std::uintptr_t>(regs.rbp);
    for (std::size_t depth = 1; depth < 32 && frame != 0; ++depth) {
        std::vector<std::uint8_t> frame_bytes;
        if (!read_memory(frame, sizeof(std::uint64_t) * 2, frame_bytes) ||
            frame_bytes.size() < sizeof(std::uint64_t) * 2) {
            break;
        }

        std::uint64_t next_frame = 0;
        std::uint64_t return_address = 0;
        for (std::size_t i = 0; i < sizeof(std::uint64_t); ++i) {
            next_frame |= static_cast<std::uint64_t>(frame_bytes[i]) << (8 * i);
            return_address |= static_cast<std::uint64_t>(frame_bytes[i + sizeof(std::uint64_t)]) << (8 * i);
        }

        if (return_address == 0 || next_frame <= frame) {
            break;
        }

        frames.push_back(StackFrame{
            depth,
            static_cast<std::uintptr_t>(return_address),
            static_cast<std::uintptr_t>(next_frame),
            static_cast<std::uintptr_t>(next_frame + (sizeof(std::uint64_t) * 2)),
            std::nullopt,
            describe_address(*this, static_cast<std::uintptr_t>(return_address)),
        });
        frame = static_cast<std::uintptr_t>(next_frame);
    }

    return true;
#else
    (void)frames;
    detail::log_err("ptrace session is only supported on Linux");
    return false;
#endif
}

bool PtraceSession::print_backtrace() {
    std::vector<StackFrame> frames;
    if (!collect_backtrace(frames)) {
        return false;
    }

    for (const auto& frame : frames) {
        std::cout << "#" << frame.index << "  " << frame.description << "\n";
    }
    return true;
}

}  // namespace senri
