#include "repl_tui_detail.hpp"

#include "senri/ptrace_session.hpp"

#include <cstdint>
#include <iomanip>
#include <sstream>
#include <string>
#include <vector>

namespace senri::tui_detail {

std::vector<std::string> build_stack_lines(PtraceSession& session, std::ptrdiff_t offset_bytes) {
    std::vector<std::string> lines;
    if (!session.is_active()) {
        lines.push_back("No active target.");
        return lines;
    }
    if (!session.is_stopped()) {
        lines.push_back("Stack view is available when the target is stopped.");
        return lines;
    }

    const auto rsp = session.current_stack_pointer();
    if (!rsp.has_value()) {
        lines.push_back("Could not read RSP.");
        return lines;
    }

    constexpr std::size_t kEntries = 8;
    std::vector<std::uint8_t> bytes;
    const std::uintptr_t base = static_cast<std::uintptr_t>(static_cast<std::intptr_t>(*rsp) + offset_bytes);
    if (!session.read_memory(base, kEntries * sizeof(std::uint64_t), bytes)) {
        lines.push_back("Failed to read stack memory.");
        return lines;
    }

    lines.reserve(kEntries);
    for (std::size_t offset = 0; offset + sizeof(std::uint64_t) <= bytes.size(); offset += sizeof(std::uint64_t)) {
        std::uint64_t value = 0;
        for (std::size_t i = 0; i < sizeof(std::uint64_t); ++i) {
            value |= static_cast<std::uint64_t>(bytes[offset + i]) << (8 * i);
        }

        std::ostringstream oss;
        if (offset == 0 && offset_bytes == 0) {
            oss << "rsp-> ";
        } else {
            oss << "      ";
        }
        oss << "0x" << std::hex << std::setw(16) << std::setfill('0') << (base + offset);
        oss << " : 0x" << std::setw(16) << value << std::dec;
        lines.push_back(oss.str());
    }

    return lines;
}

}  // namespace senri::tui_detail
