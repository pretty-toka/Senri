#include "repl_detail.hpp"

#include "senri/ptrace_session.hpp"

#include <algorithm>
#include <cctype>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

namespace senri::repl_detail {

bool parse_u64(const std::string& text, std::uint64_t& value) {
    try {
        std::size_t parsed = 0;
        value = std::stoull(text, &parsed, 0);
        return parsed == text.size();
    } catch (...) {
        return false;
    }
}

std::vector<std::string> split_tokens(const std::string& line) {
    std::istringstream iss(line);
    std::vector<std::string> tokens;
    std::string token;
    while (iss >> token) {
        tokens.push_back(token);
    }
    return tokens;
}

void print_help() {
    std::cout << "commands:\n";
    std::cout << "  help                         - show commands\n";
    std::cout << "  run <path> [args...]         - launch target\n";
    std::cout << "  attach <pid>                 - attach process\n";
    std::cout << "  detach                       - detach current process\n";
    std::cout << "  status                       - show current session state\n";
    std::cout << "  continue | c                - continue target\n";
    std::cout << "  si                           - single-step one instruction\n";
    std::cout << "  regs                         - print registers\n";
    std::cout << "  setreg <reg> <value>         - set register (hex/dec)\n";
    std::cout << "  b <addr|symbol>              - set breakpoint\n";
    std::cout << "  del <addr|symbol>            - remove breakpoint\n";
    std::cout << "  bl                           - list breakpoints\n";
    std::cout << "  x/<count><fmt><size> <addr>  - examine memory (e.g. x/16xb 0x401000)\n";
    std::cout << "  disas <addr|symbol> [count]  - disassemble around address\n";
    std::cout << "  maps                         - print /proc/<pid>/maps\n";
    std::cout << "  pid                          - show active pid\n";
    std::cout << "  quit | q                     - exit\n";
}

bool resolve_address_token(PtraceSession& session, const std::string& token, std::uintptr_t& out_addr) {
    std::string value = token;
    if (!value.empty() && value[0] == '*') {
        value.erase(value.begin());
    }

    std::uint64_t numeric = 0;
    if (parse_u64(value, numeric)) {
        out_addr = static_cast<std::uintptr_t>(numeric);
        return true;
    }

    auto resolved = session.resolve_symbol(value);
    if (!resolved.has_value()) {
        return false;
    }
    out_addr = *resolved;
    return true;
}

void print_memory_values(std::uintptr_t base, const std::vector<std::uint8_t>& bytes, std::size_t unit_size) {
    if (unit_size == 0) {
        return;
    }

    if (unit_size == 1) {
        constexpr std::size_t kCols = 16;
        for (std::size_t row = 0; row < bytes.size(); row += kCols) {
            const std::size_t row_end = std::min(row + kCols, bytes.size());
            std::cout << std::right << "0x" << std::hex << std::setw(16) << std::setfill('0') << (base + row)
                      << std::setfill(' ') << " : ";
            for (std::size_t i = row; i < row_end; ++i) {
                std::cout << std::hex << std::setw(2) << std::setfill('0') << static_cast<unsigned>(bytes[i]) << " ";
            }
            for (std::size_t i = row_end; i < row + kCols; ++i) {
                (void)i;
                std::cout << "   ";
            }
            std::cout << " |";
            for (std::size_t i = row; i < row_end; ++i) {
                const unsigned char ch = bytes[i];
                std::cout << (std::isprint(ch) ? static_cast<char>(ch) : '.');
            }
            std::cout << "|\n" << std::dec << std::setfill(' ');
        }
        return;
    }

    for (std::size_t offset = 0; offset < bytes.size(); offset += unit_size) {
        std::uint64_t value = 0;
        for (std::size_t i = 0; i < unit_size && (offset + i) < bytes.size(); ++i) {
            value |= static_cast<std::uint64_t>(bytes[offset + i]) << (8 * i);
        }

        std::cout << "0x" << std::hex << (base + offset) << ": 0x" << std::setw(static_cast<int>(unit_size * 2))
                  << std::setfill('0') << value << std::setfill(' ') << std::dec << "\n";
    }
}

std::string build_prompt(const PtraceSession& session) {
    (void)session;
    return "senri> ";
}

}  // namespace senri::repl_detail
