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

bool parse_hex_bytes(const std::vector<std::string>& tokens, std::size_t start_index, std::vector<std::uint8_t>& out) {
    out.clear();
    for (std::size_t i = start_index; i < tokens.size(); ++i) {
        std::string token = tokens[i];
        if (token.rfind("0x", 0) == 0 || token.rfind("0X", 0) == 0) {
            token = token.substr(2);
        }
        if (token.empty()) {
            return false;
        }
        if ((token.size() % 2) != 0) {
            return false;
        }
        for (char ch : token) {
            if (std::isxdigit(static_cast<unsigned char>(ch)) == 0) {
                return false;
            }
        }
        for (std::size_t pos = 0; pos < token.size(); pos += 2) {
            out.push_back(static_cast<std::uint8_t>(std::stoul(token.substr(pos, 2), nullptr, 16)));
        }
    }
    return !out.empty();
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
    std::cout << "  run | r [path] [args...]     - launch target or rerun last target\n";
    std::cout << "  start [path] [args...]       - run and stop at main when available\n";
    std::cout << "  set args [args...]           - set default run arguments\n";
    std::cout << "  set follow-fork-mode child   - follow child after fork/vfork\n";
    std::cout << "  attach <pid>                 - attach process\n";
    std::cout << "  detach                       - detach current process\n";
    std::cout << "  kill                         - terminate current target\n";
    std::cout << "  catch syscall [on|off]       - toggle syscall stops\n";
    std::cout << "  delta [status|on|off|show]   - stop-to-stop register/stack diff\n";
    std::cout << "  delta regs <on|off>          - include register changes in delta\n";
    std::cout << "  delta stack <n>              - track top n qwords from RSP\n";
    std::cout << "  tui                          - enter the split-screen TUI\n";
    std::cout << "  status                       - show current session state\n";
    std::cout << "  continue | c                 - continue target\n";
    std::cout << "  si | s                       - single-step one instruction\n";
    std::cout << "  next | ni | n                - step over calls\n";
    std::cout << "  until | u <addr|symbol>      - continue until address\n";
    std::cout << "  finish | f                   - run until current function returns\n";
    std::cout << "  syscall                      - continue until next syscall stop\n";
    std::cout << "  regs                         - print registers\n";
    std::cout << "  info registers | i r         - gdb-style register view\n";
    std::cout << "  info threads | i t           - list traced threads\n";
    std::cout << "  thread <tid>                 - switch active thread\n";
    std::cout << "  print | p <expr>             - evaluate/register/symbol expression\n";
    std::cout << "  setreg <reg> <value>         - set register (eax/ax/al/... supported)\n";
    std::cout << "  b <addr|symbol>              - set breakpoint\n";
    std::cout << "  tbreak <addr|symbol>         - set one-shot breakpoint\n";
    std::cout << "  del <addr|symbol>            - remove breakpoint\n";
    std::cout << "  enable <addr|symbol>         - enable breakpoint\n";
    std::cout << "  disable <addr|symbol>        - disable breakpoint\n";
    std::cout << "  condition <addr> <expr>      - set breakpoint condition expression\n";
    std::cout << "  bl                           - list breakpoints\n";
    std::cout << "  info breakpoints | i b       - gdb-style breakpoint list\n";
    std::cout << "  watch <addr> [size]          - set write watchpoint (1/2/4/8 bytes)\n";
    std::cout << "  awatch <addr> [size]         - set access watchpoint\n";
    std::cout << "  rwatch <addr> [size]         - access watchpoint fallback on x86_64\n";
    std::cout << "  delw <addr>                  - remove watchpoint\n";
    std::cout << "  wl                           - list watchpoints\n";
    std::cout << "  info watchpoints | i w       - gdb-style watchpoint list\n";
    std::cout << "  x/<count><fmt><size> <addr>  - examine memory (e.g. x/16xb 0x401000)\n";
    std::cout << "  dump <addr> <size> <path>    - dump memory range to a file\n";
    std::cout << "  find <addr> <size> <bytes>   - search memory for hex bytes\n";
    std::cout << "  findstr <addr> <size> <text> - search memory for ASCII text\n";
    std::cout << "  patch <addr> <hex-bytes...>  - patch memory (e.g. patch 0x401000 9090)\n";
    std::cout << "  bt                           - print frame-pointer backtrace\n";
    std::cout << "  frame [n]                    - show/select current frame\n";
    std::cout << "  up [n] / down [n]            - move selected frame\n";
    std::cout << "  info frame                   - show selected frame details\n";
    std::cout << "  disas <addr|symbol> [count]  - disassemble around address\n";
    std::cout << "  maps                         - print /proc/<pid>/maps\n";
    std::cout << "  info proc mappings           - gdb-style maps alias\n";
    std::cout << "  pid                          - show active pid\n";
    std::cout << "  focus <addr|symbol>          - set TUI memory focus (TUI)\n";
    std::cout << "  scroll <pane> <dir> [count]  - scroll disasm|mem|stack in TUI\n";
    std::cout << "  refresh                      - redraw TUI panes (TUI)\n";
    std::cout << "  [TUI keys] Tab/h/l j/k J/K   - pane focus and scroll shortcuts\n";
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
