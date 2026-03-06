#include "senri/repl.hpp"

#include "repl_detail.hpp"
#include "senri/ptrace_session.hpp"

#include <cctype>
#include <cstdint>
#include <iostream>
#include <string>
#include <vector>

namespace senri {

int Repl::run() {
    PtraceSession session;

    std::cout << "Senri debugger (Linux ptrace)\n";
    std::cout << "type `help` for commands.\n";

    std::string line;
    while (true) {
        std::cout << repl_detail::build_prompt(session);
        if (!std::getline(std::cin, line)) {
            std::cout << "\n";
            break;
        }

        const auto tokens = repl_detail::split_tokens(line);
        if (tokens.empty()) {
            continue;
        }

        const std::string& cmd = tokens[0];
        if (cmd == "quit" || cmd == "q" || cmd == "exit") {
            break;
        }
        if (cmd == "help" || cmd == "h" || cmd == "?") {
            repl_detail::print_help();
            continue;
        }
        if (cmd == "run") {
            if (tokens.size() < 2) {
                std::cerr << "usage: run <path> [args...]\n";
                continue;
            }
            std::vector<std::string> args(tokens.begin() + 2, tokens.end());
            session.run(tokens[1], args);
            continue;
        }
        if (cmd == "attach") {
            if (tokens.size() != 2) {
                std::cerr << "usage: attach <pid>\n";
                continue;
            }
            std::uint64_t pid = 0;
            if (!repl_detail::parse_u64(tokens[1], pid)) {
                std::cerr << "invalid pid.\n";
                continue;
            }
            session.attach(static_cast<std::int32_t>(pid));
            continue;
        }
        if (cmd == "detach") {
            session.detach();
            continue;
        }
        if (cmd == "continue" || cmd == "c") {
            session.continue_execution();
            continue;
        }
        if (cmd == "si" || cmd == "stepi") {
            session.single_step();
            continue;
        }
        if (cmd == "regs") {
            session.print_registers();
            continue;
        }
        if (cmd == "setreg") {
            if (tokens.size() != 3) {
                std::cerr << "usage: setreg <reg> <value>\n";
                continue;
            }
            std::uint64_t value = 0;
            if (!repl_detail::parse_u64(tokens[2], value)) {
                std::cerr << "invalid register value.\n";
                continue;
            }
            session.set_register(tokens[1], value);
            continue;
        }
        if (cmd == "b" || cmd == "break") {
            if (tokens.size() != 2) {
                std::cerr << "usage: b <addr|symbol>\n";
                continue;
            }
            std::uintptr_t addr = 0;
            if (!repl_detail::resolve_address_token(session, tokens[1], addr)) {
                std::cerr << "cannot resolve address/symbol: " << tokens[1] << "\n";
                continue;
            }
            session.add_breakpoint(addr);
            continue;
        }
        if (cmd == "del" || cmd == "delete") {
            if (tokens.size() != 2) {
                std::cerr << "usage: del <addr|symbol>\n";
                continue;
            }
            std::uintptr_t addr = 0;
            if (!repl_detail::resolve_address_token(session, tokens[1], addr)) {
                std::cerr << "cannot resolve address/symbol: " << tokens[1] << "\n";
                continue;
            }
            session.remove_breakpoint(addr);
            continue;
        }
        if (cmd == "bl") {
            session.list_breakpoints();
            continue;
        }
        if (cmd == "x" || cmd.rfind("x/", 0) == 0) {
            std::string format = "16xb";
            std::size_t addr_index = 1;
            if (cmd.rfind("x/", 0) == 0) {
                format = cmd.substr(2);
                addr_index = 1;
            } else if (tokens.size() >= 2 && tokens[1].rfind("/", 0) == 0) {
                format = tokens[1].substr(1);
                addr_index = 2;
            }

            if (tokens.size() <= addr_index) {
                std::cerr << "usage: x/16xb <addr>\n";
                continue;
            }

            std::uintptr_t address = 0;
            if (!repl_detail::resolve_address_token(session, tokens[addr_index], address)) {
                std::cerr << "invalid address.\n";
                continue;
            }

            std::size_t count = 16;
            std::size_t pos = 0;
            while (pos < format.size() && std::isdigit(static_cast<unsigned char>(format[pos])) != 0) {
                ++pos;
            }
            if (pos > 0) {
                count = static_cast<std::size_t>(std::stoul(format.substr(0, pos)));
            }

            std::size_t unit_size = 1;
            if (pos < format.size()) {
                const char size = format.back();
                if (size == 'h') {
                    unit_size = 2;
                } else if (size == 'w') {
                    unit_size = 4;
                } else if (size == 'g') {
                    unit_size = 8;
                } else {
                    unit_size = 1;
                }
            }

            std::vector<std::uint8_t> bytes;
            const std::size_t total = count * unit_size;
            if (!session.read_memory(address, total, bytes)) {
                continue;
            }
            repl_detail::print_memory_values(address, bytes, unit_size);
            continue;
        }
        if (cmd == "disas" || cmd == "disassemble") {
            if (tokens.size() < 2 || tokens.size() > 3) {
                std::cerr << "usage: disas <addr> [count]\n";
                continue;
            }
            std::uintptr_t address = 0;
            if (!repl_detail::resolve_address_token(session, tokens[1], address)) {
                std::cerr << "invalid address/symbol.\n";
                continue;
            }
            std::uint64_t count = 20;
            if (tokens.size() == 3) {
                if (!repl_detail::parse_u64(tokens[2], count)) {
                    std::cerr << "invalid count.\n";
                    continue;
                }
            }
            session.disassemble(address, static_cast<std::size_t>(count));
            continue;
        }
        if (cmd == "maps") {
            session.print_maps();
            continue;
        }
        if (cmd == "pid") {
            if (session.is_active()) {
                std::cout << session.pid() << "\n";
            } else {
                std::cout << "(none)\n";
            }
            continue;
        }
        if (cmd == "status") {
            if (!session.is_active()) {
                std::cout << "[status] idle\n";
                continue;
            }
            std::cout << "[status] pid=" << session.pid() << " state=" << (session.is_stopped() ? "stopped" : "running")
                      << "\n";
            std::cout << "[status] exe=" << session.target_path() << "\n";
            const auto base = session.executable_base();
            if (base.has_value()) {
                std::cout << "[status] base=0x" << std::hex << *base << std::dec << "\n";
            } else {
                std::cout << "[status] base=(unknown)\n";
            }
            continue;
        }

        std::cerr << "[ERR] unknown command: " << cmd << "\n";
    }

    return 0;
}

}  // namespace senri
