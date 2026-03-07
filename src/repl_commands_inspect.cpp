#include "senri/repl.hpp"

#include "repl_detail.hpp"

#include <cctype>
#include <cstdint>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

namespace senri {

namespace {

void emit_message(bool capture_output, std::string& output, const std::string& message, bool error) {
    output = message;
    if (!capture_output) {
        (error ? std::cerr : std::cout) << message << "\n";
    }
}

bool resolve_address_or_error(
    PtraceSession& session,
    const std::string& token,
    bool capture_output,
    std::string& output,
    std::uintptr_t& address) {
    if (!repl_detail::resolve_address_token(session, token, address)) {
        std::uint64_t expression_value = 0;
        if (!session.evaluate_expression(token, expression_value)) {
            emit_message(capture_output, output, "invalid address/symbol.", true);
            return false;
        }
        address = static_cast<std::uintptr_t>(expression_value);
    }
    return true;
}

struct ExamineFormat {
    std::size_t count;
    char format;
    char size;
};

bool parse_examine_format(const std::string& raw, ExamineFormat& parsed) {
    parsed = ExamineFormat{0, 'x', 'b'};

    std::size_t pos = 0;
    while (pos < raw.size() && std::isdigit(static_cast<unsigned char>(raw[pos])) != 0) {
        ++pos;
    }
    if (pos > 0) {
        parsed.count = static_cast<std::size_t>(std::stoul(raw.substr(0, pos)));
    }

    for (; pos < raw.size(); ++pos) {
        const char ch = raw[pos];
        if (ch == 'b' || ch == 'h' || ch == 'w' || ch == 'g') {
            parsed.size = ch;
            continue;
        }
        if (ch == 'x' || ch == 'i' || ch == 's') {
            parsed.format = ch;
            continue;
        }
        return false;
    }

    if (parsed.count == 0) {
        parsed.count = (parsed.format == 'i') ? 8 : 1;
        if (parsed.format == 'x' && parsed.size == 'b') {
            parsed.count = 16;
        }
    }
    return true;
}

std::size_t unit_size_from_suffix(char suffix) {
    switch (suffix) {
        case 'h':
            return 2;
        case 'w':
            return 4;
        case 'g':
            return 8;
        default:
            return 1;
    }
}

bool print_string_values(
    PtraceSession& session,
    std::uintptr_t address,
    std::size_t count,
    bool capture_output,
    std::string& output) {
    std::ostringstream oss;
    std::uintptr_t cursor = address;
    for (std::size_t index = 0; index < count; ++index) {
        std::string text;
        for (std::size_t bytes_read = 0; bytes_read < 256; ++bytes_read) {
            std::vector<std::uint8_t> byte;
            if (!session.read_memory(cursor, 1, byte) || byte.empty()) {
                return false;
            }
            ++cursor;
            if (byte[0] == 0) {
                break;
            }
            text.push_back(static_cast<char>(byte[0]));
        }
        oss << "0x" << std::hex << (cursor - text.size() - 1) << std::dec << ": \"" << text << "\"\n";
    }

    output = oss.str();
    if (!capture_output) {
        std::cout << output;
    }
    return true;
}

}  // namespace

bool Repl::handle_inspect_command(const std::vector<std::string>& tokens, bool capture_output, CommandResult& result) {
    if (tokens.empty()) {
        return false;
    }

    const std::string& cmd = tokens[0];
    if (cmd == "regs") {
        invoke_command(result, capture_output, [&]() {
            session_.print_registers();
        });
        return true;
    }
    if (cmd == "print" || cmd == "p") {
        if (tokens.size() < 2) {
            emit_message(capture_output, result.output, "usage: print <expr>", true);
            return true;
        }
        std::ostringstream expression;
        for (std::size_t i = 1; i < tokens.size(); ++i) {
            if (i != 1) {
                expression << " ";
            }
            expression << tokens[i];
        }

        std::uint64_t value = 0;
        if (!session_.evaluate_expression(expression.str(), value)) {
            return true;
        }

        std::ostringstream oss;
        oss << "$ = 0x" << std::hex << value << std::dec << " (" << value << ")";
        result.output = oss.str();
        if (!capture_output) {
            std::cout << result.output << "\n";
        }
        return true;
    }
    if (cmd == "setreg") {
        if (tokens.size() != 3) {
            emit_message(capture_output, result.output, "usage: setreg <reg> <value>", true);
            return true;
        }
        std::uint64_t value = 0;
        if (!repl_detail::parse_u64(tokens[2], value)) {
            emit_message(capture_output, result.output, "invalid register value.", true);
            return true;
        }
        invoke_command(result, capture_output, [&]() {
            session_.set_register(tokens[1], value);
        });
        return true;
    }
    if (cmd == "x" || cmd.rfind("x/", 0) == 0) {
        std::string format = "16xb";
        std::size_t addr_index = 1;
        if (cmd.rfind("x/", 0) == 0) {
            format = cmd.substr(2);
        } else if (tokens.size() >= 2 && tokens[1].rfind("/", 0) == 0) {
            format = tokens[1].substr(1);
            addr_index = 2;
        }

        if (tokens.size() <= addr_index) {
            emit_message(capture_output, result.output, "usage: x/16xb <addr>", true);
            return true;
        }

        std::uintptr_t address = 0;
        if (!resolve_address_or_error(session_, tokens[addr_index], capture_output, result.output, address)) {
            return true;
        }

        ExamineFormat parsed {};
        if (!parse_examine_format(format, parsed)) {
            emit_message(capture_output, result.output, "invalid x format.", true);
            return true;
        }

        tui_memory_focus_ = address;
        if (parsed.format == 'i') {
            tui_disasm_focus_ = address;
            tui_disasm_pinned_ = true;
            invoke_command(result, capture_output, [&]() {
                session_.disassemble(address, parsed.count);
            });
            return true;
        }
        if (parsed.format == 's') {
            print_string_values(session_, address, parsed.count, capture_output, result.output);
            return true;
        }

        invoke_command(result, capture_output, [&]() {
            std::vector<std::uint8_t> bytes;
            const std::size_t total = parsed.count * unit_size_from_suffix(parsed.size);
            if (!session_.read_memory(address, total, bytes)) {
                return;
            }
            repl_detail::print_memory_values(address, bytes, unit_size_from_suffix(parsed.size));
        });
        return true;
    }
    if (cmd == "dump") {
        if (tokens.size() != 4) {
            emit_message(capture_output, result.output, "usage: dump <addr|symbol> <size> <path>", true);
            return true;
        }
        std::uintptr_t address = 0;
        if (!resolve_address_or_error(session_, tokens[1], capture_output, result.output, address)) {
            return true;
        }
        std::uint64_t size = 0;
        if (!repl_detail::parse_u64(tokens[2], size)) {
            emit_message(capture_output, result.output, "invalid size.", true);
            return true;
        }
        invoke_command(result, capture_output, [&]() {
            session_.dump_memory(address, static_cast<std::size_t>(size), tokens[3]);
        });
        return true;
    }
    if (cmd == "find" || cmd == "findstr") {
        if (tokens.size() < 4) {
            emit_message(
                capture_output,
                result.output,
                cmd == "find" ? "usage: find <addr|symbol> <size> <hex-bytes...>"
                              : "usage: findstr <addr|symbol> <size> <text...>",
                true);
            return true;
        }
        std::uintptr_t address = 0;
        if (!resolve_address_or_error(session_, tokens[1], capture_output, result.output, address)) {
            return true;
        }
        std::uint64_t size = 0;
        if (!repl_detail::parse_u64(tokens[2], size)) {
            emit_message(capture_output, result.output, "invalid size.", true);
            return true;
        }

        std::vector<std::uint8_t> needle;
        if (cmd == "find") {
            if (!repl_detail::parse_hex_bytes(tokens, 3, needle)) {
                emit_message(capture_output, result.output, "invalid hex byte sequence.", true);
                return true;
            }
        } else {
            std::ostringstream text;
            for (std::size_t i = 3; i < tokens.size(); ++i) {
                if (i != 3) {
                    text << " ";
                }
                text << tokens[i];
            }
            const std::string pattern = text.str();
            needle.assign(pattern.begin(), pattern.end());
        }

        invoke_command(result, capture_output, [&]() {
            session_.find_memory(address, static_cast<std::size_t>(size), needle);
        });
        return true;
    }
    if (cmd == "patch") {
        if (tokens.size() < 3) {
            emit_message(capture_output, result.output, "usage: patch <addr|symbol> <hex-bytes...>", true);
            return true;
        }
        std::uintptr_t address = 0;
        if (!resolve_address_or_error(session_, tokens[1], capture_output, result.output, address)) {
            return true;
        }
        std::vector<std::uint8_t> bytes;
        if (!repl_detail::parse_hex_bytes(tokens, 2, bytes)) {
            emit_message(capture_output, result.output, "invalid hex byte sequence.", true);
            return true;
        }
        tui_memory_focus_ = address;
        invoke_command(result, capture_output, [&]() {
            session_.write_memory(address, bytes);
        });
        return true;
    }
    if (cmd == "disas" || cmd == "disassemble") {
        if (tokens.size() < 2 || tokens.size() > 3) {
            emit_message(capture_output, result.output, "usage: disas <addr|symbol> [count]", true);
            return true;
        }
        std::uintptr_t address = 0;
        if (!resolve_address_or_error(session_, tokens[1], capture_output, result.output, address)) {
            return true;
        }
        std::uint64_t count = 20;
        if (tokens.size() == 3 && !repl_detail::parse_u64(tokens[2], count)) {
            emit_message(capture_output, result.output, "invalid count.", true);
            return true;
        }
        tui_disasm_focus_ = address;
        tui_disasm_pinned_ = true;
        invoke_command(result, capture_output, [&]() {
            session_.disassemble(address, static_cast<std::size_t>(count));
        });
        return true;
    }
    if (cmd == "maps") {
        invoke_command(result, capture_output, [&]() {
            session_.print_maps();
        });
        return true;
    }
    if (cmd == "pid") {
        result.output = session_.is_active() ? std::to_string(session_.pid()) : "(none)";
        if (!capture_output) {
            std::cout << result.output << "\n";
        }
        return true;
    }
    if (cmd == "status") {
        std::ostringstream oss;
        if (!session_.is_active()) {
            oss << "[status] idle";
        } else {
            oss << "[status] pid=" << session_.pid() << " state=" << (session_.is_stopped() ? "stopped" : "running")
                << "\n";
            oss << "[status] tid=" << session_.active_tid() << "\n";
            oss << "[status] exe=" << session_.target_path() << "\n";
            oss << "[status] follow-fork=" <<
                (session_.follow_fork_mode() == PtraceSession::FollowForkMode::Child ? "child" : "parent") << "\n";
            oss << "[status] catch-syscall=" << (session_.catch_syscalls_enabled() ? "on" : "off") << "\n";
            const auto base = session_.executable_base();
            if (base.has_value()) {
                oss << "[status] base=0x" << std::hex << *base << std::dec;
            } else {
                oss << "[status] base=(unknown)";
            }
        }
        result.output = oss.str();
        if (!capture_output) {
            std::cout << result.output << "\n";
        }
        return true;
    }

    return false;
}

}  // namespace senri
