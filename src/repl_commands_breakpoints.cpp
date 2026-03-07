#include "senri/repl.hpp"

#include "repl_detail.hpp"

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

bool resolve_breakpoint_address(
    PtraceSession& session,
    const std::vector<std::string>& tokens,
    std::size_t index,
    bool capture_output,
    std::string& output,
    std::uintptr_t& address) {
    if (!repl_detail::resolve_address_token(session, tokens[index], address)) {
        emit_message(capture_output, output, "cannot resolve address/symbol: " + tokens[index], true);
        return false;
    }
    return true;
}

}  // namespace

bool Repl::handle_breakpoint_command(const std::vector<std::string>& tokens, bool capture_output, CommandResult& result) {
    if (tokens.empty()) {
        return false;
    }

    const std::string& cmd = tokens[0];
    if (cmd == "b" || cmd == "break" || cmd == "tbreak" || cmd == "tb") {
        if (tokens.size() != 2) {
            emit_message(capture_output, result.output, "usage: break <addr|symbol>", true);
            return true;
        }
        std::uintptr_t address = 0;
        if (!resolve_breakpoint_address(session_, tokens, 1, capture_output, result.output, address)) {
            return true;
        }
        const bool temporary = (cmd == "tbreak" || cmd == "tb");
        invoke_command(result, capture_output, [&]() {
            session_.add_breakpoint(address, temporary);
        });
        return true;
    }
    if (cmd == "del" || cmd == "delete") {
        if (tokens.size() != 2) {
            emit_message(capture_output, result.output, "usage: del <addr|symbol>", true);
            return true;
        }
        std::uintptr_t address = 0;
        if (!resolve_breakpoint_address(session_, tokens, 1, capture_output, result.output, address)) {
            return true;
        }
        invoke_command(result, capture_output, [&]() {
            session_.remove_breakpoint(address);
        });
        return true;
    }
    if (cmd == "enable" || cmd == "disable") {
        if (tokens.size() != 2) {
            emit_message(capture_output, result.output, std::string("usage: ") + cmd + " <addr|symbol>", true);
            return true;
        }
        std::uintptr_t address = 0;
        if (!resolve_breakpoint_address(session_, tokens, 1, capture_output, result.output, address)) {
            return true;
        }
        const bool enabled = (cmd == "enable");
        invoke_command(result, capture_output, [&]() {
            session_.set_breakpoint_enabled(address, enabled);
        });
        return true;
    }
    if (cmd == "condition") {
        if (tokens.size() < 3) {
            emit_message(capture_output, result.output, "usage: condition <addr|symbol> <expr|clear>", true);
            return true;
        }
        std::uintptr_t address = 0;
        if (!resolve_breakpoint_address(session_, tokens, 1, capture_output, result.output, address)) {
            return true;
        }
        std::ostringstream expr;
        for (std::size_t i = 2; i < tokens.size(); ++i) {
            if (i != 2) {
                expr << " ";
            }
            expr << tokens[i];
        }
        const std::string expression = (expr.str() == "clear") ? std::string() : expr.str();
        invoke_command(result, capture_output, [&]() {
            session_.set_breakpoint_condition(address, expression);
        });
        return true;
    }
    if (cmd == "bl") {
        invoke_command(result, capture_output, [&]() {
            session_.list_breakpoints();
        });
        return true;
    }
    if (cmd == "watch" || cmd == "awatch" || cmd == "rwatch") {
        if (tokens.size() < 2 || tokens.size() > 3) {
            emit_message(capture_output, result.output, "usage: watch|awatch|rwatch <addr|symbol> [size]", true);
            return true;
        }
        std::uintptr_t address = 0;
        if (!resolve_breakpoint_address(session_, tokens, 1, capture_output, result.output, address)) {
            return true;
        }
        std::uint64_t size = 1;
        if (tokens.size() == 3 && !repl_detail::parse_u64(tokens[2], size)) {
            emit_message(capture_output, result.output, "invalid watchpoint size.", true);
            return true;
        }
        if (cmd == "rwatch" && !capture_output) {
            std::cout << "[EVT] x86_64 debug registers do not support read-only traps; using access watchpoint\n";
        } else if (cmd == "rwatch" && capture_output) {
            result.output = "[EVT] x86_64 debug registers do not support read-only traps; using access watchpoint";
        }
        const bool write_only = (cmd == "watch");
        invoke_command(result, capture_output, [&]() {
            session_.add_watchpoint(address, static_cast<std::size_t>(size), write_only);
        });
        return true;
    }
    if (cmd == "delw") {
        if (tokens.size() != 2) {
            emit_message(capture_output, result.output, "usage: delw <addr|symbol>", true);
            return true;
        }
        std::uintptr_t address = 0;
        if (!resolve_breakpoint_address(session_, tokens, 1, capture_output, result.output, address)) {
            return true;
        }
        invoke_command(result, capture_output, [&]() {
            session_.remove_watchpoint(address);
        });
        return true;
    }
    if (cmd == "wl") {
        invoke_command(result, capture_output, [&]() {
            session_.list_watchpoints();
        });
        return true;
    }

    return false;
}

}  // namespace senri
