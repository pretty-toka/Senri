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

}  // namespace

bool Repl::handle_delta_command(const std::vector<std::string>& tokens, bool capture_output, CommandResult& result) {
    if (tokens.empty() || tokens[0] != "delta") {
        return false;
    }

    if (tokens.size() == 1 || tokens[1] == "status") {
        invoke_command(result, capture_output, [&]() {
            session_.print_delta_status();
        });
        return true;
    }
    if (tokens[1] == "on" || tokens[1] == "off") {
        invoke_command(result, capture_output, [&]() {
            session_.set_delta_enabled(tokens[1] == "on");
        });
        return true;
    }
    if (tokens[1] == "show") {
        invoke_command(result, capture_output, [&]() {
            session_.print_last_delta();
        });
        return true;
    }
    if (tokens[1] == "regs") {
        if (tokens.size() != 3 || (tokens[2] != "on" && tokens[2] != "off")) {
            emit_message(capture_output, result.output, "usage: delta regs <on|off>", true);
            return true;
        }
        invoke_command(result, capture_output, [&]() {
            session_.set_delta_registers_enabled(tokens[2] == "on");
        });
        return true;
    }
    if (tokens[1] == "stack") {
        if (tokens.size() != 3) {
            emit_message(capture_output, result.output, "usage: delta stack <qword-count>", true);
            return true;
        }
        std::uint64_t words = 0;
        if (!repl_detail::parse_u64(tokens[2], words)) {
            emit_message(capture_output, result.output, "invalid delta stack count.", true);
            return true;
        }
        invoke_command(result, capture_output, [&]() {
            session_.set_delta_stack_words(static_cast<std::size_t>(words));
        });
        return true;
    }

    emit_message(capture_output, result.output, "usage: delta [status|on|off|show|regs <on|off>|stack <n>]", true);
    return true;
}

}  // namespace senri
