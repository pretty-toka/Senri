#include "senri/repl.hpp"

#include "repl_detail.hpp"

#include <functional>
#include <iostream>
#include <optional>
#include <sstream>
#include <string>

namespace senri {

namespace {

std::string capture_streams(const std::function<void()>& fn) {
    std::ostringstream out;
    std::ostringstream err;

    auto* old_out = std::cout.rdbuf(out.rdbuf());
    auto* old_err = std::cerr.rdbuf(err.rdbuf());
    try {
        fn();
    } catch (...) {
        std::cout.rdbuf(old_out);
        std::cerr.rdbuf(old_err);
        throw;
    }
    std::cout.rdbuf(old_out);
    std::cerr.rdbuf(old_err);

    std::string captured = out.str();
    if (!err.str().empty()) {
        if (!captured.empty() && captured.back() != '\n') {
            captured.push_back('\n');
        }
        captured += err.str();
    }
    return captured;
}

std::string trim_trailing_newlines(std::string value) {
    while (!value.empty() && (value.back() == '\n' || value.back() == '\r')) {
        value.pop_back();
    }
    return value;
}

void write_message(bool capture_output, std::string& output, const std::string& message, bool error) {
    output = message;
    if (!capture_output) {
        (error ? std::cerr : std::cout) << message << "\n";
    }
}

}  // namespace

void Repl::invoke_command(CommandResult& result, bool capture_output, const std::function<void()>& fn) const {
    if (capture_output) {
        result.output = trim_trailing_newlines(capture_streams(fn));
        return;
    }
    fn();
}

bool Repl::handle_info_command(const std::vector<std::string>& tokens, bool capture_output, CommandResult& result) {
    if (tokens.empty()) {
        return false;
    }

    const std::string& cmd = tokens[0];
    if (cmd != "info" && cmd != "i") {
        return false;
    }
    if (tokens.size() < 2) {
        write_message(capture_output, result.output, "usage: info <registers|breakpoints|watchpoints|threads|frame|proc>", true);
        return true;
    }

    const std::string& topic = tokens[1];
    if (topic == "registers" || topic == "regs" || topic == "r") {
        invoke_command(result, capture_output, [&]() {
            session_.print_registers();
        });
        return true;
    }
    if (topic == "breakpoints" || topic == "b") {
        invoke_command(result, capture_output, [&]() {
            session_.list_breakpoints();
        });
        return true;
    }
    if (topic == "watchpoints" || topic == "w") {
        invoke_command(result, capture_output, [&]() {
            session_.list_watchpoints();
        });
        return true;
    }
    if (topic == "threads" || topic == "t") {
        invoke_command(result, capture_output, [&]() {
            session_.list_threads();
        });
        return true;
    }
    if (topic == "proc" && tokens.size() >= 3 && (tokens[2] == "mappings" || tokens[2] == "map")) {
        invoke_command(result, capture_output, [&]() {
            session_.print_maps();
        });
        return true;
    }

    write_message(capture_output, result.output, "unknown info topic.", true);
    return true;
}

Repl::CommandResult Repl::execute_command(const std::string& line, bool capture_output) {
    CommandResult result;
    const auto tokens = repl_detail::split_tokens(line);
    if (tokens.empty()) {
        return result;
    }

    const std::string& cmd = tokens[0];
    if (cmd == "refresh") {
        write_message(capture_output, result.output, "[OK ] refreshed", false);
        return result;
    }
    if (cmd == "focus" || cmd == "mem") {
        if (tokens.size() != 2) {
            write_message(capture_output, result.output, "usage: focus <addr|symbol>", true);
            return result;
        }

        std::uintptr_t address = 0;
        if (!repl_detail::resolve_address_token(session_, tokens[1], address)) {
            write_message(capture_output, result.output, "invalid address/symbol.", true);
            return result;
        }

        tui_memory_focus_ = address;
        std::ostringstream oss;
        oss << "[OK ] memory focus <- 0x" << std::hex << address << std::dec;
        write_message(capture_output, result.output, oss.str(), false);
        return result;
    }

    if (handle_session_command(tokens, capture_output, result) ||
        handle_execution_command(tokens, capture_output, result) ||
        handle_breakpoint_command(tokens, capture_output, result) ||
        handle_delta_command(tokens, capture_output, result) ||
        handle_frame_command(tokens, capture_output, result) ||
        handle_inspect_command(tokens, capture_output, result) ||
        handle_info_command(tokens, capture_output, result)) {
        return result;
    }

    write_message(capture_output, result.output, "[ERR] unknown command: " + cmd, true);
    return result;
}

}  // namespace senri
