#include "senri/repl.hpp"

#include "repl_detail.hpp"

#include <iostream>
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

bool Repl::handle_execution_command(const std::vector<std::string>& tokens, bool capture_output, CommandResult& result) {
    if (tokens.empty()) {
        return false;
    }

    const std::string& cmd = tokens[0];
    if (cmd == "continue" || cmd == "c") {
        invoke_command(result, capture_output, [&]() {
            session_.continue_execution();
        });
        selected_frame_index_ = 0;
        tui_stack_offset_bytes_ = 0;
        tui_disasm_focus_.reset();
        tui_disasm_pinned_ = false;
        return true;
    }
    if (cmd == "si" || cmd == "stepi" || cmd == "s" || cmd == "step") {
        invoke_command(result, capture_output, [&]() {
            session_.single_step();
        });
        selected_frame_index_ = 0;
        tui_stack_offset_bytes_ = 0;
        tui_disasm_focus_.reset();
        tui_disasm_pinned_ = false;
        return true;
    }
    if (cmd == "next" || cmd == "ni" || cmd == "n") {
        invoke_command(result, capture_output, [&]() {
            session_.next_instruction();
        });
        selected_frame_index_ = 0;
        tui_stack_offset_bytes_ = 0;
        tui_disasm_focus_.reset();
        tui_disasm_pinned_ = false;
        return true;
    }
    if (cmd == "finish" || cmd == "f") {
        invoke_command(result, capture_output, [&]() {
            session_.finish_function();
        });
        selected_frame_index_ = 0;
        tui_stack_offset_bytes_ = 0;
        tui_disasm_focus_.reset();
        tui_disasm_pinned_ = false;
        return true;
    }
    if (cmd == "until" || cmd == "u") {
        if (tokens.size() != 2) {
            emit_message(capture_output, result.output, "usage: until <addr|symbol>", true);
            return true;
        }
        std::uintptr_t address = 0;
        if (!repl_detail::resolve_address_token(session_, tokens[1], address)) {
            emit_message(capture_output, result.output, "invalid address/symbol.", true);
            return true;
        }
        invoke_command(result, capture_output, [&]() {
            session_.until_address(address);
        });
        selected_frame_index_ = 0;
        tui_stack_offset_bytes_ = 0;
        tui_disasm_focus_ = address;
        tui_disasm_pinned_ = true;
        return true;
    }
    if (cmd == "syscall") {
        invoke_command(result, capture_output, [&]() {
            session_.continue_to_syscall();
        });
        selected_frame_index_ = 0;
        tui_stack_offset_bytes_ = 0;
        tui_disasm_focus_.reset();
        tui_disasm_pinned_ = false;
        return true;
    }

    return false;
}

}  // namespace senri
