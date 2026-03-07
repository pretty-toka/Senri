#include "senri/repl.hpp"

#include "repl_detail.hpp"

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

}  // namespace

bool Repl::handle_session_command(const std::vector<std::string>& tokens, bool capture_output, CommandResult& result) {
    if (tokens.empty()) {
        return false;
    }

    const std::string& cmd = tokens[0];
    if (cmd == "quit" || cmd == "q" || cmd == "exit") {
        result.exit_requested = true;
        return true;
    }
    if (cmd == "help" || cmd == "h" || cmd == "?") {
        invoke_command(result, capture_output, [&]() {
            repl_detail::print_help();
        });
        return true;
    }
    if (cmd == "set" && tokens.size() >= 2 && tokens[1] == "args") {
        configured_args_.assign(tokens.begin() + 2, tokens.end());
        std::ostringstream oss;
        oss << "[OK ] args set";
        if (!configured_args_.empty()) {
            oss << " (";
            for (std::size_t i = 0; i < configured_args_.size(); ++i) {
                if (i != 0) {
                    oss << " ";
                }
                oss << configured_args_[i];
            }
            oss << ")";
        }
        emit_message(capture_output, result.output, oss.str(), false);
        return true;
    }
    if (cmd == "set" && tokens.size() >= 3 && tokens[1] == "follow-fork-mode") {
        const std::string mode = (tokens.size() == 4 && tokens[2] == "=") ? tokens[3] :
                                 (tokens.size() == 3 ? tokens[2] : std::string());
        if (mode == "parent") {
            invoke_command(result, capture_output, [&]() {
                session_.set_follow_fork_mode(PtraceSession::FollowForkMode::Parent);
            });
            return true;
        }
        if (mode == "child") {
            invoke_command(result, capture_output, [&]() {
                session_.set_follow_fork_mode(PtraceSession::FollowForkMode::Child);
            });
            return true;
        }
        emit_message(capture_output, result.output, "usage: set follow-fork-mode [=] <parent|child>", true);
        return true;
    }
    if (cmd == "thread") {
        if (tokens.size() != 2) {
            emit_message(capture_output, result.output, "usage: thread <tid>", true);
            return true;
        }
        std::uint64_t tid = 0;
        if (!repl_detail::parse_u64(tokens[1], tid)) {
            emit_message(capture_output, result.output, "invalid tid.", true);
            return true;
        }
        invoke_command(result, capture_output, [&]() {
            session_.select_thread(static_cast<std::int32_t>(tid));
        });
        return true;
    }
    if (cmd == "run" || cmd == "r") {
        std::string program;
        std::vector<std::string> args;
        if (tokens.size() >= 2) {
            program = tokens[1];
            args.assign(tokens.begin() + 2, tokens.end());
            configured_program_ = program;
            configured_args_ = args;
        } else {
            if (configured_program_.empty()) {
                emit_message(capture_output, result.output, "usage: run <path> [args...]", true);
                return true;
            }
            program = configured_program_;
            args = configured_args_;
        }

        invoke_command(result, capture_output, [&]() {
            session_.run(program, args);
        });
        selected_frame_index_ = 0;
        tui_stack_offset_bytes_ = 0;
        tui_disasm_focus_.reset();
        tui_disasm_pinned_ = false;
        tui_memory_focus_.reset();
        return true;
    }
    if (cmd == "start") {
        std::string program = configured_program_;
        std::vector<std::string> args = configured_args_;

        if (tokens.size() >= 2) {
            program = tokens[1];
            args.assign(tokens.begin() + 2, tokens.end());
            configured_program_ = program;
            configured_args_ = args;
        }
        if (program.empty()) {
            emit_message(capture_output, result.output, "usage: start <path> [args...]", true);
            return true;
        }

        invoke_command(result, capture_output, [&]() {
            if (!session_.run(program, args)) {
                return;
            }
            const auto main_address = session_.resolve_symbol("main");
            if (!main_address.has_value()) {
                return;
            }
            session_.until_address(*main_address);
        });
        selected_frame_index_ = 0;
        tui_stack_offset_bytes_ = 0;
        tui_disasm_focus_.reset();
        tui_disasm_pinned_ = false;
        tui_memory_focus_.reset();
        return true;
    }
    if (cmd == "attach") {
        if (tokens.size() != 2) {
            emit_message(capture_output, result.output, "usage: attach <pid>", true);
            return true;
        }
        std::uint64_t pid = 0;
        if (!repl_detail::parse_u64(tokens[1], pid)) {
            emit_message(capture_output, result.output, "invalid pid.", true);
            return true;
        }
        invoke_command(result, capture_output, [&]() {
            session_.attach(static_cast<std::int32_t>(pid));
        });
        selected_frame_index_ = 0;
        tui_stack_offset_bytes_ = 0;
        tui_disasm_focus_.reset();
        tui_disasm_pinned_ = false;
        tui_memory_focus_.reset();
        return true;
    }
    if (cmd == "detach") {
        invoke_command(result, capture_output, [&]() {
            session_.detach();
        });
        selected_frame_index_ = 0;
        tui_stack_offset_bytes_ = 0;
        tui_disasm_focus_.reset();
        tui_disasm_pinned_ = false;
        return true;
    }
    if (cmd == "kill") {
        invoke_command(result, capture_output, [&]() {
            session_.kill_target();
        });
        selected_frame_index_ = 0;
        tui_stack_offset_bytes_ = 0;
        tui_disasm_focus_.reset();
        tui_disasm_pinned_ = false;
        return true;
    }
    if (cmd == "catch" && tokens.size() >= 2 && tokens[1] == "syscall") {
        bool enabled = true;
        if (tokens.size() == 3) {
            if (tokens[2] == "on") {
                enabled = true;
            } else if (tokens[2] == "off") {
                enabled = false;
            } else {
                emit_message(capture_output, result.output, "usage: catch syscall [on|off]", true);
                return true;
            }
        }
        invoke_command(result, capture_output, [&]() {
            session_.set_catch_syscalls(enabled);
        });
        return true;
    }

    return false;
}

}  // namespace senri
