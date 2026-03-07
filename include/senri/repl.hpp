#pragma once

#include "senri/ptrace_session.hpp"

#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <vector>

namespace senri {

class Repl {
public:
    int run();

private:
    enum class TuiPane {
        Disassembly,
        Stack,
        Memory,
        Output,
    };

    struct CommandResult {
        bool exit_requested = false;
        std::string output;
    };

    PtraceSession session_;
    bool exit_requested_ = false;
    std::optional<std::uintptr_t> tui_memory_focus_;
    std::optional<std::uintptr_t> tui_disasm_focus_;
    bool tui_disasm_pinned_ = false;
    std::string tui_last_output_;
    std::string configured_program_;
    std::vector<std::string> configured_args_;
    std::size_t selected_frame_index_ = 0;
    std::ptrdiff_t tui_stack_offset_bytes_ = 0;
    TuiPane tui_active_pane_ = TuiPane::Disassembly;

    int run_cli();
    void run_tui();
    std::optional<std::string> read_command_line(const std::string& prompt) const;
    std::optional<std::string> read_tui_command_line(const std::string& prompt, bool& handled_shortcut);
    CommandResult execute_command(const std::string& line, bool capture_output);
    bool handle_tui_meta_command(const std::string& line);
    bool handle_tui_shortcut(const std::string& action);
    void cycle_tui_pane(int delta);
    bool scroll_tui_pane(TuiPane pane, std::ptrdiff_t direction, std::size_t count);
    const char* tui_pane_name(TuiPane pane) const;
    void invoke_command(CommandResult& result, bool capture_output, const std::function<void()>& fn) const;
    bool handle_session_command(const std::vector<std::string>& tokens, bool capture_output, CommandResult& result);
    bool handle_execution_command(const std::vector<std::string>& tokens, bool capture_output, CommandResult& result);
    bool handle_breakpoint_command(const std::vector<std::string>& tokens, bool capture_output, CommandResult& result);
    bool handle_delta_command(const std::vector<std::string>& tokens, bool capture_output, CommandResult& result);
    bool handle_inspect_command(const std::vector<std::string>& tokens, bool capture_output, CommandResult& result);
    bool handle_frame_command(const std::vector<std::string>& tokens, bool capture_output, CommandResult& result);
    bool handle_info_command(const std::vector<std::string>& tokens, bool capture_output, CommandResult& result);
};

}  // namespace senri
