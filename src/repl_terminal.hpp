#pragma once

#include <optional>
#include <string>

namespace senri::repl_terminal {

std::optional<std::string> read_command_line(const std::string& prompt, bool enable_run_completion);
std::optional<std::string> read_tui_command_line(const std::string& prompt, bool& handled_shortcut);

}  // namespace senri::repl_terminal
