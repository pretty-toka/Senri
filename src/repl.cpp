#include "senri/repl.hpp"

#include "repl_detail.hpp"
#include "repl_terminal.hpp"

#include <cstdint>
#include <functional>
#include <iostream>
#include <optional>
#include <sstream>
#include <string>
#include <vector>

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
    return out.str() + err.str();
}

std::vector<std::uintptr_t> parse_disassembly_addresses(const std::string& text) {
    std::vector<std::uintptr_t> addresses;
    std::istringstream iss(text);
    std::string line;
    while (std::getline(iss, line)) {
        if (line.rfind("0x", 0) != 0) {
            continue;
        }
        try {
            std::size_t parsed = 0;
            const auto value = static_cast<std::uintptr_t>(std::stoull(line, &parsed, 16));
            if (parsed > 2) {
                addresses.push_back(value);
            }
        } catch (...) {
        }
    }
    return addresses;
}

std::optional<std::uintptr_t> next_disasm_focus(
    PtraceSession& session,
    std::uintptr_t current_focus,
    std::ptrdiff_t direction,
    std::size_t count) {
    if (count == 0) {
        return current_focus;
    }

    std::uintptr_t probe = current_focus;
    if (direction < 0) {
        const std::uintptr_t rewind = static_cast<std::uintptr_t>(count * 16);
        probe = current_focus > rewind ? current_focus - rewind : 0;
    }

    const std::string dump = capture_streams([&]() {
        session.disassemble(probe, count + 16);
    });
    const auto addresses = parse_disassembly_addresses(dump);
    if (addresses.empty()) {
        return std::nullopt;
    }

    std::size_t index = 0;
    while (index + 1 < addresses.size() && addresses[index] < current_focus) {
        ++index;
    }
    if (addresses[index] > current_focus && index > 0) {
        --index;
    }

    if (direction > 0) {
        const std::size_t target = std::min(index + count, addresses.size() - 1);
        return addresses[target];
    }

    if (count > index) {
        return addresses.front();
    }
    return addresses[index - count];
}

}  // namespace

int Repl::run() {
    return run_cli();
}

int Repl::run_cli() {
    std::cout << "Senri debugger (Linux ptrace)\n";
    std::cout << "type `help` for commands.\n";

    while (true) {
        auto line = read_command_line(repl_detail::build_prompt(session_));
        if (!line.has_value()) {
            std::cout << "\n";
            break;
        }

        if (*line == "tui") {
            run_tui();
            if (exit_requested_) {
                break;
            }
            continue;
        }

        const CommandResult result = execute_command(*line, false);
        if (result.exit_requested) {
            break;
        }
    }

    return 0;
}

std::optional<std::string> Repl::read_command_line(const std::string& prompt) const {
    return repl_terminal::read_command_line(prompt, true);
}

std::optional<std::string> Repl::read_tui_command_line(const std::string& prompt, bool& handled_shortcut) {
    return repl_terminal::read_tui_command_line(prompt, handled_shortcut);
}

bool Repl::handle_tui_meta_command(const std::string& line) {
    const auto tokens = repl_detail::split_tokens(line);
    if (tokens.empty()) {
        return true;
    }

    const std::string& cmd = tokens[0];
    if (cmd == "refresh") {
        tui_last_output_ = "[OK ] refreshed";
        return true;
    }
    if (cmd == "focus" || cmd == "mem") {
        if (tokens.size() != 2) {
            tui_last_output_ = "[ERR] usage: focus <addr|symbol>";
            return true;
        }

        std::uintptr_t address = 0;
        if (!repl_detail::resolve_address_token(session_, tokens[1], address)) {
            tui_last_output_ = "[ERR] invalid address/symbol";
            return true;
        }

        tui_memory_focus_ = address;
        std::ostringstream oss;
        oss << "[OK ] memory focus <- 0x" << std::hex << address << std::dec;
        tui_last_output_ = oss.str();
        return true;
    }
    if (cmd == "scroll") {
        if (tokens.size() < 3 || tokens.size() > 4) {
            tui_last_output_ = "[ERR] usage: scroll <disasm|mem|stack> <up|down> [count]";
            return true;
        }

        std::uint64_t count = 1;
        if (tokens.size() == 4 && !repl_detail::parse_u64(tokens[3], count)) {
            tui_last_output_ = "[ERR] invalid scroll count";
            return true;
        }

        const std::intptr_t direction = (tokens[2] == "up" || tokens[2] == "left") ? -1 :
                                        (tokens[2] == "down" || tokens[2] == "right") ? 1 : 0;
        if (direction == 0) {
            tui_last_output_ = "[ERR] scroll direction must be up/down";
            return true;
        }

        if (tokens[1] == "disasm") {
            scroll_tui_pane(TuiPane::Disassembly, direction, static_cast<std::size_t>(count));
            return true;
        }
        if (tokens[1] == "mem") {
            scroll_tui_pane(TuiPane::Memory, direction, static_cast<std::size_t>(count));
            return true;
        }
        if (tokens[1] == "stack") {
            scroll_tui_pane(TuiPane::Stack, direction, static_cast<std::size_t>(count));
            return true;
        }

        tui_last_output_ = "[ERR] scroll target must be disasm|mem|stack";
        return true;
    }

    return false;
}

bool Repl::handle_tui_shortcut(const std::string& action) {
    if (action == "__tui_exit") {
        return false;
    }
    if (action == "__tui_refresh") {
        tui_last_output_ = "[OK ] refreshed";
        return true;
    }
    if (action == "__tui_focus_next") {
        cycle_tui_pane(1);
        return true;
    }
    if (action == "__tui_focus_prev") {
        cycle_tui_pane(-1);
        return true;
    }
    if (action == "__tui_scroll_up") {
        return scroll_tui_pane(tui_active_pane_, -1, 1);
    }
    if (action == "__tui_scroll_down") {
        return scroll_tui_pane(tui_active_pane_, 1, 1);
    }
    if (action == "__tui_page_up") {
        return scroll_tui_pane(tui_active_pane_, -1, 6);
    }
    if (action == "__tui_page_down") {
        return scroll_tui_pane(tui_active_pane_, 1, 6);
    }
    return true;
}

void Repl::cycle_tui_pane(int delta) {
    constexpr TuiPane kOrder[] = {
        TuiPane::Disassembly,
        TuiPane::Stack,
        TuiPane::Memory,
        TuiPane::Output,
    };

    std::size_t index = 0;
    for (; index < std::size(kOrder); ++index) {
        if (kOrder[index] == tui_active_pane_) {
            break;
        }
    }
    const int order_size = static_cast<int>(std::size(kOrder));
    const int next = (static_cast<int>(index) + delta + order_size) % order_size;
    tui_active_pane_ = kOrder[static_cast<std::size_t>(next)];

    std::ostringstream oss;
    oss << "[OK ] focus <- " << tui_pane_name(tui_active_pane_);
    tui_last_output_ = oss.str();
}

bool Repl::scroll_tui_pane(TuiPane pane, std::ptrdiff_t direction, std::size_t count) {
    switch (pane) {
        case TuiPane::Disassembly: {
            const auto rip = session_.current_instruction_pointer();
            if (!tui_disasm_focus_.has_value()) {
                tui_disasm_focus_ = rip;
            }
            if (tui_disasm_focus_.has_value()) {
                const auto next_focus = next_disasm_focus(session_, *tui_disasm_focus_, direction, count);
                if (next_focus.has_value()) {
                    tui_disasm_focus_ = *next_focus;
                    tui_disasm_pinned_ = true;
                }
            }
            tui_last_output_ = "[OK ] disassembly scrolled";
            return true;
        }
        case TuiPane::Memory:
            if (!tui_memory_focus_.has_value()) {
                tui_memory_focus_ = session_.current_instruction_pointer();
            }
            if (tui_memory_focus_.has_value()) {
                tui_memory_focus_ = static_cast<std::uintptr_t>(
                    static_cast<std::intptr_t>(*tui_memory_focus_) + direction * static_cast<std::intptr_t>(count * 16));
            }
            tui_last_output_ = "[OK ] memory scrolled";
            return true;
        case TuiPane::Stack:
            tui_stack_offset_bytes_ += direction * static_cast<std::ptrdiff_t>(count * 8);
            tui_last_output_ = "[OK ] stack scrolled";
            return true;
        case TuiPane::Output:
            tui_last_output_ = "[OK ] output pane is static";
            return true;
    }
    return true;
}

const char* Repl::tui_pane_name(TuiPane pane) const {
    switch (pane) {
        case TuiPane::Disassembly:
            return "disasm";
        case TuiPane::Stack:
            return "stack";
        case TuiPane::Memory:
            return "memory";
        case TuiPane::Output:
            return "output";
    }
    return "unknown";
}

}  // namespace senri
