#include "senri/repl.hpp"

#include "repl_detail.hpp"
#include "repl_tui_detail.hpp"

#include <algorithm>
#include <cstdint>
#include <functional>
#include <iomanip>
#include <iostream>
#include <optional>
#include <sstream>
#include <string>
#include <utility>
#include <vector>

#if defined(__linux__)
#include <sys/ioctl.h>
#include <unistd.h>
#endif

namespace senri {

namespace {

constexpr std::uintptr_t kDisasmContextBytes = 32;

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

std::pair<int, int> query_terminal_size() {
#if defined(__linux__)
    winsize ws {};
    if (ioctl(STDOUT_FILENO, TIOCGWINSZ, &ws) == 0 && ws.ws_col > 0 && ws.ws_row > 0) {
        return {static_cast<int>(ws.ws_col), static_cast<int>(ws.ws_row)};
    }
#endif
    return {120, 40};
}

bool use_color() {
#if defined(__linux__)
    return isatty(STDOUT_FILENO) != 0;
#else
    return false;
#endif
}

std::string paint(const std::string& text, const char* code) {
    if (!use_color()) {
        return text;
    }
    return std::string(code) + text + "\x1b[0m";
}

std::string border_color(const std::string& text) {
    return paint(text, "\x1b[38;5;110m");
}

std::string title_color(const std::string& text) {
    return paint(text, "\x1b[1;38;5;223m");
}

std::string output_color(const std::string& text) {
    return paint(text, "\x1b[38;5;252m");
}

std::string rip_color(const std::string& text) {
    return paint(text, "\x1b[1;48;5;24;38;5;231m");
}

std::string disasm_color(const std::string& text) {
    return paint(text, "\x1b[1;48;5;58;38;5;231m");
}

std::string focus_title_color(const std::string& text) {
    return paint(text, "\x1b[1;48;5;24;38;5;231m");
}

std::vector<std::string> split_lines(const std::string& text) {
    std::vector<std::string> lines;
    std::istringstream iss(text);
    std::string line;
    while (std::getline(iss, line)) {
        if (!line.empty() && line.back() == '\r') {
            line.pop_back();
        }
        lines.push_back(line);
    }
    if (lines.empty()) {
        lines.push_back({});
    }
    return lines;
}

std::string fit_line(const std::string& line, int width) {
    if (width <= 0) {
        return {};
    }
    if (static_cast<int>(line.size()) <= width) {
        return line + std::string(static_cast<std::size_t>(width - line.size()), ' ');
    }
    if (width <= 1) {
        return line.substr(0, static_cast<std::size_t>(width));
    }
    return line.substr(0, static_cast<std::size_t>(width - 1)) + "~";
}

std::vector<std::string> make_box(const std::string& title, const std::vector<std::string>& content, int width, int height) {
    std::vector<std::string> box;
    if (width < 4 || height < 3) {
        return box;
    }

    const int inner_width = width - 2;
    const int body_height = height - 2;

    std::string header = "+" + fit_line(" " + title + " ", inner_width) + "+";
    box.push_back(header);

    for (int i = 0; i < body_height; ++i) {
        std::string line;
        if (i < static_cast<int>(content.size())) {
            line = fit_line(content[static_cast<std::size_t>(i)], inner_width);
        } else {
            line = std::string(static_cast<std::size_t>(inner_width), ' ');
        }
        box.push_back("|" + line + "|");
    }

    box.push_back("+" + std::string(static_cast<std::size_t>(inner_width), '-') + "+");
    return box;
}

void colorize_box_frame(std::vector<std::string>& box) {
    if (box.empty()) {
        return;
    }
    box.front() = border_color(box.front());
    if (box.size() > 1) {
        box.back() = border_color(box.back());
    }
}

void colorize_box_title(std::vector<std::string>& box, bool active) {
    if (box.empty()) {
        return;
    }
    box.front() = active ? focus_title_color(box.front()) : title_color(box.front());
}

std::optional<std::size_t> find_content_line_index(const std::vector<std::string>& lines, const std::string& needle) {
    for (std::size_t i = 0; i < lines.size(); ++i) {
        if (lines[i].find(needle) != std::string::npos) {
            return i;
        }
    }
    return std::nullopt;
}

void highlight_box_content_index(
    std::vector<std::string>& box,
    std::optional<std::size_t> content_index,
    const std::function<std::string(const std::string&)>& painter) {
    if (!content_index.has_value()) {
        return;
    }
    const std::size_t box_index = *content_index + 1;
    if (box_index == 0 || box_index + 1 >= box.size()) {
        return;
    }
    box[box_index] = painter(box[box_index]);
}

std::vector<std::string> hjoin(const std::vector<std::string>& left, const std::vector<std::string>& right) {
    const std::size_t rows = std::max(left.size(), right.size());
    const std::size_t left_width = left.empty() ? 0 : left.front().size();
    const std::size_t right_width = right.empty() ? 0 : right.front().size();

    std::vector<std::string> out;
    out.reserve(rows);
    for (std::size_t i = 0; i < rows; ++i) {
        const std::string lhs = i < left.size() ? left[i] : std::string(left_width, ' ');
        const std::string rhs = i < right.size() ? right[i] : std::string(right_width, ' ');
        out.push_back(lhs + " " + rhs);
    }
    return out;
}

std::string basename_of(const std::string& path) {
    const std::size_t pos = path.find_last_of('/');
    if (pos == std::string::npos) {
        return path;
    }
    return path.substr(pos + 1);
}

std::string join_lines(const std::vector<std::string>& lines) {
    std::ostringstream oss;
    for (std::size_t i = 0; i < lines.size(); ++i) {
        oss << lines[i];
        if (i + 1 != lines.size()) {
            oss << "\n";
        }
    }
    return oss.str();
}

std::optional<std::string> capture_disassembly(PtraceSession& session, std::uintptr_t address, std::size_t count) {
    std::string output;
    const bool ok = [&]() {
        bool success = false;
        output = capture_streams([&]() {
            success = session.disassemble(address, count);
        });
        return success;
    }();

    if (!ok) {
        return std::nullopt;
    }
    return output;
}

std::optional<std::string> build_disassembly_view(
    PtraceSession& session,
    std::optional<std::uintptr_t> requested_start,
    std::optional<std::uintptr_t> current_rip,
    bool prefer_requested_start) {
    constexpr std::size_t kInstructionCount = 14;

    if (!requested_start.has_value()) {
        return std::nullopt;
    }

    if (prefer_requested_start || !current_rip.has_value()) {
        return capture_disassembly(session, *requested_start, kInstructionCount);
    }

    std::ostringstream rip_prefix;
    rip_prefix << "0x" << std::hex << std::setw(16) << std::setfill('0') << *current_rip;
    const std::string needle = rip_prefix.str();

    const std::uintptr_t start = *requested_start;
    const std::uintptr_t rip = *current_rip;
    for (std::uintptr_t candidate = start; candidate <= rip; ++candidate) {
        const auto view = capture_disassembly(session, candidate, kInstructionCount);
        if (!view.has_value()) {
            continue;
        }
        if (view->find(needle) != std::string::npos) {
            return view;
        }
    }

    return capture_disassembly(session, rip, kInstructionCount);
}

std::vector<std::string> crop_disassembly_lines(
    const std::vector<std::string>& lines,
    std::optional<std::uintptr_t> current_rip,
    int visible_rows) {
    if (lines.empty() || visible_rows <= 0) {
        return lines;
    }
    if (static_cast<int>(lines.size()) <= visible_rows) {
        return lines;
    }

    std::size_t anchor = 1;
    if (current_rip.has_value()) {
        std::ostringstream rip_addr;
        rip_addr << "0x" << std::hex << std::setw(16) << std::setfill('0') << *current_rip;
        const std::string needle = rip_addr.str();
        for (std::size_t i = 0; i < lines.size(); ++i) {
            if (lines[i].find(needle) != std::string::npos) {
                anchor = i;
                break;
            }
        }
    }

    const std::size_t header_rows = 1;
    const int body_rows = std::max(visible_rows - static_cast<int>(header_rows), 1);
    std::size_t start = header_rows;
    if (anchor > header_rows) {
        const std::size_t before = static_cast<std::size_t>(body_rows / 2);
        start = (anchor > before) ? (anchor - before) : header_rows;
    }

    const std::size_t max_start =
        lines.size() > static_cast<std::size_t>(body_rows) ? lines.size() - static_cast<std::size_t>(body_rows) : 0;
    if (start > max_start) {
        start = max_start;
    }
    if (start < header_rows) {
        start = header_rows;
    }

    std::vector<std::string> out;
    out.reserve(static_cast<std::size_t>(visible_rows));
    out.push_back(lines.front());
    for (std::size_t i = start; i < lines.size() && out.size() < static_cast<std::size_t>(visible_rows); ++i) {
        out.push_back(lines[i]);
    }
    return out;
}

}  // namespace

void Repl::run_tui() {
    tui_last_output_ =
        "keys: Tab/Shift-Tab or h/l switch pane, j/k scroll, J/K page, r refresh, q exit";

    while (true) {
        const auto [cols, rows] = query_terminal_size();
        const int safe_cols = std::max(cols, 90);
        const int safe_rows = std::max(rows, 28);
        const int top_height = 10;
        const int footer_height = 6;
        int body_height = safe_rows - top_height - footer_height - 3;
        if (body_height < 12) {
            body_height = 12;
        }
        const int disasm_height = body_height / 2;
        const int memory_height = body_height - disasm_height;
        const int left_width = std::max(36, safe_cols / 3);
        const int right_width = safe_cols - left_width - 1;

        std::vector<std::string> regs_lines;
        std::vector<std::string> info_lines;
        std::vector<std::string> disasm_lines;
        std::vector<std::string> memory_lines;
        std::vector<std::string> stack_lines;
        std::vector<std::string> footer_lines;
        std::optional<std::uintptr_t> current_rip;
        std::optional<std::size_t> regs_rip_index;
        std::optional<std::size_t> disasm_rip_index;

        if (!session_.is_active()) {
            regs_lines = split_lines("No active target.\nUse `run <path>` or `attach <pid>`.");
            info_lines = split_lines("State: idle\nCommand: tui exits this view");
            disasm_lines = split_lines("Disassembly is available after the target stops.");
            memory_lines = split_lines("Memory view is available after the target stops.");
            stack_lines = split_lines("Stack view is available after the target stops.");
        } else {
            std::ostringstream info;
            info << "pid   : " << session_.pid() << "\n";
            info << "tid   : " << session_.active_tid() << "\n";
            info << "state : " << (session_.is_stopped() ? "stopped" : "running") << "\n";
            info << "exe   : " << basename_of(session_.target_path()) << "\n";
            if (session_.executable_base().has_value()) {
                info << "base  : 0x" << std::hex << *session_.executable_base() << std::dec << "\n";
            } else {
                info << "base  : (unknown)\n";
            }
            info << "fork  : " << (session_.follow_fork_mode() == PtraceSession::FollowForkMode::Child ? "child" : "parent") << "\n";
            info << "sys   : " << (session_.catch_syscalls_enabled() ? "catch" : "off") << "\n";
            info << "frame : #" << selected_frame_index_ << "\n";
            info << "\n";
            info << capture_streams([&]() {
                session_.list_threads();
                session_.list_breakpoints();
                session_.list_watchpoints();
            });
            info_lines = split_lines(info.str());

            if (session_.is_stopped()) {
                current_rip = session_.current_instruction_pointer();
                regs_lines = split_lines(capture_streams([&]() {
                    session_.print_registers();
                }));

                if (!tui_disasm_focus_.has_value()) {
                    if (current_rip.has_value() && *current_rip > kDisasmContextBytes) {
                        tui_disasm_focus_ = *current_rip - kDisasmContextBytes;
                    } else {
                        tui_disasm_focus_ = current_rip;
                    }
                }
                std::optional<std::uintptr_t> disasm_address = tui_disasm_focus_;
                const bool prefer_requested_start = tui_disasm_pinned_;
                if (!disasm_address.has_value()) {
                    if (current_rip.has_value() && *current_rip > kDisasmContextBytes) {
                        disasm_address = *current_rip - kDisasmContextBytes;
                    } else {
                        disasm_address = current_rip;
                    }
                }
                if (disasm_address.has_value()) {
                    const auto disassembly_view =
                        build_disassembly_view(session_, disasm_address, current_rip, prefer_requested_start);
                    if (disassembly_view.has_value()) {
                        disasm_lines = split_lines(*disassembly_view);
                        if (!prefer_requested_start) {
                            disasm_lines = crop_disassembly_lines(disasm_lines, current_rip, disasm_height - 2);
                        }
                    } else {
                        disasm_lines = split_lines("Disassembly is not available at the current location.");
                    }
                } else {
                    disasm_lines = split_lines("Disassembly address is not available.");
                }

                if (!tui_memory_focus_.has_value()) {
                    tui_memory_focus_ = disasm_address;
                }
                if (tui_memory_focus_.has_value()) {
                    std::vector<std::uint8_t> bytes;
                    if (session_.read_memory(*tui_memory_focus_, 64, bytes)) {
                        memory_lines = split_lines(capture_streams([&]() {
                            repl_detail::print_memory_values(*tui_memory_focus_, bytes, 1);
                        }));
                    } else {
                        memory_lines = split_lines("Memory read failed at current focus.");
                    }
                } else {
                    memory_lines = split_lines("Memory focus is not set. Use `focus <addr|symbol>`.");
                }

                stack_lines = tui_detail::build_stack_lines(session_, tui_stack_offset_bytes_);
            } else {
                regs_lines = split_lines("Target is running.\nUse `c`, `si`, `ni`, or wait for a stop.");
                disasm_lines = split_lines("Disassembly refreshes when the target is stopped.");
                memory_lines = split_lines("Memory refreshes when the target is stopped.");
                stack_lines = split_lines("Stack refreshes when the target is stopped.");
            }
        }

        footer_lines = split_lines(tui_last_output_.empty() ? "No recent output." : tui_last_output_);

        std::vector<std::string> frame;
        std::ostringstream header;
        header << "Senri TUI | pane=" << tui_pane_name(tui_active_pane_)
               << " | keys: Tab h/l j/k J/K r q | commands still work";
        frame.push_back(title_color(fit_line(header.str(), safe_cols)));
        frame.push_back(border_color(std::string(static_cast<std::size_t>(safe_cols), '=')));

        if (current_rip.has_value()) {
            std::ostringstream rip_text;
            rip_text << "RIP " << "0x" << std::hex << std::setw(16) << std::setfill('0') << *current_rip;
            regs_rip_index = find_content_line_index(regs_lines, rip_text.str());

            std::ostringstream rip_addr;
            rip_addr << "0x" << std::hex << std::setw(16) << std::setfill('0') << *current_rip;
            disasm_rip_index = find_content_line_index(disasm_lines, rip_addr.str());
            if (disasm_rip_index.has_value()) {
                disasm_lines[*disasm_rip_index] = "> " + disasm_lines[*disasm_rip_index];
            }
        }

        auto regs_box = make_box("Registers", regs_lines, left_width, top_height);
        auto session_box = make_box("Session", info_lines, right_width, top_height);
        auto disasm_box = make_box("Disassembly", disasm_lines, safe_cols, disasm_height);
        const int stack_width = std::max(34, safe_cols / 3);
        const int memory_width = safe_cols - stack_width - 1;
        auto stack_box = make_box("Stack", stack_lines, stack_width, memory_height);
        auto memory_box = make_box("Memory", memory_lines, memory_width, memory_height);
        auto footer_box = make_box("Output", footer_lines, safe_cols, footer_height);

        colorize_box_frame(regs_box);
        colorize_box_frame(session_box);
        colorize_box_frame(disasm_box);
        colorize_box_frame(stack_box);
        colorize_box_frame(memory_box);
        colorize_box_frame(footer_box);
        colorize_box_title(regs_box, false);
        colorize_box_title(session_box, false);
        colorize_box_title(disasm_box, tui_active_pane_ == TuiPane::Disassembly);
        colorize_box_title(stack_box, tui_active_pane_ == TuiPane::Stack);
        colorize_box_title(memory_box, tui_active_pane_ == TuiPane::Memory);
        colorize_box_title(footer_box, tui_active_pane_ == TuiPane::Output);

        if (current_rip.has_value()) {
            highlight_box_content_index(regs_box, regs_rip_index, rip_color);
            highlight_box_content_index(disasm_box, disasm_rip_index, disasm_color);
        }

        if (footer_box.size() > 2) {
            footer_box[1] = output_color(footer_box[1]);
        }

        const auto top_row = hjoin(regs_box, session_box);
        const auto lower_row = hjoin(stack_box, memory_box);

        frame.insert(frame.end(), top_row.begin(), top_row.end());
        frame.insert(frame.end(), disasm_box.begin(), disasm_box.end());
        frame.insert(frame.end(), lower_row.begin(), lower_row.end());
        frame.insert(frame.end(), footer_box.begin(), footer_box.end());

        std::cout << "\x1b[2J\x1b[H";
        std::cout << join_lines(frame) << "\n";
        bool handled_shortcut = false;
        auto line = read_tui_command_line("tui> ", handled_shortcut);
        if (!line.has_value()) {
            std::cout << "\n";
            break;
        }

        if (handled_shortcut) {
            if (!handle_tui_shortcut(*line)) {
                std::cout << "\x1b[2J\x1b[H";
                break;
            }
            continue;
        }

        if (*line == "tui" || *line == "layout") {
            std::cout << "\x1b[2J\x1b[H";
            break;
        }
        if (handle_tui_meta_command(*line)) {
            continue;
        }

        const CommandResult result = execute_command(*line, true);
        tui_last_output_ = result.output.empty() ? "[OK ] command completed" : result.output;
        if (result.exit_requested) {
            exit_requested_ = true;
            std::cout << "\x1b[2J\x1b[H";
            break;
        }
    }
}

}  // namespace senri
