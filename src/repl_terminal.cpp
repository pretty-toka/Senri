#include "repl_terminal.hpp"

#include <algorithm>
#include <cctype>
#include <filesystem>
#include <iostream>
#include <string>
#include <vector>

#if defined(__linux__)
#include <termios.h>
#include <unistd.h>
#endif

namespace senri::repl_terminal {

namespace {

#if defined(__linux__)
class RawTerminalGuard {
public:
    RawTerminalGuard() {
        if (!isatty(STDIN_FILENO)) {
            return;
        }
        if (tcgetattr(STDIN_FILENO, &original_) != 0) {
            return;
        }

        termios raw = original_;
        raw.c_lflag &= static_cast<unsigned long>(~(ICANON | ECHO));
        raw.c_iflag &= static_cast<unsigned long>(~(IXON | ICRNL));
        raw.c_cc[VMIN] = 1;
        raw.c_cc[VTIME] = 0;
        if (tcsetattr(STDIN_FILENO, TCSAFLUSH, &raw) == 0) {
            active_ = true;
        }
    }

    ~RawTerminalGuard() {
        if (active_) {
            tcsetattr(STDIN_FILENO, TCSAFLUSH, &original_);
        }
    }

    RawTerminalGuard(const RawTerminalGuard&) = delete;
    RawTerminalGuard& operator=(const RawTerminalGuard&) = delete;

private:
    termios original_ {};
    bool active_ = false;
};

bool is_interactive_terminal() {
    return isatty(STDIN_FILENO) != 0 && isatty(STDOUT_FILENO) != 0;
}

void redraw_prompt(const std::string& prompt, const std::string& buffer) {
    std::cout << "\r\x1b[2K" << prompt << buffer << std::flush;
}

bool starts_with_command(const std::string& buffer, const std::string& command, std::size_t& arg_start) {
    std::size_t pos = 0;
    while (pos < buffer.size() && std::isspace(static_cast<unsigned char>(buffer[pos])) != 0) {
        ++pos;
    }
    if (buffer.compare(pos, command.size(), command) != 0) {
        return false;
    }
    pos += command.size();
    if (pos >= buffer.size()) {
        arg_start = pos;
        return true;
    }
    if (std::isspace(static_cast<unsigned char>(buffer[pos])) == 0) {
        return false;
    }
    while (pos < buffer.size() && std::isspace(static_cast<unsigned char>(buffer[pos])) != 0) {
        ++pos;
    }
    arg_start = pos;
    return true;
}

bool extract_run_fragment(const std::string& buffer, std::size_t& arg_start, std::string& fragment) {
    if (!starts_with_command(buffer, "r", arg_start) && !starts_with_command(buffer, "run", arg_start) &&
        !starts_with_command(buffer, "start", arg_start)) {
        return false;
    }
    fragment = buffer.substr(arg_start);
    return fragment.find(' ') == std::string::npos;
}

std::string common_prefix(const std::vector<std::string>& values) {
    if (values.empty()) {
        return {};
    }
    std::string prefix = values.front();
    for (std::size_t i = 1; i < values.size() && !prefix.empty(); ++i) {
        std::size_t len = 0;
        while (len < prefix.size() && len < values[i].size() && prefix[len] == values[i][len]) {
            ++len;
        }
        prefix.resize(len);
    }
    return prefix;
}

std::vector<std::string> complete_paths(const std::string& fragment) {
    namespace fs = std::filesystem;

    fs::path raw_path(fragment.empty() ? "." : fragment);
    fs::path directory = raw_path.has_parent_path() ? raw_path.parent_path() : fs::path(".");
    const std::string prefix = raw_path.has_parent_path() ? raw_path.filename().string() : fragment;
    const fs::path display_base = raw_path.has_parent_path() ? raw_path.parent_path() : fs::path();

    std::vector<std::string> matches;
    std::error_code ec;
    if (!fs::exists(directory, ec) || !fs::is_directory(directory, ec)) {
        return matches;
    }

    for (const auto& entry : fs::directory_iterator(directory, ec)) {
        if (ec) {
            break;
        }

        const std::string name = entry.path().filename().string();
        if (!prefix.empty() && name.rfind(prefix, 0) != 0) {
            continue;
        }

        fs::path display = display_base.empty() ? fs::path(name) : (display_base / name);
        std::string candidate = display.lexically_normal().string();
        if (fragment.rfind("./", 0) == 0 && candidate.rfind("./", 0) != 0) {
            candidate = "./" + candidate;
        } else if (fragment.rfind("../", 0) == 0 && candidate.rfind("../", 0) != 0) {
            candidate = "../" + candidate;
        }
        if (entry.is_directory(ec)) {
            candidate.push_back('/');
        }
        matches.push_back(candidate);
    }

    std::sort(matches.begin(), matches.end());
    return matches;
}

bool apply_tab_completion(std::string& buffer) {
    std::size_t arg_start = 0;
    std::string fragment;
    if (!extract_run_fragment(buffer, arg_start, fragment)) {
        return false;
    }

    const std::vector<std::string> matches = complete_paths(fragment);
    if (matches.empty()) {
        return false;
    }

    const std::string replacement = common_prefix(matches);
    if (replacement.empty()) {
        return false;
    }

    buffer = buffer.substr(0, arg_start) + replacement;
    return true;
}

std::optional<std::string> read_standard_line(const std::string& prompt) {
    std::cout << prompt;
    std::string line;
    if (!std::getline(std::cin, line)) {
        return std::nullopt;
    }
    return line;
}

bool handle_arrow_sequence(std::string& action) {
    char next = '\0';
    if (::read(STDIN_FILENO, &next, 1) <= 0) {
        return false;
    }
    if (next != '[') {
        return false;
    }

    char code = '\0';
    if (::read(STDIN_FILENO, &code, 1) <= 0) {
        return false;
    }

    switch (code) {
        case 'A':
            action = "__tui_scroll_up";
            return true;
        case 'B':
            action = "__tui_scroll_down";
            return true;
        case 'C':
            action = "__tui_focus_next";
            return true;
        case 'D':
            action = "__tui_focus_prev";
            return true;
        case '5': {
            char tilde = '\0';
            if (::read(STDIN_FILENO, &tilde, 1) > 0 && tilde == '~') {
                action = "__tui_page_up";
                return true;
            }
            return false;
        }
        case '6': {
            char tilde = '\0';
            if (::read(STDIN_FILENO, &tilde, 1) > 0 && tilde == '~') {
                action = "__tui_page_down";
                return true;
            }
            return false;
        }
        case 'Z':
            action = "__tui_focus_prev";
            return true;
        default:
            return false;
    }
}
#endif

}  // namespace

std::optional<std::string> read_command_line(const std::string& prompt, bool enable_run_completion) {
#if defined(__linux__)
    if (is_interactive_terminal()) {
        RawTerminalGuard guard;
        std::string buffer;
        redraw_prompt(prompt, buffer);

        while (true) {
            char ch = '\0';
            const ssize_t read_size = ::read(STDIN_FILENO, &ch, 1);
            if (read_size <= 0) {
                return std::nullopt;
            }

            if (ch == '\r' || ch == '\n') {
                std::cout << "\n";
                return buffer;
            }
            if (ch == 4) {
                if (buffer.empty()) {
                    return std::nullopt;
                }
                continue;
            }
            if (ch == '\t') {
                if (!enable_run_completion || !apply_tab_completion(buffer)) {
                    std::cout << '\a' << std::flush;
                }
                redraw_prompt(prompt, buffer);
                continue;
            }
            if (ch == 127 || ch == 8) {
                if (!buffer.empty()) {
                    buffer.pop_back();
                }
                redraw_prompt(prompt, buffer);
                continue;
            }
            if (std::isprint(static_cast<unsigned char>(ch)) != 0) {
                buffer.push_back(ch);
                redraw_prompt(prompt, buffer);
            }
        }
    }
#endif

    return read_standard_line(prompt);
}

std::optional<std::string> read_tui_command_line(const std::string& prompt, bool& handled_shortcut) {
    handled_shortcut = false;

#if defined(__linux__)
    if (is_interactive_terminal()) {
        RawTerminalGuard guard;
        std::string buffer;
        redraw_prompt(prompt, buffer);

        while (true) {
            char ch = '\0';
            const ssize_t read_size = ::read(STDIN_FILENO, &ch, 1);
            if (read_size <= 0) {
                return std::nullopt;
            }

            if (ch == '\r' || ch == '\n') {
                std::cout << "\n";
                return buffer;
            }
            if (ch == 4) {
                if (buffer.empty()) {
                    return std::nullopt;
                }
                continue;
            }
            if (ch == 27 && buffer.empty()) {
                std::string action;
                if (handle_arrow_sequence(action)) {
                    handled_shortcut = true;
                    std::cout << "\n";
                    return action;
                }
                continue;
            }
            if (buffer.empty()) {
                switch (ch) {
                    case '\t':
                        handled_shortcut = true;
                        std::cout << "\n";
                        return "__tui_focus_next";
                    case 'q':
                        handled_shortcut = true;
                        std::cout << "\n";
                        return "__tui_exit";
                    case 'r':
                        handled_shortcut = true;
                        std::cout << "\n";
                        return "__tui_refresh";
                    case 'h':
                        handled_shortcut = true;
                        std::cout << "\n";
                        return "__tui_focus_prev";
                    case 'l':
                        handled_shortcut = true;
                        std::cout << "\n";
                        return "__tui_focus_next";
                    case 'k':
                        handled_shortcut = true;
                        std::cout << "\n";
                        return "__tui_scroll_up";
                    case 'j':
                        handled_shortcut = true;
                        std::cout << "\n";
                        return "__tui_scroll_down";
                    case 'K':
                        handled_shortcut = true;
                        std::cout << "\n";
                        return "__tui_page_up";
                    case 'J':
                        handled_shortcut = true;
                        std::cout << "\n";
                        return "__tui_page_down";
                    default:
                        break;
                }
            }
            if (ch == 127 || ch == 8) {
                if (!buffer.empty()) {
                    buffer.pop_back();
                }
                redraw_prompt(prompt, buffer);
                continue;
            }
            if (std::isprint(static_cast<unsigned char>(ch)) != 0) {
                buffer.push_back(ch);
                redraw_prompt(prompt, buffer);
            }
        }
    }
#endif

    return read_standard_line(prompt);
}

}  // namespace senri::repl_terminal
