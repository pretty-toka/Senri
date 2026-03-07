#include "senri/repl.hpp"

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

bool load_frames(PtraceSession& session, std::vector<PtraceSession::StackFrame>& frames) {
    return session.collect_backtrace(frames);
}

std::string render_frame_line(const PtraceSession::StackFrame& frame, bool selected) {
    std::ostringstream oss;
    oss << (selected ? "*" : " ") << "#" << frame.index << "  " << frame.description;
    return oss.str();
}

std::string render_frame_info(const PtraceSession::StackFrame& frame) {
    std::ostringstream oss;
    oss << "frame #" << frame.index << "\n";
    oss << "  pc  = 0x" << std::hex << frame.instruction_pointer << std::dec << "\n";
    oss << "  fp  = 0x" << std::hex << frame.frame_pointer << std::dec << "\n";
    oss << "  sp  = 0x" << std::hex << frame.stack_pointer << std::dec << "\n";
    if (frame.return_address.has_value()) {
        oss << "  ret = 0x" << std::hex << *frame.return_address << std::dec << "\n";
    } else {
        oss << "  ret = (current frame)\n";
    }
    oss << "  at  " << frame.description;
    return oss.str();
}

bool parse_optional_count(const std::vector<std::string>& tokens, std::size_t index, std::size_t& count) {
    if (tokens.size() <= index) {
        count = 1;
        return true;
    }
    try {
        std::size_t parsed = 0;
        count = static_cast<std::size_t>(std::stoull(tokens[index], &parsed, 0));
        return parsed == tokens[index].size();
    } catch (...) {
        return false;
    }
}

}  // namespace

bool Repl::handle_frame_command(const std::vector<std::string>& tokens, bool capture_output, CommandResult& result) {
    if (tokens.empty()) {
        return false;
    }

    const std::string& cmd = tokens[0];
    if (cmd == "bt" || cmd == "backtrace") {
        std::vector<PtraceSession::StackFrame> frames;
        if (!load_frames(session_, frames)) {
            return true;
        }

        std::ostringstream oss;
        for (const auto& frame : frames) {
            oss << render_frame_line(frame, frame.index == selected_frame_index_) << "\n";
        }
        result.output = oss.str();
        if (!capture_output) {
            std::cout << result.output;
        }
        return true;
    }

    if (cmd == "frame") {
        std::vector<PtraceSession::StackFrame> frames;
        if (!load_frames(session_, frames)) {
            return true;
        }
        if (frames.empty()) {
            emit_message(capture_output, result.output, "no frames available.", true);
            return true;
        }

        if (tokens.size() == 2) {
            try {
                const std::size_t index = static_cast<std::size_t>(std::stoull(tokens[1], nullptr, 0));
                if (index >= frames.size()) {
                    emit_message(capture_output, result.output, "frame index out of range.", true);
                    return true;
                }
                selected_frame_index_ = index;
            } catch (...) {
                emit_message(capture_output, result.output, "invalid frame index.", true);
                return true;
            }
        } else if (selected_frame_index_ >= frames.size()) {
            selected_frame_index_ = 0;
        }

        result.output = render_frame_info(frames[selected_frame_index_]);
        if (!capture_output) {
            std::cout << result.output << "\n";
        }
        return true;
    }

    if (cmd == "up" || cmd == "down") {
        std::vector<PtraceSession::StackFrame> frames;
        if (!load_frames(session_, frames)) {
            return true;
        }
        if (frames.empty()) {
            emit_message(capture_output, result.output, "no frames available.", true);
            return true;
        }

        std::size_t amount = 1;
        if (!parse_optional_count(tokens, 1, amount)) {
            emit_message(capture_output, result.output, "invalid frame count.", true);
            return true;
        }

        if (selected_frame_index_ >= frames.size()) {
            selected_frame_index_ = 0;
        }

        if (cmd == "up") {
            selected_frame_index_ = std::min(selected_frame_index_ + amount, frames.size() - 1);
        } else {
            selected_frame_index_ = (amount > selected_frame_index_) ? 0 : (selected_frame_index_ - amount);
        }

        result.output = render_frame_info(frames[selected_frame_index_]);
        if (!capture_output) {
            std::cout << result.output << "\n";
        }
        return true;
    }

    if ((cmd == "info" || cmd == "i") && tokens.size() >= 2 && tokens[1] == "frame") {
        std::vector<PtraceSession::StackFrame> frames;
        if (!load_frames(session_, frames)) {
            return true;
        }
        if (frames.empty()) {
            emit_message(capture_output, result.output, "no frames available.", true);
            return true;
        }
        if (selected_frame_index_ >= frames.size()) {
            selected_frame_index_ = 0;
        }
        result.output = render_frame_info(frames[selected_frame_index_]);
        if (!capture_output) {
            std::cout << result.output << "\n";
        }
        return true;
    }

    return false;
}

}  // namespace senri
