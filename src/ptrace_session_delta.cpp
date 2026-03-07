#include "senri/ptrace_session.hpp"

#include "ptrace_session_detail.hpp"

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <iomanip>
#include <sstream>
#include <string_view>

#if defined(__linux__)
#include <sys/ptrace.h>
#include <sys/user.h>
#endif

namespace senri {

namespace {

struct DeltaRegSpec {
    const char* name;
    std::uint64_t PtraceSession::DeltaSnapshot::*field;
};

constexpr DeltaRegSpec kDeltaRegs[] = {
    {"RIP", &PtraceSession::DeltaSnapshot::rip},
    {"RSP", &PtraceSession::DeltaSnapshot::rsp},
    {"RBP", &PtraceSession::DeltaSnapshot::rbp},
    {"RAX", &PtraceSession::DeltaSnapshot::rax},
    {"RBX", &PtraceSession::DeltaSnapshot::rbx},
    {"RCX", &PtraceSession::DeltaSnapshot::rcx},
    {"RDX", &PtraceSession::DeltaSnapshot::rdx},
    {"RSI", &PtraceSession::DeltaSnapshot::rsi},
    {"RDI", &PtraceSession::DeltaSnapshot::rdi},
    {"R8 ", &PtraceSession::DeltaSnapshot::r8},
    {"R9 ", &PtraceSession::DeltaSnapshot::r9},
    {"R10", &PtraceSession::DeltaSnapshot::r10},
    {"R11", &PtraceSession::DeltaSnapshot::r11},
    {"R12", &PtraceSession::DeltaSnapshot::r12},
    {"R13", &PtraceSession::DeltaSnapshot::r13},
    {"R14", &PtraceSession::DeltaSnapshot::r14},
    {"R15", &PtraceSession::DeltaSnapshot::r15},
    {"EFL", &PtraceSession::DeltaSnapshot::eflags},
};

void append_delta_line(std::ostringstream& oss, bool& first, const std::string& line) {
    if (!first) {
        oss << "\n";
    }
    first = false;
    oss << line;
}

}  // namespace

bool PtraceSession::set_delta_enabled(bool enabled) {
    delta_enabled_ = enabled;
    last_delta_snapshot_ = {};

    if (enabled && is_active() && is_stopped()) {
        capture_delta_snapshot(last_delta_snapshot_);
        last_delta_report_ = "baseline captured";
    }

    std::ostringstream oss;
    oss << "delta " << (enabled ? "on" : "off");
    detail::log_out(detail::kTagOk, oss.str());
    return true;
}

bool PtraceSession::set_delta_registers_enabled(bool enabled) {
    delta_registers_enabled_ = enabled;
    std::ostringstream oss;
    oss << "delta regs " << (enabled ? "on" : "off");
    detail::log_out(detail::kTagOk, oss.str());
    return true;
}

bool PtraceSession::set_delta_stack_words(std::size_t words) {
    delta_stack_words_ = words;
    std::ostringstream oss;
    oss << "delta stack words <- " << words;
    detail::log_out(detail::kTagOk, oss.str());
    if (delta_enabled_ && is_active() && is_stopped()) {
        capture_delta_snapshot(last_delta_snapshot_);
        last_delta_report_ = "baseline captured";
    }
    return true;
}

bool PtraceSession::print_delta_status() const {
    std::ostringstream oss;
    oss << "delta: " << (delta_enabled_ ? "on" : "off")
        << " regs=" << (delta_registers_enabled_ ? "on" : "off")
        << " stack=" << delta_stack_words_;
    if (!last_delta_report_.empty()) {
        oss << "\nlast: " << last_delta_report_;
    }
    detail::log_out(detail::kTagOk, oss.str());
    return true;
}

bool PtraceSession::print_last_delta() const {
    if (last_delta_report_.empty()) {
        detail::log_out(detail::kTagOk, "no delta captured yet");
        return true;
    }
    detail::log_out(detail::kTagDelta, last_delta_report_);
    return true;
}

void PtraceSession::reset_delta_state() {
    last_delta_report_.clear();
    last_delta_snapshot_ = {};
}

bool PtraceSession::capture_delta_snapshot(DeltaSnapshot& snapshot) const {
#if defined(__linux__)
    if (!is_active() || !is_stopped()) {
        return false;
    }

    user_regs_struct regs {};
    if (ptrace(PTRACE_GETREGS, tracee_tid(), nullptr, &regs) == -1) {
        return false;
    }

    snapshot = {};
    snapshot.valid = true;
    snapshot.rip = regs.rip;
    snapshot.rsp = regs.rsp;
    snapshot.rbp = regs.rbp;
    snapshot.rax = regs.rax;
    snapshot.rbx = regs.rbx;
    snapshot.rcx = regs.rcx;
    snapshot.rdx = regs.rdx;
    snapshot.rsi = regs.rsi;
    snapshot.rdi = regs.rdi;
    snapshot.r8 = regs.r8;
    snapshot.r9 = regs.r9;
    snapshot.r10 = regs.r10;
    snapshot.r11 = regs.r11;
    snapshot.r12 = regs.r12;
    snapshot.r13 = regs.r13;
    snapshot.r14 = regs.r14;
    snapshot.r15 = regs.r15;
    snapshot.eflags = regs.eflags;

    snapshot.stack_words.clear();
    snapshot.stack_words.reserve(delta_stack_words_);
    for (std::size_t i = 0; i < delta_stack_words_; ++i) {
        const std::uintptr_t address = static_cast<std::uintptr_t>(snapshot.rsp + i * sizeof(std::uint64_t));
        errno = 0;
        const long word = ptrace(PTRACE_PEEKDATA, tracee_tid(), reinterpret_cast<void*>(address), nullptr);
        if (word == -1 && errno != 0) {
            break;
        }
        snapshot.stack_words.push_back(static_cast<std::uint64_t>(word));
    }
    return true;
#else
    (void)snapshot;
    return false;
#endif
}

std::string PtraceSession::build_delta_report(const DeltaSnapshot& previous, const DeltaSnapshot& current) const {
    std::ostringstream oss;
    bool first = true;

    if (delta_registers_enabled_) {
        for (const auto& spec : kDeltaRegs) {
            const std::uint64_t before = previous.*(spec.field);
            const std::uint64_t after = current.*(spec.field);
            if (before == after) {
                continue;
            }

            std::ostringstream line;
            line << std::left << std::setw(3) << spec.name << std::right << ": "
                 << detail::format_hex(before, 16) << " -> " << detail::format_hex(after, 16);
            append_delta_line(oss, first, line.str());
        }
    }

    const std::size_t stack_count = std::min(previous.stack_words.size(), current.stack_words.size());
    for (std::size_t i = 0; i < stack_count; ++i) {
        if (previous.stack_words[i] == current.stack_words[i]) {
            continue;
        }

        std::ostringstream line;
        line << "[rsp+0x" << std::hex << (i * sizeof(std::uint64_t)) << std::dec << "] "
             << detail::format_hex(previous.stack_words[i], 16) << " -> "
             << detail::format_hex(current.stack_words[i], 16);
        append_delta_line(oss, first, line.str());
    }

    if (first) {
        return "no tracked changes";
    }
    return oss.str();
}

void PtraceSession::record_stop_delta() {
    if (!delta_enabled_) {
        return;
    }

    DeltaSnapshot current {};
    if (!capture_delta_snapshot(current)) {
        return;
    }

    if (!last_delta_snapshot_.valid) {
        last_delta_snapshot_ = current;
        last_delta_report_ = "baseline captured";
        detail::log_out(detail::kTagDelta, last_delta_report_);
        return;
    }

    last_delta_report_ = build_delta_report(last_delta_snapshot_, current);
    last_delta_snapshot_ = current;
    detail::log_out(detail::kTagDelta, last_delta_report_);
}

}  // namespace senri
