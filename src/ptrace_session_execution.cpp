#include "senri/ptrace_session.hpp"

#include "ptrace_session_detail.hpp"

#include <cstddef>
#include <cerrno>
#include <csignal>
#include <cstring>
#include <optional>
#include <sstream>
#include <vector>

#if defined(__linux__)
#include <sys/ptrace.h>
#include <sys/types.h>
#include <sys/user.h>
#include <sys/wait.h>
#endif

#if defined(SENRI_HAVE_CAPSTONE)
#include <capstone/capstone.h>
#endif

namespace senri {

bool PtraceSession::step_over_breakpoint_if_needed() {
#if defined(__linux__)
    if (!pending_breakpoint_.has_value()) {
        return true;
    }

    const std::uintptr_t bp_address = *pending_breakpoint_;
    auto it = breakpoints_.find(bp_address);
    if (it == breakpoints_.end()) {
        pending_breakpoint_.reset();
        return true;
    }

    errno = 0;
    long word = ptrace(PTRACE_PEEKDATA, tracee_tid(), reinterpret_cast<void*>(bp_address), nullptr);
    if (word == -1 && errno != 0) {
        std::ostringstream oss;
        oss << "failed to read breakpoint word: " << std::strerror(errno);
        detail::log_err(oss.str());
        return false;
    }
    long restored = (word & ~0xffL) | static_cast<long>(it->second);
    if (ptrace(PTRACE_POKEDATA, tracee_tid(), reinterpret_cast<void*>(bp_address), reinterpret_cast<void*>(restored)) == -1) {
        std::ostringstream oss;
        oss << "failed to restore instruction: " << std::strerror(errno);
        detail::log_err(oss.str());
        return false;
    }

    if (ptrace(PTRACE_SINGLESTEP, tracee_tid(), nullptr, nullptr) == -1) {
        std::ostringstream oss;
        oss << "single-step while stepping over breakpoint failed: " << std::strerror(errno);
        detail::log_err(oss.str());
        return false;
    }
    stopped_ = false;

    int status = 0;
    if (waitpid(tracee_tid(), &status, __WALL) == -1) {
        std::ostringstream oss;
        oss << "waitpid failed while stepping over breakpoint: " << std::strerror(errno);
        detail::log_err(oss.str());
        return false;
    }
    stopped_ = true;

    errno = 0;
    long current_word = ptrace(PTRACE_PEEKDATA, tracee_tid(), reinterpret_cast<void*>(bp_address), nullptr);
    if (current_word == -1 && errno != 0) {
        std::ostringstream oss;
        oss << "failed to re-arm breakpoint: " << std::strerror(errno);
        detail::log_err(oss.str());
        return false;
    }
    long rearmed = (current_word & ~0xffL) | 0xccL;
    if (ptrace(PTRACE_POKEDATA, tracee_tid(), reinterpret_cast<void*>(bp_address), reinterpret_cast<void*>(rearmed)) == -1) {
        std::ostringstream oss;
        oss << "failed to write int3: " << std::strerror(errno);
        detail::log_err(oss.str());
        return false;
    }

    pending_breakpoint_.reset();

    return handle_wait_status(tracee_tid(), status);
#else
    return false;
#endif
}

bool PtraceSession::handle_ptrace_event(std::int32_t wait_pid, unsigned int event) {
#if defined(__linux__)
    unsigned long msg = 0;
    if (ptrace(PTRACE_GETEVENTMSG, wait_pid, nullptr, &msg) == -1) {
        msg = 0;
    }

    std::ostringstream oss;
    oss << detail::ptrace_event_name(event) << " event on pid " << wait_pid;
    if (event == PTRACE_EVENT_FORK || event == PTRACE_EVENT_VFORK || event == PTRACE_EVENT_CLONE) {
        oss << " -> child tid " << msg;
        if (msg != 0) {
            traced_tids_.insert(static_cast<std::int32_t>(msg));
            apply_ptrace_options(static_cast<std::int32_t>(msg));
        }
    } else if (event == PTRACE_EVENT_EXIT) {
        oss << " (exit code hint " << msg << ")";
    }
    detail::log_out(detail::kTagEvent, oss.str());

    if ((event == PTRACE_EVENT_FORK || event == PTRACE_EVENT_VFORK) && msg != 0 &&
        follow_fork_mode_ == FollowForkMode::Child) {
        pid_ = static_cast<std::int32_t>(msg);
        active_tid_ = pid_;
        refresh_target_metadata();
        detail::log_out(detail::kTagEvent, "follow-fork-mode=child: switched active process");
    }

    if (event == PTRACE_EVENT_CLONE && msg != 0 && active_tid_ == wait_pid) {
        detail::log_out(detail::kTagEvent, "new thread traced");
    }

    if (event == PTRACE_EVENT_EXEC && wait_pid == pid_) {
        breakpoints_.clear();
        disabled_breakpoints_.clear();
        pending_breakpoint_.reset();
        temporary_breakpoints_.clear();
        breakpoint_conditions_.clear();
        symbol_cache_.clear();
        watchpoints_.clear();
        refresh_target_metadata();

        std::ostringstream exec_oss;
        exec_oss << "exec detected; breakpoints cleared";
        if (is_pie_ && executable_base_.has_value()) {
            exec_oss << " | PIE base " << detail::format_hex(*executable_base_);
        }
        detail::log_out(detail::kTagEvent, exec_oss.str());
    }
    if (event == PTRACE_EVENT_EXIT) {
        traced_tids_.erase(wait_pid);
        if (active_tid_ == wait_pid) {
            active_tid_ = pid_;
        }
    }
    return true;
#else
    (void)wait_pid;
    (void)event;
    return false;
#endif
}

bool PtraceSession::wait_for_stop(const char* action) {
#if defined(__linux__)
    while (true) {
        int status = 0;
        const pid_t wait_pid = waitpid(-1, &status, __WALL);
        if (wait_pid == -1) {
            std::ostringstream oss;
            oss << "waitpid failed after " << action << ": " << std::strerror(errno);
            detail::log_err(oss.str());
            return false;
        }

        if (wait_pid != tracee_tid()) {
            if (WIFEXITED(status) || WIFSIGNALED(status)) {
                traced_tids_.erase(static_cast<std::int32_t>(wait_pid));
                continue;
            }
            if (WIFSTOPPED(status)) {
                const int sig = WSTOPSIG(status);
                std::ostringstream oss;
                oss << "aux tid " << wait_pid << " stopped with signal " << sig << ", auto-continue";
                detail::log_out(detail::kTagEvent, oss.str());
                if (catch_syscalls_) {
                    ptrace(PTRACE_SYSCALL, wait_pid, nullptr, nullptr);
                } else {
                    ptrace(PTRACE_CONT, wait_pid, nullptr, nullptr);
                }
            }
            continue;
        }
        return handle_wait_status(static_cast<std::int32_t>(wait_pid), status);
    }
#else
    (void)action;
    return false;
#endif
}

bool PtraceSession::handle_wait_status(std::int32_t wait_pid, int status) {
#if defined(__linux__)
    if (WIFEXITED(status)) {
        std::ostringstream oss;
        oss << "target exited with code " << WEXITSTATUS(status);
        detail::log_out(detail::kTagStop, oss.str());
        reset_state();
        return true;
    }
    if (WIFSIGNALED(status)) {
        std::ostringstream oss;
        oss << "target terminated by signal " << WTERMSIG(status);
        detail::log_out(detail::kTagStop, oss.str());
        reset_state();
        return true;
    }
    if (!WIFSTOPPED(status)) {
        detail::log_err("unknown wait status");
        return false;
    }

    stopped_ = true;
    const int sig = WSTOPSIG(status);
    if (sig == (SIGTRAP | 0x80)) {
        user_regs_struct regs {};
        if (ptrace(PTRACE_GETREGS, tracee_tid(), nullptr, &regs) == -1) {
            detail::log_out(detail::kTagStop, "syscall stop");
            record_stop_delta();
            return true;
        }
        std::ostringstream oss;
        oss << "syscall stop (" << (syscall_stop_pending_exit_ ? "exit" : "entry") << ") nr=" << regs.orig_rax;
        detail::log_out(detail::kTagStop, oss.str());
        syscall_stop_pending_exit_ = !syscall_stop_pending_exit_;
        record_stop_delta();
        return true;
    }
    if (sig != SIGTRAP) {
        std::ostringstream oss;
        oss << "stopped by signal " << sig;
        const char* sig_name = strsignal(sig);
        if (sig_name != nullptr) {
            oss << " (" << sig_name << ")";
        }
        detail::log_out(detail::kTagStop, oss.str());
        record_stop_delta();
        return true;
    }

    const unsigned int event = static_cast<unsigned int>(status >> 16);
    if (event != 0) {
        const bool handled = handle_ptrace_event(wait_pid, event);
        if (handled) {
            record_stop_delta();
        }
        return handled;
    }

    user_regs_struct regs {};
    if (ptrace(PTRACE_GETREGS, tracee_tid(), nullptr, &regs) == -1) {
        std::ostringstream oss;
        oss << "PTRACE_GETREGS failed: " << std::strerror(errno);
        detail::log_err(oss.str());
        return false;
    }

    const std::uintptr_t bp_candidate = static_cast<std::uintptr_t>(regs.rip - 1);
    if (breakpoints_.find(bp_candidate) != breakpoints_.end()) {
        regs.rip = bp_candidate;
        if (ptrace(PTRACE_SETREGS, tracee_tid(), nullptr, &regs) == -1) {
            std::ostringstream oss;
            oss << "PTRACE_SETREGS failed: " << std::strerror(errno);
            detail::log_err(oss.str());
            return false;
        }
        pending_breakpoint_ = bp_candidate;

        if (!evaluate_breakpoint_condition(bp_candidate)) {
            std::ostringstream oss;
            oss << "condition false at " << detail::format_hex(bp_candidate) << ", auto-continue";
            detail::log_out(detail::kTagEvent, oss.str());
            return continue_execution();
        }

        std::ostringstream oss;
        oss << "breakpoint hit at " << detail::format_hex(bp_candidate);
        detail::log_out(detail::kTagStop, oss.str());

        if (temporary_breakpoints_.find(bp_candidate) != temporary_breakpoints_.end()) {
            const auto breakpoint = breakpoints_.find(bp_candidate);
            if (breakpoint != breakpoints_.end()) {
                write_breakpoint_byte(bp_candidate, breakpoint->second);
                breakpoints_.erase(breakpoint);
            }
            pending_breakpoint_.reset();
            temporary_breakpoints_.erase(bp_candidate);
            breakpoint_conditions_.erase(bp_candidate);
        }
        record_stop_delta();
        return true;
    }

    errno = 0;
    const auto dr6_offset =
        static_cast<long>(offsetof(user, u_debugreg) + sizeof(unsigned long long) * 6);
    const long dr6_value = ptrace(PTRACE_PEEKUSER, tracee_tid(), reinterpret_cast<void*>(dr6_offset), nullptr);
    if (!(dr6_value == -1 && errno != 0)) {
        const unsigned long triggered = static_cast<unsigned long>(dr6_value) & 0xfUL;
        if (triggered != 0) {
            for (int slot = 0; slot < 4; ++slot) {
                if ((triggered & (1UL << slot)) == 0) {
                    continue;
                }

                const auto watchpoint = find_watchpoint_by_slot(slot);
                if (!watchpoint.has_value()) {
                    continue;
                }

                std::ostringstream oss;
                oss << "watchpoint hit at " << detail::format_hex(watchpoint->address);
                oss << " size=" << watchpoint->size;
                detail::log_out(detail::kTagStop, oss.str());

                ptrace(PTRACE_POKEUSER, tracee_tid(), reinterpret_cast<void*>(dr6_offset), reinterpret_cast<void*>(0));
                record_stop_delta();
                return true;
            }
        }
    }

    detail::log_out(detail::kTagStop, "stopped (SIGTRAP)");
    record_stop_delta();
    return true;
#else
    (void)wait_pid;
    (void)status;
    return false;
#endif
}

bool PtraceSession::continue_execution() {
#if defined(__linux__)
    if (!ensure_stopped("continue")) {
        return false;
    }

    if (!step_over_breakpoint_if_needed()) {
        return false;
    }

    syscall_stop_pending_exit_ = false;
    const auto request = catch_syscalls_ ? PTRACE_SYSCALL : PTRACE_CONT;
    if (ptrace(request, tracee_tid(), nullptr, nullptr) == -1) {
        std::ostringstream oss;
        oss << "continue failed: " << std::strerror(errno);
        detail::log_err(oss.str());
        return false;
    }
    stopped_ = false;
    return wait_for_stop("continue");
#else
    detail::log_err("ptrace session is only supported on Linux");
    return false;
#endif
}

bool PtraceSession::single_step() {
#if defined(__linux__)
    if (!ensure_stopped("single-step")) {
        return false;
    }

    if (pending_breakpoint_.has_value()) {
        return step_over_breakpoint_if_needed();
    }

    if (ptrace(PTRACE_SINGLESTEP, tracee_tid(), nullptr, nullptr) == -1) {
        std::ostringstream oss;
        oss << "single-step failed: " << std::strerror(errno);
        detail::log_err(oss.str());
        return false;
    }
    stopped_ = false;
    return wait_for_stop("single-step");
#else
    detail::log_err("ptrace session is only supported on Linux");
    return false;
#endif
}

bool PtraceSession::write_breakpoint_byte(std::uintptr_t address, std::uint8_t byte_value) {
#if defined(__linux__)
    errno = 0;
    long word = ptrace(PTRACE_PEEKDATA, tracee_tid(), reinterpret_cast<void*>(address), nullptr);
    if (word == -1 && errno != 0) {
        std::ostringstream oss;
        oss << "failed to access " << detail::format_hex(address) << ": " << std::strerror(errno);
        detail::log_err(oss.str());
        return false;
    }

    const long patched = (word & ~0xffL) | static_cast<long>(byte_value);
    if (ptrace(PTRACE_POKEDATA, tracee_tid(), reinterpret_cast<void*>(address), reinterpret_cast<void*>(patched)) == -1) {
        std::ostringstream oss;
        oss << "failed to write " << detail::format_hex(address) << ": " << std::strerror(errno);
        detail::log_err(oss.str());
        return false;
    }
    return true;
#else
    (void)address;
    (void)byte_value;
    return false;
#endif
}

bool PtraceSession::rearm_breakpoint(std::uintptr_t address) {
#if defined(__linux__)
    if (breakpoints_.find(address) == breakpoints_.end()) {
        return true;
    }
    return write_breakpoint_byte(address, 0xcc);
#else
    (void)address;
    return false;
#endif
}

bool PtraceSession::suspend_pending_breakpoint(std::optional<std::uintptr_t>& suspended_breakpoint) {
#if defined(__linux__)
    suspended_breakpoint.reset();
    if (!pending_breakpoint_.has_value()) {
        return true;
    }

    const std::uintptr_t address = *pending_breakpoint_;
    const auto it = breakpoints_.find(address);
    if (it == breakpoints_.end()) {
        pending_breakpoint_.reset();
        return true;
    }

    if (!write_breakpoint_byte(address, it->second)) {
        return false;
    }

    suspended_breakpoint = address;
    pending_breakpoint_.reset();
    return true;
#else
    (void)suspended_breakpoint;
    return false;
#endif
}

bool PtraceSession::continue_to_address(std::uintptr_t address, const char* action) {
#if defined(__linux__)
    if (!ensure_stopped(action)) {
        return false;
    }

    std::optional<std::uintptr_t> suspended_breakpoint;
    if (!suspend_pending_breakpoint(suspended_breakpoint)) {
        return false;
    }

    const bool already_active = breakpoints_.find(address) != breakpoints_.end();
    const bool was_disabled = disabled_breakpoints_.find(address) != disabled_breakpoints_.end();
    bool owned_breakpoint = false;

    if (!already_active) {
        owned_breakpoint = true;
        if (was_disabled) {
            breakpoints_[address] = disabled_breakpoints_.at(address);
            disabled_breakpoints_.erase(address);
        } else {
            errno = 0;
            const long word = ptrace(PTRACE_PEEKDATA, tracee_tid(), reinterpret_cast<void*>(address), nullptr);
            if (word == -1 && errno != 0) {
                std::ostringstream oss;
                oss << action << " could not read " << detail::format_hex(address) << ": " << std::strerror(errno);
                detail::log_err(oss.str());
                if (suspended_breakpoint.has_value()) {
                    rearm_breakpoint(*suspended_breakpoint);
                    pending_breakpoint_ = *suspended_breakpoint;
                }
                return false;
            }
            breakpoints_[address] = static_cast<std::uint8_t>(word & 0xff);
        }

        temporary_breakpoints_.insert(address);
        if (!write_breakpoint_byte(address, 0xcc)) {
            temporary_breakpoints_.erase(address);
            if (was_disabled) {
                disabled_breakpoints_[address] = breakpoints_[address];
            }
            breakpoints_.erase(address);
            if (suspended_breakpoint.has_value()) {
                rearm_breakpoint(*suspended_breakpoint);
                pending_breakpoint_ = *suspended_breakpoint;
            }
            return false;
        }
    }

    bool ok = true;
    syscall_stop_pending_exit_ = false;
    const auto request = catch_syscalls_ ? PTRACE_SYSCALL : PTRACE_CONT;
    if (ptrace(request, tracee_tid(), nullptr, nullptr) == -1) {
        std::ostringstream oss;
        oss << action << " failed: " << std::strerror(errno);
        detail::log_err(oss.str());
        ok = false;
    } else {
        stopped_ = false;
        ok = wait_for_stop(action);
    }

    if (is_active()) {
        if (owned_breakpoint) {
            if (breakpoints_.find(address) != breakpoints_.end()) {
                if (pending_breakpoint_.has_value() && *pending_breakpoint_ == address) {
                    pending_breakpoint_.reset();
                }
                write_breakpoint_byte(address, breakpoints_.at(address));
                if (was_disabled) {
                    disabled_breakpoints_[address] = breakpoints_.at(address);
                }
                breakpoints_.erase(address);
            }
            temporary_breakpoints_.erase(address);
        }

        if (suspended_breakpoint.has_value() && breakpoints_.find(*suspended_breakpoint) != breakpoints_.end()) {
            rearm_breakpoint(*suspended_breakpoint);
        }
    }

    return ok;
#else
    (void)address;
    (void)action;
    return false;
#endif
}

bool PtraceSession::decode_instruction(std::uintptr_t address, std::size_t& instruction_size, bool& is_call) const {
    instruction_size = 0;
    is_call = false;

#if defined(__linux__) && defined(SENRI_HAVE_CAPSTONE)
    std::vector<std::uint8_t> bytes;
    bytes.reserve(16);
    for (std::size_t offset = 0; offset < 16; offset += sizeof(long)) {
        errno = 0;
        const long word = ptrace(PTRACE_PEEKDATA, tracee_tid(), reinterpret_cast<void*>(address + offset), nullptr);
        if (word == -1 && errno != 0) {
            return false;
        }

        const std::size_t chunk = std::min(sizeof(long), static_cast<std::size_t>(16) - offset);
        for (std::size_t i = 0; i < chunk; ++i) {
            bytes.push_back(static_cast<std::uint8_t>((static_cast<unsigned long>(word) >> (8 * i)) & 0xffUL));
        }
    }

    const auto breakpoint = breakpoints_.find(address);
    if (breakpoint != breakpoints_.end() && !bytes.empty()) {
        bytes[0] = breakpoint->second;
    }

    csh handle = 0;
    if (cs_open(CS_ARCH_X86, CS_MODE_64, &handle) != CS_ERR_OK) {
        return false;
    }
    cs_option(handle, CS_OPT_SYNTAX, CS_OPT_SYNTAX_INTEL);
    cs_option(handle, CS_OPT_DETAIL, CS_OPT_OFF);

    cs_insn* insn = nullptr;
    const size_t count = cs_disasm(handle, bytes.data(), bytes.size(), address, 1, &insn);
    if (count == 0) {
        cs_close(&handle);
        return false;
    }

    instruction_size = insn[0].size;
    const std::string mnemonic = insn[0].mnemonic;
    is_call = mnemonic == "call";

    cs_free(insn, count);
    cs_close(&handle);
    return true;
#else
    (void)address;
    return false;
#endif
}

bool PtraceSession::next_instruction() {
#if defined(__linux__)
    if (!ensure_stopped("next")) {
        return false;
    }

    user_regs_struct regs {};
    if (ptrace(PTRACE_GETREGS, tracee_tid(), nullptr, &regs) == -1) {
        std::ostringstream oss;
        oss << "PTRACE_GETREGS failed: " << std::strerror(errno);
        detail::log_err(oss.str());
        return false;
    }

    std::size_t instruction_size = 0;
    bool is_call = false;
    if (!decode_instruction(static_cast<std::uintptr_t>(regs.rip), instruction_size, is_call) || instruction_size == 0) {
        return single_step();
    }

    if (!is_call) {
        return single_step();
    }

    return continue_to_address(static_cast<std::uintptr_t>(regs.rip) + instruction_size, "next");
#else
    detail::log_err("ptrace session is only supported on Linux");
    return false;
#endif
}

bool PtraceSession::finish_function() {
#if defined(__linux__)
    if (!ensure_stopped("finish")) {
        return false;
    }

    user_regs_struct regs {};
    if (ptrace(PTRACE_GETREGS, tracee_tid(), nullptr, &regs) == -1) {
        std::ostringstream oss;
        oss << "PTRACE_GETREGS failed: " << std::strerror(errno);
        detail::log_err(oss.str());
        return false;
    }

    std::vector<std::uint8_t> bytes;
    if (!read_memory(static_cast<std::uintptr_t>(regs.rsp), sizeof(std::uint64_t), bytes) ||
        bytes.size() < sizeof(std::uint64_t)) {
        detail::log_err("could not read return address from stack");
        return false;
    }

    std::uint64_t return_address = 0;
    for (std::size_t i = 0; i < sizeof(std::uint64_t); ++i) {
        return_address |= static_cast<std::uint64_t>(bytes[i]) << (8 * i);
    }
    if (return_address == 0) {
        detail::log_err("current frame has a null return address");
        return false;
    }

    return continue_to_address(static_cast<std::uintptr_t>(return_address), "finish");
#else
    detail::log_err("ptrace session is only supported on Linux");
    return false;
#endif
}

bool PtraceSession::until_address(std::uintptr_t address) {
#if defined(__linux__)
    return continue_to_address(address, "until");
#else
    (void)address;
    detail::log_err("ptrace session is only supported on Linux");
    return false;
#endif
}

}  // namespace senri
