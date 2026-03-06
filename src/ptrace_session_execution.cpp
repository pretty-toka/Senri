#include "senri/ptrace_session.hpp"

#include "ptrace_session_detail.hpp"

#include <cerrno>
#include <csignal>
#include <cstring>
#include <sstream>

#if defined(__linux__)
#include <sys/ptrace.h>
#include <sys/types.h>
#include <sys/user.h>
#include <sys/wait.h>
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
    long word = ptrace(PTRACE_PEEKDATA, pid_, reinterpret_cast<void*>(bp_address), nullptr);
    if (word == -1 && errno != 0) {
        std::ostringstream oss;
        oss << "failed to read breakpoint word: " << std::strerror(errno);
        detail::log_err(oss.str());
        return false;
    }
    long restored = (word & ~0xffL) | static_cast<long>(it->second);
    if (ptrace(PTRACE_POKEDATA, pid_, reinterpret_cast<void*>(bp_address), reinterpret_cast<void*>(restored)) == -1) {
        std::ostringstream oss;
        oss << "failed to restore instruction: " << std::strerror(errno);
        detail::log_err(oss.str());
        return false;
    }

    if (ptrace(PTRACE_SINGLESTEP, pid_, nullptr, nullptr) == -1) {
        std::ostringstream oss;
        oss << "single-step while stepping over breakpoint failed: " << std::strerror(errno);
        detail::log_err(oss.str());
        return false;
    }
    stopped_ = false;

    int status = 0;
    if (waitpid(pid_, &status, 0) == -1) {
        std::ostringstream oss;
        oss << "waitpid failed while stepping over breakpoint: " << std::strerror(errno);
        detail::log_err(oss.str());
        return false;
    }
    stopped_ = true;

    errno = 0;
    long current_word = ptrace(PTRACE_PEEKDATA, pid_, reinterpret_cast<void*>(bp_address), nullptr);
    if (current_word == -1 && errno != 0) {
        std::ostringstream oss;
        oss << "failed to re-arm breakpoint: " << std::strerror(errno);
        detail::log_err(oss.str());
        return false;
    }
    long rearmed = (current_word & ~0xffL) | 0xccL;
    if (ptrace(PTRACE_POKEDATA, pid_, reinterpret_cast<void*>(bp_address), reinterpret_cast<void*>(rearmed)) == -1) {
        std::ostringstream oss;
        oss << "failed to write int3: " << std::strerror(errno);
        detail::log_err(oss.str());
        return false;
    }

    pending_breakpoint_.reset();

    if (WIFSTOPPED(status) && WSTOPSIG(status) == SIGTRAP && (status >> 16) == 0) {
        return true;
    }
    return handle_wait_status(pid_, status);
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
    } else if (event == PTRACE_EVENT_EXIT) {
        oss << " (exit code hint " << msg << ")";
    }
    detail::log_out(detail::kTagEvent, oss.str());

    if (event == PTRACE_EVENT_EXEC && wait_pid == pid_) {
        breakpoints_.clear();
        pending_breakpoint_.reset();
        symbol_cache_.clear();
        refresh_target_metadata();

        std::ostringstream exec_oss;
        exec_oss << "exec detected; breakpoints cleared";
        if (is_pie_ && executable_base_.has_value()) {
            exec_oss << " | PIE base " << detail::format_hex(*executable_base_);
        }
        detail::log_out(detail::kTagEvent, exec_oss.str());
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

        if (wait_pid != pid_) {
            if (WIFSTOPPED(status)) {
                const int sig = WSTOPSIG(status);
                std::ostringstream oss;
                oss << "aux tid " << wait_pid << " stopped with signal " << sig << ", auto-continue";
                detail::log_out(detail::kTagEvent, oss.str());
                ptrace(PTRACE_CONT, wait_pid, nullptr, nullptr);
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
    if (sig != SIGTRAP) {
        std::ostringstream oss;
        oss << "stopped by signal " << sig;
        const char* sig_name = strsignal(sig);
        if (sig_name != nullptr) {
            oss << " (" << sig_name << ")";
        }
        detail::log_out(detail::kTagStop, oss.str());
        return true;
    }

    const unsigned int event = static_cast<unsigned int>(status >> 16);
    if (event != 0) {
        return handle_ptrace_event(wait_pid, event);
    }

    user_regs_struct regs {};
    if (ptrace(PTRACE_GETREGS, pid_, nullptr, &regs) == -1) {
        std::ostringstream oss;
        oss << "PTRACE_GETREGS failed: " << std::strerror(errno);
        detail::log_err(oss.str());
        return false;
    }

    const std::uintptr_t bp_candidate = static_cast<std::uintptr_t>(regs.rip - 1);
    if (breakpoints_.find(bp_candidate) != breakpoints_.end()) {
        regs.rip = bp_candidate;
        if (ptrace(PTRACE_SETREGS, pid_, nullptr, &regs) == -1) {
            std::ostringstream oss;
            oss << "PTRACE_SETREGS failed: " << std::strerror(errno);
            detail::log_err(oss.str());
            return false;
        }
        pending_breakpoint_ = bp_candidate;

        std::ostringstream oss;
        oss << "breakpoint hit at " << detail::format_hex(bp_candidate);
        detail::log_out(detail::kTagStop, oss.str());
        return true;
    }

    detail::log_out(detail::kTagStop, "stopped (SIGTRAP)");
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

    if (ptrace(PTRACE_CONT, pid_, nullptr, nullptr) == -1) {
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

    if (ptrace(PTRACE_SINGLESTEP, pid_, nullptr, nullptr) == -1) {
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

}  // namespace senri
