#include "senri/ptrace_session.hpp"

#include "ptrace_session_detail.hpp"

#include <cerrno>
#include <csignal>
#include <cstdio>
#include <cstring>
#include <sstream>
#include <vector>

#if defined(__linux__)
#include <sys/ptrace.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

namespace senri {

bool PtraceSession::run(const std::string& program, const std::vector<std::string>& args) {
#if defined(__linux__)
    if (is_active()) {
        detail::log_err("active session exists. use `detach` first");
        return false;
    }

    pid_t child = fork();
    if (child < 0) {
        std::ostringstream oss;
        oss << "fork failed: " << std::strerror(errno);
        detail::log_err(oss.str());
        return false;
    }

    if (child == 0) {
        if (ptrace(PTRACE_TRACEME, 0, nullptr, nullptr) == -1) {
            std::perror("[ERR] PTRACE_TRACEME");
            _exit(1);
        }

        std::vector<char*> argv;
        argv.reserve(args.size() + 2);
        argv.push_back(const_cast<char*>(program.c_str()));
        for (const std::string& arg : args) {
            argv.push_back(const_cast<char*>(arg.c_str()));
        }
        argv.push_back(nullptr);

        execvp(program.c_str(), argv.data());
        std::perror("[ERR] execvp");
        _exit(1);
    }

    int status = 0;
    if (waitpid(child, &status, 0) == -1) {
        std::ostringstream oss;
        oss << "waitpid failed: " << std::strerror(errno);
        detail::log_err(oss.str());
        return false;
    }
    if (!WIFSTOPPED(status)) {
        detail::log_err("target did not enter traced stop after exec");
        return false;
    }

    pid_ = static_cast<std::int32_t>(child);
    stopped_ = true;
    target_path_ = detail::read_proc_exe(pid_);
    if (target_path_.empty()) {
        target_path_ = program;
    }
    breakpoints_.clear();
    pending_breakpoint_.reset();
    symbol_cache_.clear();

    apply_ptrace_options(pid_);
    refresh_target_metadata();

    std::ostringstream oss;
    oss << "started pid " << pid_;
    if (is_pie_ && executable_base_.has_value()) {
        oss << " | PIE base " << detail::format_hex(*executable_base_);
    }
    detail::log_out(detail::kTagRun, oss.str());
    return true;
#else
    (void)program;
    (void)args;
    detail::log_err("ptrace session is only supported on Linux");
    return false;
#endif
}

bool PtraceSession::attach(std::int32_t pid) {
#if defined(__linux__)
    if (is_active()) {
        detail::log_err("active session exists. use `detach` first");
        return false;
    }
    if (pid <= 0) {
        detail::log_err("invalid pid");
        return false;
    }

    if (ptrace(PTRACE_ATTACH, static_cast<pid_t>(pid), nullptr, nullptr) == -1) {
        std::ostringstream oss;
        oss << "attach failed: " << std::strerror(errno);
        detail::log_err(oss.str());
        return false;
    }

    int status = 0;
    if (waitpid(static_cast<pid_t>(pid), &status, 0) == -1) {
        std::ostringstream oss;
        oss << "waitpid failed: " << std::strerror(errno);
        detail::log_err(oss.str());
        return false;
    }
    if (!WIFSTOPPED(status)) {
        detail::log_err("target did not stop after attach");
        return false;
    }

    pid_ = pid;
    stopped_ = true;
    breakpoints_.clear();
    pending_breakpoint_.reset();
    symbol_cache_.clear();
    target_path_ = detail::read_proc_exe(pid_);

    apply_ptrace_options(pid_);
    refresh_target_metadata();

    std::ostringstream oss;
    oss << "attached pid " << pid_;
    if (is_pie_ && executable_base_.has_value()) {
        oss << " | PIE base " << detail::format_hex(*executable_base_);
    }
    detail::log_out(detail::kTagRun, oss.str());
    return true;
#else
    (void)pid;
    detail::log_err("ptrace session is only supported on Linux");
    return false;
#endif
}

bool PtraceSession::detach() {
#if defined(__linux__)
    if (!is_active()) {
        detail::log_err("no active session");
        return false;
    }

    if (!stopped_) {
        if (kill(pid_, SIGSTOP) == -1) {
            std::ostringstream oss;
            oss << "failed to stop target before detach: " << std::strerror(errno);
            detail::log_err(oss.str());
            return false;
        }

        int status = 0;
        if (waitpid(pid_, &status, 0) == -1) {
            std::ostringstream oss;
            oss << "waitpid failed while stopping target: " << std::strerror(errno);
            detail::log_err(oss.str());
            return false;
        }
        stopped_ = WIFSTOPPED(status);
    }

    restore_all_breakpoints();
    if (ptrace(PTRACE_DETACH, pid_, nullptr, nullptr) == -1) {
        std::ostringstream oss;
        oss << "detach failed: " << std::strerror(errno);
        detail::log_err(oss.str());
        reset_state();
        return false;
    }

    detail::log_out(detail::kTagOk, "detached");
    reset_state();
    return true;
#else
    detail::log_err("ptrace session is only supported on Linux");
    return false;
#endif
}

}  // namespace senri
