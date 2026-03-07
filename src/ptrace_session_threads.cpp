#include "senri/ptrace_session.hpp"

#include "ptrace_session_detail.hpp"

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <filesystem>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

#if defined(__linux__)
#include <sys/ptrace.h>
#endif

namespace senri {

namespace {

std::vector<std::int32_t> enumerate_threads(std::int32_t pid) {
    namespace fs = std::filesystem;
    std::vector<std::int32_t> tids;
    if (pid <= 0) {
        return tids;
    }

    std::error_code ec;
    const fs::path task_dir = fs::path("/proc") / std::to_string(pid) / "task";
    if (!fs::exists(task_dir, ec)) {
        return tids;
    }

    for (const auto& entry : fs::directory_iterator(task_dir, ec)) {
        if (ec) {
            break;
        }
        try {
            tids.push_back(static_cast<std::int32_t>(std::stol(entry.path().filename().string())));
        } catch (...) {
        }
    }

    std::sort(tids.begin(), tids.end());
    return tids;
}

}  // namespace

bool PtraceSession::list_threads() const {
    if (!is_active()) {
        detail::log_err("no active session");
        return false;
    }

    const auto tids = enumerate_threads(pid_);
    if (tids.empty()) {
        detail::log_err("could not enumerate threads");
        return false;
    }

    detail::log_out(detail::kTagOk, "threads:");
    for (const auto tid : tids) {
        std::cout << "  " << (tid == active_tid_ ? "*" : " ") << " tid=" << tid;
        if (tid == pid_) {
            std::cout << " leader";
        }
        if (traced_tids_.find(tid) == traced_tids_.end()) {
            std::cout << " (untraced)";
        }
        std::cout << "\n";
    }
    return true;
}

bool PtraceSession::select_thread(std::int32_t tid) {
    if (!ensure_stopped("thread")) {
        return false;
    }
    if (traced_tids_.find(tid) == traced_tids_.end()) {
        std::ostringstream oss;
        oss << "thread " << tid << " is not currently traced";
        detail::log_err(oss.str());
        return false;
    }

    active_tid_ = tid;
    std::ostringstream oss;
    oss << "selected thread " << tid;
    detail::log_out(detail::kTagOk, oss.str());
    return true;
}

bool PtraceSession::continue_to_syscall() {
#if defined(__linux__)
    if (!ensure_stopped("syscall")) {
        return false;
    }
    if (!step_over_breakpoint_if_needed()) {
        return false;
    }

    syscall_stop_pending_exit_ = false;
    if (ptrace(PTRACE_SYSCALL, tracee_tid(), nullptr, nullptr) == -1) {
        std::ostringstream oss;
        oss << "syscall continue failed: " << std::strerror(errno);
        detail::log_err(oss.str());
        return false;
    }
    stopped_ = false;
    return wait_for_stop("syscall");
#else
    detail::log_err("ptrace session is only supported on Linux");
    return false;
#endif
}

}  // namespace senri
