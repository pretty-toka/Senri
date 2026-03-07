#include "senri/ptrace_session.hpp"

#include "ptrace_session_detail.hpp"

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <cstring>
#include <fstream>
#include <sstream>

#if defined(__linux__)
#include <elf.h>
#include <sys/ptrace.h>
#endif

namespace senri {

namespace {

#if defined(__linux__)
std::string trim_left(std::string value) {
    auto it = std::find_if(value.begin(), value.end(), [](unsigned char c) {
        return !std::isspace(c);
    });
    value.erase(value.begin(), it);
    return value;
}

bool paths_match(const std::string& lhs, const std::string& rhs) {
    if (lhs == rhs) {
        return true;
    }
    if (lhs.size() > rhs.size() && lhs.rfind(rhs + " (deleted)", 0) == 0) {
        return true;
    }
    if (rhs.size() > lhs.size() && rhs.rfind(lhs + " (deleted)", 0) == 0) {
        return true;
    }
    return false;
}

bool detect_pie_binary(const std::string& path) {
    std::ifstream file(path, std::ios::binary);
    if (!file.is_open()) {
        return false;
    }

    Elf64_Ehdr hdr {};
    file.read(reinterpret_cast<char*>(&hdr), sizeof(hdr));
    if (!file || hdr.e_ident[EI_MAG0] != ELFMAG0 || hdr.e_ident[EI_MAG1] != ELFMAG1 ||
        hdr.e_ident[EI_MAG2] != ELFMAG2 || hdr.e_ident[EI_MAG3] != ELFMAG3) {
        return false;
    }
    return hdr.e_type == ET_DYN;
}

std::optional<std::uintptr_t> parse_executable_base(std::int32_t pid, const std::string& target_path) {
    std::ostringstream maps_path;
    maps_path << "/proc/" << pid << "/maps";

    std::ifstream maps(maps_path.str());
    if (!maps.is_open()) {
        return std::nullopt;
    }

    std::optional<std::uintptr_t> fallback;
    std::string line;
    while (std::getline(maps, line)) {
        std::istringstream iss(line);
        std::string range;
        std::string perms;
        std::string offset_hex;
        std::string dev;
        std::string inode;
        if (!(iss >> range >> perms >> offset_hex >> dev >> inode)) {
            continue;
        }

        std::string path;
        std::getline(iss, path);
        path = trim_left(path);
        if (path.empty() || !paths_match(path, target_path)) {
            continue;
        }

        const std::size_t dash = range.find('-');
        if (dash == std::string::npos) {
            continue;
        }

        try {
            const std::uintptr_t start = static_cast<std::uintptr_t>(std::stoull(range.substr(0, dash), nullptr, 16));
            const std::uintptr_t offset = static_cast<std::uintptr_t>(std::stoull(offset_hex, nullptr, 16));
            const std::uintptr_t base = start - offset;
            if (offset == 0) {
                return base;
            }
            if (!fallback.has_value() || base < *fallback) {
                fallback = base;
            }
        } catch (...) {
            continue;
        }
    }
    return fallback;
}
#endif

}  // namespace

PtraceSession::PtraceSession()
    : pid_(-1),
      active_tid_(-1),
      stopped_(false),
      is_pie_(false),
      follow_fork_mode_(FollowForkMode::Parent),
      catch_syscalls_(false),
      syscall_stop_pending_exit_(false),
      delta_enabled_(false),
      delta_registers_enabled_(true),
      delta_stack_words_(4) {}

PtraceSession::~PtraceSession() {
    if (is_active()) {
        detach();
    }
}

bool PtraceSession::is_active() const {
    return pid_ > 0;
}

bool PtraceSession::is_stopped() const {
    return stopped_;
}

std::int32_t PtraceSession::pid() const {
    return pid_;
}

std::int32_t PtraceSession::active_tid() const {
    return active_tid_;
}

const std::string& PtraceSession::target_path() const {
    return target_path_;
}

bool PtraceSession::is_pie_binary() const {
    return is_pie_;
}

std::optional<std::uintptr_t> PtraceSession::executable_base() const {
    return executable_base_;
}

PtraceSession::FollowForkMode PtraceSession::follow_fork_mode() const {
    return follow_fork_mode_;
}

bool PtraceSession::catch_syscalls_enabled() const {
    return catch_syscalls_;
}

void PtraceSession::reset_state() {
    pid_ = -1;
    active_tid_ = -1;
    stopped_ = false;
    target_path_.clear();
    is_pie_ = false;
    executable_base_.reset();
    syscall_stop_pending_exit_ = false;
    reset_delta_state();
    symbol_cache_.clear();
    breakpoints_.clear();
    disabled_breakpoints_.clear();
    pending_breakpoint_.reset();
    temporary_breakpoints_.clear();
    breakpoint_conditions_.clear();
    traced_tids_.clear();
    watchpoints_.clear();
}

bool PtraceSession::ensure_stopped(const char* action) const {
    if (!is_active()) {
        detail::log_err("no active session");
        return false;
    }
    if (!stopped_) {
        std::ostringstream oss;
        oss << action << " requires target to be stopped";
        detail::log_err(oss.str());
        return false;
    }
    return true;
}

bool PtraceSession::apply_ptrace_options(std::int32_t pid) {
#if defined(__linux__)
    const long opts = PTRACE_O_EXITKILL | PTRACE_O_TRACEEXEC | PTRACE_O_TRACEEXIT | PTRACE_O_TRACEFORK |
                      PTRACE_O_TRACEVFORK | PTRACE_O_TRACECLONE | PTRACE_O_TRACESYSGOOD;
    if (ptrace(PTRACE_SETOPTIONS, pid, nullptr, reinterpret_cast<void*>(opts)) == -1) {
        std::ostringstream oss;
        oss << "PTRACE_SETOPTIONS failed: " << std::strerror(errno);
        detail::log_err(oss.str());
        return false;
    }
    return true;
#else
    (void)pid;
    return false;
#endif
}

bool PtraceSession::refresh_target_metadata() {
#if defined(__linux__)
    if (!is_active()) {
        return false;
    }

    const std::string runtime_exe = detail::read_proc_exe(pid_);
    if (!runtime_exe.empty()) {
        if (runtime_exe != target_path_) {
            symbol_cache_.clear();
        }
        target_path_ = runtime_exe;
    }

    is_pie_ = detect_pie_binary(target_path_);
    executable_base_ = parse_executable_base(pid_, target_path_);
    return true;
#else
    return false;
#endif
}

bool PtraceSession::restore_all_breakpoints() {
#if defined(__linux__)
    if (!is_active()) {
        return false;
    }

    bool ok = true;
    for (const auto& [address, original_byte] : breakpoints_) {
        errno = 0;
        long word = ptrace(PTRACE_PEEKDATA, tracee_tid(), reinterpret_cast<void*>(address), nullptr);
        if (word == -1 && errno != 0) {
            ok = false;
            continue;
        }
        long restored = (word & ~0xffL) | static_cast<long>(original_byte);
        if (ptrace(PTRACE_POKEDATA, tracee_tid(), reinterpret_cast<void*>(address), reinterpret_cast<void*>(restored)) == -1) {
            ok = false;
        }
    }
    pending_breakpoint_.reset();
    return ok;
#else
    return false;
#endif
}

std::int32_t PtraceSession::tracee_tid() const {
    return active_tid_ > 0 ? active_tid_ : pid_;
}

bool PtraceSession::set_follow_fork_mode(FollowForkMode mode) {
    follow_fork_mode_ = mode;
    std::ostringstream oss;
    oss << "follow-fork-mode <- " << (mode == FollowForkMode::Child ? "child" : "parent");
    detail::log_out(detail::kTagOk, oss.str());
    return true;
}

bool PtraceSession::set_catch_syscalls(bool enabled) {
    catch_syscalls_ = enabled;
    syscall_stop_pending_exit_ = false;
    detail::log_out(detail::kTagOk, enabled ? "catch syscall enabled" : "catch syscall disabled");
    return true;
}

}  // namespace senri
