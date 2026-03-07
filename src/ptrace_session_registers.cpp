#include "senri/ptrace_session.hpp"

#include "ptrace_register_aliases.hpp"
#include "ptrace_session_detail.hpp"

#include <cerrno>
#include <cstdint>
#include <cstring>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <string>

#if defined(__linux__)
#include <sys/ptrace.h>
#include <sys/user.h>
#endif

namespace senri {

namespace {

#if defined(__linux__)
bool fetch_registers(std::int32_t pid, user_regs_struct& regs) {
    if (ptrace(PTRACE_GETREGS, pid, nullptr, &regs) == -1) {
        std::ostringstream oss;
        oss << "PTRACE_GETREGS failed: " << std::strerror(errno);
        detail::log_err(oss.str());
        return false;
    }
    return true;
}
#endif

}  // namespace

bool PtraceSession::print_registers() {
#if defined(__linux__)
    if (!ensure_stopped("regs")) {
        return false;
    }

    user_regs_struct regs {};
    if (!fetch_registers(tracee_tid(), regs)) {
        return false;
    }

    auto print_row = [](const char* n1, std::uint64_t v1, const char* n2, std::uint64_t v2) {
        std::cout << std::left << std::setw(3) << n1 << " " << detail::format_hex(v1, 16) << "  " << std::left
                  << std::setw(3) << n2 << " " << detail::format_hex(v2, 16) << "\n";
    };

    print_row("RIP", regs.rip, "RSP", regs.rsp);
    print_row("RBP", regs.rbp, "RAX", regs.rax);
    print_row("RBX", regs.rbx, "RCX", regs.rcx);
    print_row("RDX", regs.rdx, "RSI", regs.rsi);
    print_row("RDI", regs.rdi, "R8", regs.r8);
    print_row("R9", regs.r9, "R10", regs.r10);
    print_row("R11", regs.r11, "R12", regs.r12);
    print_row("R13", regs.r13, "R14", regs.r14);
    print_row("R15", regs.r15, "EFL", regs.eflags);
    std::cout << std::right;
    return true;
#else
    detail::log_err("ptrace session is only supported on Linux");
    return false;
#endif
}

std::optional<std::uintptr_t> PtraceSession::current_instruction_pointer() {
#if defined(__linux__)
    if (!ensure_stopped("read rip")) {
        return std::nullopt;
    }

    user_regs_struct regs {};
    if (!fetch_registers(tracee_tid(), regs)) {
        return std::nullopt;
    }
    return static_cast<std::uintptr_t>(regs.rip);
#else
    detail::log_err("ptrace session is only supported on Linux");
    return std::nullopt;
#endif
}

std::optional<std::uintptr_t> PtraceSession::current_stack_pointer() {
#if defined(__linux__)
    if (!ensure_stopped("read rsp")) {
        return std::nullopt;
    }

    user_regs_struct regs {};
    if (!fetch_registers(tracee_tid(), regs)) {
        return std::nullopt;
    }
    return static_cast<std::uintptr_t>(regs.rsp);
#else
    detail::log_err("ptrace session is only supported on Linux");
    return std::nullopt;
#endif
}

bool PtraceSession::set_register(const std::string& name, std::uint64_t value) {
#if defined(__linux__)
    if (!ensure_stopped("setreg")) {
        return false;
    }

    user_regs_struct regs {};
    if (!fetch_registers(tracee_tid(), regs)) {
        return false;
    }

    const std::string reg_name = detail::to_lower(name);
    const detail::RegisterAlias* alias = detail::find_register_alias(reg_name);
    if (alias == nullptr) {
        std::ostringstream oss;
        oss << "unsupported register: " << name;
        detail::log_err(oss.str());
        return false;
    }

    detail::apply_register_alias(regs, *alias, value);
    if (ptrace(PTRACE_SETREGS, tracee_tid(), nullptr, &regs) == -1) {
        std::ostringstream oss;
        oss << "PTRACE_SETREGS failed: " << std::strerror(errno);
        detail::log_err(oss.str());
        return false;
    }

    std::ostringstream oss;
    oss << "register " << reg_name << " <- " << detail::format_hex(value);
    detail::log_out(detail::kTagOk, oss.str());
    return true;
#else
    (void)name;
    (void)value;
    detail::log_err("ptrace session is only supported on Linux");
    return false;
#endif
}

}  // namespace senri
