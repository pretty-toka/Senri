#include "senri/ptrace_session.hpp"

#include "ptrace_session_detail.hpp"

#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

#if defined(__linux__)
#include <sys/ptrace.h>
#include <sys/user.h>
#endif

#if defined(SENRI_HAVE_CAPSTONE)
#include <capstone/capstone.h>
#endif

namespace senri {

namespace {

#if defined(__linux__)
std::optional<std::uintptr_t> find_symbol_va(const std::string& target_path, const std::string& symbol_name) {
    std::ostringstream command;
    command << "nm -an " << "'" << target_path << "'" << " 2>/dev/null";
    FILE* pipe = popen(command.str().c_str(), "r");
    if (pipe == nullptr) {
        return std::nullopt;
    }

    std::optional<std::uintptr_t> found;
    char line[1024];
    while (std::fgets(line, sizeof(line), pipe) != nullptr) {
        std::istringstream iss(line);
        std::string address_hex;
        std::string type;
        std::string name;
        if (!(iss >> address_hex >> type >> name)) {
            continue;
        }
        if (name != symbol_name) {
            continue;
        }
        if (type == "U" || type == "u" || address_hex == "0000000000000000") {
            continue;
        }
        try {
            found = static_cast<std::uintptr_t>(std::stoull(address_hex, nullptr, 16));
            break;
        } catch (...) {
            continue;
        }
    }
    pclose(pipe);
    return found;
}
#endif

}  // namespace

bool PtraceSession::print_registers() {
#if defined(__linux__)
    if (!ensure_stopped("regs")) {
        return false;
    }

    user_regs_struct regs {};
    if (ptrace(PTRACE_GETREGS, pid_, nullptr, &regs) == -1) {
        std::ostringstream oss;
        oss << "PTRACE_GETREGS failed: " << std::strerror(errno);
        detail::log_err(oss.str());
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

bool PtraceSession::set_register(const std::string& name, std::uint64_t value) {
#if defined(__linux__)
    if (!ensure_stopped("setreg")) {
        return false;
    }

    user_regs_struct regs {};
    if (ptrace(PTRACE_GETREGS, pid_, nullptr, &regs) == -1) {
        std::ostringstream oss;
        oss << "PTRACE_GETREGS failed: " << std::strerror(errno);
        detail::log_err(oss.str());
        return false;
    }

    const std::string reg = detail::to_lower(name);
    bool matched = true;
    if (reg == "rip") {
        regs.rip = value;
    } else if (reg == "rsp") {
        regs.rsp = value;
    } else if (reg == "rbp") {
        regs.rbp = value;
    } else if (reg == "rax") {
        regs.rax = value;
    } else if (reg == "rbx") {
        regs.rbx = value;
    } else if (reg == "rcx") {
        regs.rcx = value;
    } else if (reg == "rdx") {
        regs.rdx = value;
    } else if (reg == "rsi") {
        regs.rsi = value;
    } else if (reg == "rdi") {
        regs.rdi = value;
    } else if (reg == "r8") {
        regs.r8 = value;
    } else if (reg == "r9") {
        regs.r9 = value;
    } else if (reg == "r10") {
        regs.r10 = value;
    } else if (reg == "r11") {
        regs.r11 = value;
    } else if (reg == "r12") {
        regs.r12 = value;
    } else if (reg == "r13") {
        regs.r13 = value;
    } else if (reg == "r14") {
        regs.r14 = value;
    } else if (reg == "r15") {
        regs.r15 = value;
    } else if (reg == "eflags") {
        regs.eflags = value;
    } else {
        matched = false;
    }

    if (!matched) {
        std::ostringstream oss;
        oss << "unsupported register: " << name;
        detail::log_err(oss.str());
        return false;
    }

    if (ptrace(PTRACE_SETREGS, pid_, nullptr, &regs) == -1) {
        std::ostringstream oss;
        oss << "PTRACE_SETREGS failed: " << std::strerror(errno);
        detail::log_err(oss.str());
        return false;
    }

    std::ostringstream oss;
    oss << "register " << reg << " <- " << detail::format_hex(value);
    detail::log_out(detail::kTagOk, oss.str());
    return true;
#else
    (void)name;
    (void)value;
    detail::log_err("ptrace session is only supported on Linux");
    return false;
#endif
}

bool PtraceSession::read_memory(std::uintptr_t address, std::size_t size, std::vector<std::uint8_t>& out) {
#if defined(__linux__)
    if (!ensure_stopped("read memory")) {
        return false;
    }

    out.clear();
    out.reserve(size);
    std::size_t offset = 0;
    while (offset < size) {
        errno = 0;
        const long word = ptrace(PTRACE_PEEKDATA, pid_, reinterpret_cast<void*>(address + offset), nullptr);
        if (word == -1 && errno != 0) {
            std::ostringstream oss;
            oss << "memory read failed at " << detail::format_hex(address + offset) << ": " << std::strerror(errno);
            detail::log_err(oss.str());
            return false;
        }

        const std::size_t chunk = std::min(sizeof(long), size - offset);
        for (std::size_t i = 0; i < chunk; ++i) {
            out.push_back(static_cast<std::uint8_t>((static_cast<unsigned long>(word) >> (8 * i)) & 0xffUL));
        }
        offset += chunk;
    }
    return true;
#else
    (void)address;
    (void)size;
    (void)out;
    detail::log_err("ptrace session is only supported on Linux");
    return false;
#endif
}

bool PtraceSession::add_breakpoint(std::uintptr_t address) {
#if defined(__linux__)
    if (!ensure_stopped("set breakpoint")) {
        return false;
    }
    if (breakpoints_.find(address) != breakpoints_.end()) {
        std::ostringstream oss;
        oss << "breakpoint already exists at " << detail::format_hex(address);
        detail::log_err(oss.str());
        return false;
    }

    errno = 0;
    const long word = ptrace(PTRACE_PEEKDATA, pid_, reinterpret_cast<void*>(address), nullptr);
    if (word == -1 && errno != 0) {
        std::ostringstream oss;
        oss << "cannot read address " << detail::format_hex(address) << ": " << std::strerror(errno);
        detail::log_err(oss.str());
        return false;
    }

    const auto original = static_cast<std::uint8_t>(word & 0xff);
    const long patched = (word & ~0xffL) | 0xccL;
    if (ptrace(PTRACE_POKEDATA, pid_, reinterpret_cast<void*>(address), reinterpret_cast<void*>(patched)) == -1) {
        std::ostringstream oss;
        oss << "failed to write breakpoint: " << std::strerror(errno);
        detail::log_err(oss.str());
        return false;
    }

    breakpoints_.emplace(address, original);
    std::ostringstream oss;
    oss << "breakpoint set at " << detail::format_hex(address);
    detail::log_out(detail::kTagOk, oss.str());
    return true;
#else
    (void)address;
    detail::log_err("ptrace session is only supported on Linux");
    return false;
#endif
}

bool PtraceSession::remove_breakpoint(std::uintptr_t address) {
#if defined(__linux__)
    if (!ensure_stopped("remove breakpoint")) {
        return false;
    }

    auto it = breakpoints_.find(address);
    if (it == breakpoints_.end()) {
        std::ostringstream oss;
        oss << "no breakpoint at " << detail::format_hex(address);
        detail::log_err(oss.str());
        return false;
    }

    errno = 0;
    long word = ptrace(PTRACE_PEEKDATA, pid_, reinterpret_cast<void*>(address), nullptr);
    if (word == -1 && errno != 0) {
        std::ostringstream oss;
        oss << "failed to read target word: " << std::strerror(errno);
        detail::log_err(oss.str());
        return false;
    }

    long restored = (word & ~0xffL) | static_cast<long>(it->second);
    if (ptrace(PTRACE_POKEDATA, pid_, reinterpret_cast<void*>(address), reinterpret_cast<void*>(restored)) == -1) {
        std::ostringstream oss;
        oss << "failed to restore instruction: " << std::strerror(errno);
        detail::log_err(oss.str());
        return false;
    }

    if (pending_breakpoint_.has_value() && *pending_breakpoint_ == address) {
        pending_breakpoint_.reset();
    }
    breakpoints_.erase(it);

    std::ostringstream oss;
    oss << "breakpoint removed at " << detail::format_hex(address);
    detail::log_out(detail::kTagOk, oss.str());
    return true;
#else
    (void)address;
    detail::log_err("ptrace session is only supported on Linux");
    return false;
#endif
}

void PtraceSession::list_breakpoints() const {
    if (breakpoints_.empty()) {
        detail::log_out(detail::kTagOk, "no breakpoints");
        return;
    }

    std::vector<std::uintptr_t> addrs;
    addrs.reserve(breakpoints_.size());
    for (const auto& [address, _] : breakpoints_) {
        (void)_;
        addrs.push_back(address);
    }
    std::sort(addrs.begin(), addrs.end());

    detail::log_out(detail::kTagOk, "breakpoints:");
    for (std::uintptr_t addr : addrs) {
        std::cout << "  " << std::setw(20) << std::left << detail::format_hex(addr);
        if (pending_breakpoint_.has_value() && *pending_breakpoint_ == addr) {
            std::cout << " pending";
        }
        std::cout << "\n";
    }
    std::cout << std::right;
}

std::optional<std::uintptr_t> PtraceSession::resolve_symbol(const std::string& symbol_name) {
    if (!is_active() || symbol_name.empty()) {
        return std::nullopt;
    }

    const auto cached = symbol_cache_.find(symbol_name);
    if (cached != symbol_cache_.end()) {
        return cached->second;
    }

#if defined(__linux__)
    const auto static_addr = find_symbol_va(target_path_, symbol_name);
    if (!static_addr.has_value()) {
        return std::nullopt;
    }

    std::uintptr_t runtime_addr = *static_addr;
    if (is_pie_) {
        if (!executable_base_.has_value()) {
            refresh_target_metadata();
        }
        if (!executable_base_.has_value()) {
            std::ostringstream oss;
            oss << "failed to resolve PIE base for symbol `" << symbol_name << "`";
            detail::log_err(oss.str());
            return std::nullopt;
        }
        runtime_addr = *executable_base_ + *static_addr;
    }

    symbol_cache_[symbol_name] = runtime_addr;
    return runtime_addr;
#else
    return std::nullopt;
#endif
}

bool PtraceSession::disassemble(std::uintptr_t address, std::size_t instructions_hint) {
    if (!ensure_stopped("disassemble")) {
        return false;
    }
    if (instructions_hint == 0) {
        instructions_hint = 16;
    }

    std::vector<std::uint8_t> bytes;
    const std::size_t read_size = std::max<std::size_t>(instructions_hint * 16, 64);
    if (!read_memory(address, read_size, bytes)) {
        return false;
    }

    for (const auto& [bp_addr, original] : breakpoints_) {
        if (bp_addr >= address && bp_addr < (address + bytes.size())) {
            bytes[bp_addr - address] = original;
        }
    }

#if defined(SENRI_HAVE_CAPSTONE)
    csh handle = 0;
    if (cs_open(CS_ARCH_X86, CS_MODE_64, &handle) != CS_ERR_OK) {
        detail::log_err("capstone init failed");
        return false;
    }
    cs_option(handle, CS_OPT_SYNTAX, CS_OPT_SYNTAX_INTEL);
    cs_option(handle, CS_OPT_DETAIL, CS_OPT_OFF);

    cs_insn* insn = nullptr;
    const size_t count = cs_disasm(handle, bytes.data(), bytes.size(), address, instructions_hint, &insn);
    if (count == 0) {
        cs_close(&handle);
        detail::log_err("capstone could not decode bytes at requested address");
        return false;
    }

    std::cout << "disassembly at " << detail::format_hex(address, 16) << "\n";
    for (size_t i = 0; i < count; ++i) {
        std::ostringstream byte_stream;
        for (size_t j = 0; j < insn[i].size && j < 8; ++j) {
            byte_stream << std::hex << std::setw(2) << std::setfill('0') << static_cast<unsigned>(insn[i].bytes[j])
                        << " ";
        }
        if (insn[i].size > 8) {
            byte_stream << "..";
        }

        std::ostringstream asm_stream;
        asm_stream << insn[i].mnemonic;
        if (insn[i].op_str[0] != '\0') {
            asm_stream << " " << insn[i].op_str;
        }

        std::cout << std::left << std::setw(19) << detail::format_hex(insn[i].address, 16) << " " << std::left
                  << std::setw(24) << byte_stream.str() << " " << std::left << std::setw(27) << asm_stream.str()
                  << "\n";
    }
    std::cout << std::right;

    cs_free(insn, count);
    cs_close(&handle);
    return true;
#else
    detail::log_err("capstone support is disabled in this build");
    return false;
#endif
}

bool PtraceSession::print_maps() const {
#if defined(__linux__)
    if (!is_active()) {
        detail::log_err("no active session");
        return false;
    }

    std::ostringstream path;
    path << "/proc/" << pid_ << "/maps";
    std::ifstream maps(path.str());
    if (!maps.is_open()) {
        std::ostringstream oss;
        oss << "cannot open " << path.str();
        detail::log_err(oss.str());
        return false;
    }

    std::string line;
    while (std::getline(maps, line)) {
        std::cout << line << "\n";
    }
    return true;
#else
    detail::log_err("ptrace session is only supported on Linux");
    return false;
#endif
}

}  // namespace senri
