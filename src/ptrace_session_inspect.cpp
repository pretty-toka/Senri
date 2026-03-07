#include "senri/ptrace_session.hpp"

#include "ptrace_session_detail.hpp"

#include <algorithm>
#include <cstddef>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <optional>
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

unsigned long encode_watchpoint_size(std::size_t size) {
    switch (size) {
        case 1:
            return 0x0;
        case 2:
            return 0x1;
        case 4:
            return 0x3;
        case 8:
            return 0x2;
        default:
            return 0xff;
    }
}
#endif

}  // namespace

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
        const long word = ptrace(PTRACE_PEEKDATA, tracee_tid(), reinterpret_cast<void*>(address + offset), nullptr);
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

bool PtraceSession::write_memory(std::uintptr_t address, const std::vector<std::uint8_t>& data) {
#if defined(__linux__)
    if (!ensure_stopped("write memory")) {
        return false;
    }
    if (data.empty()) {
        detail::log_err("no bytes supplied");
        return false;
    }

    std::size_t offset = 0;
    while (offset < data.size()) {
        const std::uintptr_t current = address + offset;
        const std::uintptr_t aligned = current & ~static_cast<std::uintptr_t>(sizeof(long) - 1);
        const std::size_t start = static_cast<std::size_t>(current - aligned);
        const std::size_t chunk = std::min(sizeof(long) - start, data.size() - offset);

        errno = 0;
        long word = ptrace(PTRACE_PEEKDATA, tracee_tid(), reinterpret_cast<void*>(aligned), nullptr);
        if (word == -1 && errno != 0) {
            std::ostringstream oss;
            oss << "memory read failed at " << detail::format_hex(aligned) << ": " << std::strerror(errno);
            detail::log_err(oss.str());
            return false;
        }

        unsigned long long value = static_cast<unsigned long long>(word);
        for (std::size_t i = 0; i < chunk; ++i) {
            const std::uintptr_t byte_address = current + i;
            const auto breakpoint = breakpoints_.find(byte_address);
            const std::uint8_t requested = data[offset + i];
            std::uint8_t live_byte = requested;
            if (breakpoint != breakpoints_.end()) {
                breakpoint->second = requested;
                live_byte = 0xcc;
            }
            const auto disabled_breakpoint = disabled_breakpoints_.find(byte_address);
            if (disabled_breakpoint != disabled_breakpoints_.end()) {
                disabled_breakpoint->second = requested;
            }

            const std::size_t shift = 8 * (start + i);
            value &= ~(0xffULL << shift);
            value |= static_cast<unsigned long long>(live_byte) << shift;
        }

        if (ptrace(PTRACE_POKEDATA, tracee_tid(), reinterpret_cast<void*>(aligned), reinterpret_cast<void*>(value)) == -1) {
            std::ostringstream oss;
            oss << "memory write failed at " << detail::format_hex(aligned) << ": " << std::strerror(errno);
            detail::log_err(oss.str());
            return false;
        }

        offset += chunk;
    }

    std::ostringstream oss;
    oss << "patched " << data.size() << " byte(s) at " << detail::format_hex(address);
    detail::log_out(detail::kTagOk, oss.str());
    return true;
#else
    (void)address;
    (void)data;
    detail::log_err("ptrace session is only supported on Linux");
    return false;
#endif
}

bool PtraceSession::set_watchpoint_slot(int slot, std::uintptr_t address, std::size_t size, bool write_only) {
#if defined(__linux__)
    if (slot < 0 || slot > 3) {
        detail::log_err("watchpoint slot is out of range");
        return false;
    }

    const unsigned long len_bits = encode_watchpoint_size(size);
    if (len_bits == 0xff) {
        detail::log_err("watchpoint size must be one of: 1, 2, 4, 8");
        return false;
    }

    const long address_offset = static_cast<long>(offsetof(user, u_debugreg) + sizeof(unsigned long long) * slot);
    if (ptrace(PTRACE_POKEUSER, tracee_tid(), reinterpret_cast<void*>(address_offset), reinterpret_cast<void*>(address)) ==
        -1) {
        std::ostringstream oss;
        oss << "failed to program DR" << slot << ": " << std::strerror(errno);
        detail::log_err(oss.str());
        return false;
    }

    errno = 0;
    const long dr7_offset = static_cast<long>(offsetof(user, u_debugreg) + sizeof(unsigned long long) * 7);
    long dr7 = ptrace(PTRACE_PEEKUSER, tracee_tid(), reinterpret_cast<void*>(dr7_offset), nullptr);
    if (dr7 == -1 && errno != 0) {
        std::ostringstream oss;
        oss << "failed to read DR7: " << std::strerror(errno);
        detail::log_err(oss.str());
        return false;
    }

    const unsigned long long enable_mask = 1ULL << (slot * 2);
    const unsigned long long field_mask = 0xfULL << (16 + slot * 4);
    const unsigned long long rw_bits = write_only ? 0x1ULL : 0x3ULL;
    unsigned long long dr7_value = static_cast<unsigned long long>(dr7);
    dr7_value |= enable_mask;
    dr7_value &= ~field_mask;
    dr7_value |= ((rw_bits | (len_bits << 2)) << (16 + slot * 4));

    if (ptrace(PTRACE_POKEUSER, tracee_tid(), reinterpret_cast<void*>(dr7_offset), reinterpret_cast<void*>(dr7_value)) ==
        -1) {
        std::ostringstream oss;
        oss << "failed to update DR7: " << std::strerror(errno);
        detail::log_err(oss.str());
        return false;
    }
    return true;
#else
    (void)slot;
    (void)address;
    (void)size;
    (void)write_only;
    return false;
#endif
}

bool PtraceSession::clear_watchpoint_slot(int slot) {
#if defined(__linux__)
    if (slot < 0 || slot > 3) {
        return false;
    }

    const long dr_offset = static_cast<long>(offsetof(user, u_debugreg) + sizeof(unsigned long long) * slot);
    const long dr7_offset = static_cast<long>(offsetof(user, u_debugreg) + sizeof(unsigned long long) * 7);
    const long dr6_offset = static_cast<long>(offsetof(user, u_debugreg) + sizeof(unsigned long long) * 6);

    errno = 0;
    long dr7 = ptrace(PTRACE_PEEKUSER, tracee_tid(), reinterpret_cast<void*>(dr7_offset), nullptr);
    if (dr7 == -1 && errno != 0) {
        return false;
    }

    unsigned long long dr7_value = static_cast<unsigned long long>(dr7);
    dr7_value &= ~(1ULL << (slot * 2));
    dr7_value &= ~(0xfULL << (16 + slot * 4));

    if (ptrace(PTRACE_POKEUSER, tracee_tid(), reinterpret_cast<void*>(dr_offset), reinterpret_cast<void*>(0)) == -1) {
        return false;
    }
    if (ptrace(PTRACE_POKEUSER, tracee_tid(), reinterpret_cast<void*>(dr7_offset), reinterpret_cast<void*>(dr7_value)) == -1) {
        return false;
    }
    ptrace(PTRACE_POKEUSER, tracee_tid(), reinterpret_cast<void*>(dr6_offset), reinterpret_cast<void*>(0));
    return true;
#else
    (void)slot;
    return false;
#endif
}

std::optional<PtraceSession::Watchpoint> PtraceSession::find_watchpoint_by_slot(int slot) const {
    for (const auto& watchpoint : watchpoints_) {
        if (watchpoint.slot == slot) {
            return watchpoint;
        }
    }
    return std::nullopt;
}

bool PtraceSession::add_watchpoint(std::uintptr_t address, std::size_t size, bool write_only) {
#if defined(__linux__)
    if (!ensure_stopped("watch")) {
        return false;
    }
    if (watchpoints_.size() >= 4) {
        detail::log_err("all 4 hardware watchpoint slots are already in use");
        return false;
    }
    for (const auto& watchpoint : watchpoints_) {
        if (watchpoint.address == address) {
            detail::log_err("watchpoint already exists at that address");
            return false;
        }
    }

    int slot = 0;
    while (find_watchpoint_by_slot(slot).has_value()) {
        ++slot;
    }

    if (!set_watchpoint_slot(slot, address, size, write_only)) {
        return false;
    }

    watchpoints_.push_back(Watchpoint{address, size, write_only, slot});
    std::ostringstream oss;
    oss << "watchpoint set at " << detail::format_hex(address) << " size=" << size;
    detail::log_out(detail::kTagOk, oss.str());
    return true;
#else
    (void)address;
    (void)size;
    (void)write_only;
    detail::log_err("ptrace session is only supported on Linux");
    return false;
#endif
}

bool PtraceSession::remove_watchpoint(std::uintptr_t address) {
#if defined(__linux__)
    if (!ensure_stopped("remove watchpoint")) {
        return false;
    }

    for (auto it = watchpoints_.begin(); it != watchpoints_.end(); ++it) {
        if (it->address != address) {
            continue;
        }

        if (!clear_watchpoint_slot(it->slot)) {
            detail::log_err("failed to clear hardware watchpoint");
            return false;
        }

        watchpoints_.erase(it);
        std::ostringstream oss;
        oss << "watchpoint removed at " << detail::format_hex(address);
        detail::log_out(detail::kTagOk, oss.str());
        return true;
    }

    detail::log_err("no watchpoint at that address");
    return false;
#else
    (void)address;
    detail::log_err("ptrace session is only supported on Linux");
    return false;
#endif
}

void PtraceSession::list_watchpoints() const {
    if (watchpoints_.empty()) {
        detail::log_out(detail::kTagOk, "no watchpoints");
        return;
    }

    detail::log_out(detail::kTagOk, "watchpoints:");
    for (const auto& watchpoint : watchpoints_) {
        std::cout << "  " << std::setw(20) << std::left << detail::format_hex(watchpoint.address);
        std::cout << " size=" << std::setw(2) << watchpoint.size;
        std::cout << " type=" << (watchpoint.write_only ? "write" : "access");
        std::cout << " slot=" << watchpoint.slot << "\n";
    }
    std::cout << std::right;
}

bool PtraceSession::clear_all_watchpoints() {
#if defined(__linux__)
    if (!is_active() || !stopped_) {
        watchpoints_.clear();
        return true;
    }

    bool ok = true;
    for (const auto& watchpoint : watchpoints_) {
        ok = clear_watchpoint_slot(watchpoint.slot) && ok;
    }
    watchpoints_.clear();
    return ok;
#else
    watchpoints_.clear();
    return true;
#endif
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
