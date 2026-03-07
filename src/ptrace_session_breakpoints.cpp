#include "senri/ptrace_session.hpp"

#include "ptrace_session_detail.hpp"

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

#if defined(__linux__)
#include <sys/ptrace.h>
#endif

namespace senri {

bool PtraceSession::add_breakpoint(std::uintptr_t address, bool temporary) {
#if defined(__linux__)
    if (!ensure_stopped("set breakpoint")) {
        return false;
    }
    if (breakpoints_.find(address) != breakpoints_.end() || disabled_breakpoints_.find(address) != disabled_breakpoints_.end()) {
        std::ostringstream oss;
        oss << "breakpoint already exists at " << detail::format_hex(address);
        detail::log_err(oss.str());
        return false;
    }

    errno = 0;
    const long word = ptrace(PTRACE_PEEKDATA, tracee_tid(), reinterpret_cast<void*>(address), nullptr);
    if (word == -1 && errno != 0) {
        std::ostringstream oss;
        oss << "cannot read address " << detail::format_hex(address) << ": " << std::strerror(errno);
        detail::log_err(oss.str());
        return false;
    }

    breakpoints_[address] = static_cast<std::uint8_t>(word & 0xff);
    if (!write_breakpoint_byte(address, 0xcc)) {
        breakpoints_.erase(address);
        return false;
    }

    if (temporary) {
        temporary_breakpoints_.insert(address);
    }

    std::ostringstream oss;
    oss << (temporary ? "temporary breakpoint set at " : "breakpoint set at ") << detail::format_hex(address);
    detail::log_out(detail::kTagOk, oss.str());
    return true;
#else
    (void)address;
    (void)temporary;
    detail::log_err("ptrace session is only supported on Linux");
    return false;
#endif
}

bool PtraceSession::remove_breakpoint(std::uintptr_t address) {
#if defined(__linux__)
    if (!ensure_stopped("remove breakpoint")) {
        return false;
    }

    const auto active = breakpoints_.find(address);
    if (active != breakpoints_.end()) {
        if (!write_breakpoint_byte(address, active->second)) {
            return false;
        }
        breakpoints_.erase(active);
        if (pending_breakpoint_.has_value() && *pending_breakpoint_ == address) {
            pending_breakpoint_.reset();
        }
    } else {
        const auto disabled = disabled_breakpoints_.find(address);
        if (disabled == disabled_breakpoints_.end()) {
            std::ostringstream oss;
            oss << "no breakpoint at " << detail::format_hex(address);
            detail::log_err(oss.str());
            return false;
        }
        disabled_breakpoints_.erase(disabled);
    }

    temporary_breakpoints_.erase(address);
    breakpoint_conditions_.erase(address);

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

bool PtraceSession::set_breakpoint_enabled(std::uintptr_t address, bool enabled) {
#if defined(__linux__)
    if (!ensure_stopped(enabled ? "enable breakpoint" : "disable breakpoint")) {
        return false;
    }

    if (enabled) {
        const auto disabled = disabled_breakpoints_.find(address);
        if (disabled == disabled_breakpoints_.end()) {
            if (breakpoints_.find(address) != breakpoints_.end()) {
                std::ostringstream oss;
                oss << "breakpoint already enabled at " << detail::format_hex(address);
                detail::log_out(detail::kTagOk, oss.str());
                return true;
            }
            std::ostringstream oss;
            oss << "no breakpoint at " << detail::format_hex(address);
            detail::log_err(oss.str());
            return false;
        }

        breakpoints_[address] = disabled->second;
        disabled_breakpoints_.erase(disabled);
        if (!write_breakpoint_byte(address, 0xcc)) {
            disabled_breakpoints_[address] = breakpoints_[address];
            breakpoints_.erase(address);
            return false;
        }

        std::ostringstream oss;
        oss << "breakpoint enabled at " << detail::format_hex(address);
        detail::log_out(detail::kTagOk, oss.str());
        return true;
    }

    const auto active = breakpoints_.find(address);
    if (active == breakpoints_.end()) {
        if (disabled_breakpoints_.find(address) != disabled_breakpoints_.end()) {
            std::ostringstream oss;
            oss << "breakpoint already disabled at " << detail::format_hex(address);
            detail::log_out(detail::kTagOk, oss.str());
            return true;
        }
        std::ostringstream oss;
        oss << "no breakpoint at " << detail::format_hex(address);
        detail::log_err(oss.str());
        return false;
    }

    if (!write_breakpoint_byte(address, active->second)) {
        return false;
    }

    disabled_breakpoints_[address] = active->second;
    breakpoints_.erase(active);
    if (pending_breakpoint_.has_value() && *pending_breakpoint_ == address) {
        pending_breakpoint_.reset();
    }

    std::ostringstream oss;
    oss << "breakpoint disabled at " << detail::format_hex(address);
    detail::log_out(detail::kTagOk, oss.str());
    return true;
#else
    (void)address;
    (void)enabled;
    detail::log_err("ptrace session is only supported on Linux");
    return false;
#endif
}

bool PtraceSession::set_breakpoint_condition(std::uintptr_t address, const std::string& condition) {
    if (breakpoints_.find(address) == breakpoints_.end() && disabled_breakpoints_.find(address) == disabled_breakpoints_.end()) {
        std::ostringstream oss;
        oss << "no breakpoint at " << detail::format_hex(address);
        detail::log_err(oss.str());
        return false;
    }

    const std::string normalized = condition;
    if (normalized.empty()) {
        breakpoint_conditions_.erase(address);
        std::ostringstream oss;
        oss << "cleared condition for breakpoint at " << detail::format_hex(address);
        detail::log_out(detail::kTagOk, oss.str());
        return true;
    }

    bool parsed_value = false;
    if (is_active() && is_stopped() && !evaluate_condition_expression(normalized, parsed_value)) {
        return false;
    }

    breakpoint_conditions_[address] = normalized;
    std::ostringstream oss;
    oss << "condition set at " << detail::format_hex(address) << ": " << normalized;
    detail::log_out(detail::kTagOk, oss.str());
    return true;
}

void PtraceSession::list_breakpoints() const {
    std::vector<std::uintptr_t> addresses;
    addresses.reserve(breakpoints_.size() + disabled_breakpoints_.size());
    for (const auto& [address, _] : breakpoints_) {
        (void)_;
        addresses.push_back(address);
    }
    for (const auto& [address, _] : disabled_breakpoints_) {
        (void)_;
        addresses.push_back(address);
    }

    if (addresses.empty()) {
        detail::log_out(detail::kTagOk, "no breakpoints");
        return;
    }

    std::sort(addresses.begin(), addresses.end());
    addresses.erase(std::unique(addresses.begin(), addresses.end()), addresses.end());

    detail::log_out(detail::kTagOk, "breakpoints:");
    for (const std::uintptr_t address : addresses) {
        const bool enabled = breakpoints_.find(address) != breakpoints_.end();
        std::cout << "  " << std::setw(20) << std::left << detail::format_hex(address);
        std::cout << (enabled ? " enabled" : " disabled");
        if (temporary_breakpoints_.find(address) != temporary_breakpoints_.end()) {
            std::cout << " temp";
        }
        if (pending_breakpoint_.has_value() && *pending_breakpoint_ == address) {
            std::cout << " pending";
        }
        const auto condition = breakpoint_conditions_.find(address);
        if (condition != breakpoint_conditions_.end()) {
            std::cout << " if " << condition->second;
        }
        std::cout << "\n";
    }
    std::cout << std::right;
}

bool PtraceSession::evaluate_breakpoint_condition(std::uintptr_t address) {
    const auto condition = breakpoint_conditions_.find(address);
    if (condition == breakpoint_conditions_.end() || condition->second.empty()) {
        return true;
    }

    bool matched = false;
    if (!evaluate_condition_expression(condition->second, matched)) {
        std::ostringstream oss;
        oss << "invalid breakpoint condition at " << detail::format_hex(address) << ": " << condition->second;
        detail::log_err(oss.str());
        return true;
    }
    return matched;
}

}  // namespace senri
