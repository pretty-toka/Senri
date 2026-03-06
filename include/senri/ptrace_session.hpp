#pragma once

#include <cstddef>
#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <unordered_map>
#include <vector>

namespace senri {

class PtraceSession {
public:
    PtraceSession();
    ~PtraceSession();

    bool run(const std::string& program, const std::vector<std::string>& args);
    bool attach(std::int32_t pid);
    bool detach();

    bool is_active() const;
    bool is_stopped() const;
    std::int32_t pid() const;
    const std::string& target_path() const;
    std::optional<std::uintptr_t> executable_base() const;

    bool continue_execution();
    bool single_step();

    bool print_registers();
    bool set_register(const std::string& name, std::uint64_t value);
    bool read_memory(std::uintptr_t address, std::size_t size, std::vector<std::uint8_t>& out);

    bool add_breakpoint(std::uintptr_t address);
    bool remove_breakpoint(std::uintptr_t address);
    void list_breakpoints() const;

    bool disassemble(std::uintptr_t address, std::size_t instructions_hint);
    std::optional<std::uintptr_t> resolve_symbol(const std::string& symbol_name);
    bool print_maps() const;

private:
    std::int32_t pid_;
    bool stopped_;
    std::string target_path_;
    bool is_pie_;
    std::optional<std::uintptr_t> executable_base_;
    std::map<std::string, std::uintptr_t> symbol_cache_;
    std::unordered_map<std::uintptr_t, std::uint8_t> breakpoints_;
    std::optional<std::uintptr_t> pending_breakpoint_;

    void reset_state();
    bool ensure_stopped(const char* action) const;
    bool apply_ptrace_options(std::int32_t pid);
    bool refresh_target_metadata();
    bool wait_for_stop(const char* action);
    bool handle_wait_status(std::int32_t wait_pid, int status);
    bool handle_ptrace_event(std::int32_t wait_pid, unsigned int event);
    bool step_over_breakpoint_if_needed();
    bool restore_all_breakpoints();
};

}  // namespace senri
