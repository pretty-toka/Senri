#pragma once

#include <cstddef>
#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace senri {

class PtraceSession {
public:
    enum class FollowForkMode {
        Parent,
        Child,
    };

    struct StackFrame {
        std::size_t index;
        std::uintptr_t instruction_pointer;
        std::uintptr_t frame_pointer;
        std::uintptr_t stack_pointer;
        std::optional<std::uintptr_t> return_address;
        std::string description;
    };

    struct Watchpoint {
        std::uintptr_t address;
        std::size_t size;
        bool write_only;
        int slot;
    };

    struct DeltaSnapshot {
        bool valid = false;
        std::uint64_t rip = 0;
        std::uint64_t rsp = 0;
        std::uint64_t rbp = 0;
        std::uint64_t rax = 0;
        std::uint64_t rbx = 0;
        std::uint64_t rcx = 0;
        std::uint64_t rdx = 0;
        std::uint64_t rsi = 0;
        std::uint64_t rdi = 0;
        std::uint64_t r8 = 0;
        std::uint64_t r9 = 0;
        std::uint64_t r10 = 0;
        std::uint64_t r11 = 0;
        std::uint64_t r12 = 0;
        std::uint64_t r13 = 0;
        std::uint64_t r14 = 0;
        std::uint64_t r15 = 0;
        std::uint64_t eflags = 0;
        std::vector<std::uint64_t> stack_words;
    };

    PtraceSession();
    ~PtraceSession();

    bool run(const std::string& program, const std::vector<std::string>& args);
    bool attach(std::int32_t pid);
    bool detach();
    bool kill_target();

    bool is_active() const;
    bool is_stopped() const;
    std::int32_t pid() const;
    std::int32_t active_tid() const;
    const std::string& target_path() const;
    bool is_pie_binary() const;
    std::optional<std::uintptr_t> executable_base() const;
    FollowForkMode follow_fork_mode() const;
    bool catch_syscalls_enabled() const;

    bool continue_execution();
    bool single_step();
    bool next_instruction();
    bool finish_function();
    bool until_address(std::uintptr_t address);
    bool continue_to_syscall();

    bool print_registers();
    std::optional<std::uintptr_t> current_instruction_pointer();
    std::optional<std::uintptr_t> current_stack_pointer();
    bool set_register(const std::string& name, std::uint64_t value);
    bool read_memory(std::uintptr_t address, std::size_t size, std::vector<std::uint8_t>& out);
    bool write_memory(std::uintptr_t address, const std::vector<std::uint8_t>& data);
    bool dump_memory(std::uintptr_t address, std::size_t size, const std::string& path);
    bool find_memory(std::uintptr_t address, std::size_t size, const std::vector<std::uint8_t>& needle);
    bool evaluate_expression(const std::string& expression, std::uint64_t& value);
    bool evaluate_condition_expression(const std::string& expression, bool& value);
    bool collect_backtrace(std::vector<StackFrame>& frames);
    bool print_backtrace();
    bool list_threads() const;
    bool select_thread(std::int32_t tid);
    bool set_follow_fork_mode(FollowForkMode mode);
    bool set_catch_syscalls(bool enabled);
    bool set_delta_enabled(bool enabled);
    bool set_delta_registers_enabled(bool enabled);
    bool set_delta_stack_words(std::size_t words);
    bool print_delta_status() const;
    bool print_last_delta() const;

    bool add_breakpoint(std::uintptr_t address, bool temporary = false);
    bool remove_breakpoint(std::uintptr_t address);
    bool set_breakpoint_enabled(std::uintptr_t address, bool enabled);
    bool set_breakpoint_condition(std::uintptr_t address, const std::string& condition);
    void list_breakpoints() const;
    bool add_watchpoint(std::uintptr_t address, std::size_t size, bool write_only = true);
    bool remove_watchpoint(std::uintptr_t address);
    void list_watchpoints() const;

    bool disassemble(std::uintptr_t address, std::size_t instructions_hint);
    std::optional<std::uintptr_t> resolve_symbol(const std::string& symbol_name);
    bool print_maps() const;

private:
    std::int32_t pid_;
    std::int32_t active_tid_;
    bool stopped_;
    std::string target_path_;
    bool is_pie_;
    std::optional<std::uintptr_t> executable_base_;
    FollowForkMode follow_fork_mode_;
    bool catch_syscalls_;
    bool syscall_stop_pending_exit_;
    bool delta_enabled_;
    bool delta_registers_enabled_;
    std::size_t delta_stack_words_;
    std::string last_delta_report_;
    DeltaSnapshot last_delta_snapshot_;
    std::map<std::string, std::uintptr_t> symbol_cache_;
    std::unordered_map<std::uintptr_t, std::uint8_t> breakpoints_;
    std::unordered_map<std::uintptr_t, std::uint8_t> disabled_breakpoints_;
    std::optional<std::uintptr_t> pending_breakpoint_;
    std::unordered_set<std::uintptr_t> temporary_breakpoints_;
    std::unordered_map<std::uintptr_t, std::string> breakpoint_conditions_;
    std::unordered_set<std::int32_t> traced_tids_;
    std::vector<Watchpoint> watchpoints_;

    void reset_state();
    bool ensure_stopped(const char* action) const;
    bool apply_ptrace_options(std::int32_t pid);
    bool refresh_target_metadata();
    bool wait_for_stop(const char* action);
    bool handle_wait_status(std::int32_t wait_pid, int status);
    bool handle_ptrace_event(std::int32_t wait_pid, unsigned int event);
    bool step_over_breakpoint_if_needed();
    bool restore_all_breakpoints();
    bool continue_to_address(std::uintptr_t address, const char* action);
    bool suspend_pending_breakpoint(std::optional<std::uintptr_t>& suspended_breakpoint);
    bool rearm_breakpoint(std::uintptr_t address);
    bool write_breakpoint_byte(std::uintptr_t address, std::uint8_t byte_value);
    bool decode_instruction(std::uintptr_t address, std::size_t& instruction_size, bool& is_call) const;
    bool evaluate_breakpoint_condition(std::uintptr_t address);
    bool read_register_value(const std::string& name, std::uint64_t& value) const;
    bool set_watchpoint_slot(int slot, std::uintptr_t address, std::size_t size, bool write_only);
    bool clear_watchpoint_slot(int slot);
    std::optional<Watchpoint> find_watchpoint_by_slot(int slot) const;
    bool clear_all_watchpoints();
    std::int32_t tracee_tid() const;
    bool capture_delta_snapshot(DeltaSnapshot& snapshot) const;
    void reset_delta_state();
    void record_stop_delta();
    std::string build_delta_report(const DeltaSnapshot& previous, const DeltaSnapshot& current) const;
};

}  // namespace senri
