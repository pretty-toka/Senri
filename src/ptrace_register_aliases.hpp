#pragma once

#if defined(__linux__)

#include <cstdint>
#include <string>
#include <string_view>
#include <sys/user.h>

namespace senri::detail {

using RegisterField = decltype(user_regs_struct {}.rip) user_regs_struct::*;

struct RegisterAlias {
    std::string_view name;
    RegisterField field;
    unsigned int width_bits;
    unsigned int shift_bits;
    bool zero_extend;
};

constexpr RegisterAlias kRegisterAliases[] = {
    {"rip", &user_regs_struct::rip, 64, 0, false},
    {"rsp", &user_regs_struct::rsp, 64, 0, false},
    {"rbp", &user_regs_struct::rbp, 64, 0, false},
    {"rax", &user_regs_struct::rax, 64, 0, false},
    {"rbx", &user_regs_struct::rbx, 64, 0, false},
    {"rcx", &user_regs_struct::rcx, 64, 0, false},
    {"rdx", &user_regs_struct::rdx, 64, 0, false},
    {"rsi", &user_regs_struct::rsi, 64, 0, false},
    {"rdi", &user_regs_struct::rdi, 64, 0, false},
    {"r8", &user_regs_struct::r8, 64, 0, false},
    {"r9", &user_regs_struct::r9, 64, 0, false},
    {"r10", &user_regs_struct::r10, 64, 0, false},
    {"r11", &user_regs_struct::r11, 64, 0, false},
    {"r12", &user_regs_struct::r12, 64, 0, false},
    {"r13", &user_regs_struct::r13, 64, 0, false},
    {"r14", &user_regs_struct::r14, 64, 0, false},
    {"r15", &user_regs_struct::r15, 64, 0, false},
    {"eflags", &user_regs_struct::eflags, 64, 0, false},
    {"efl", &user_regs_struct::eflags, 64, 0, false},
    {"eax", &user_regs_struct::rax, 32, 0, true},
    {"ebx", &user_regs_struct::rbx, 32, 0, true},
    {"ecx", &user_regs_struct::rcx, 32, 0, true},
    {"edx", &user_regs_struct::rdx, 32, 0, true},
    {"esi", &user_regs_struct::rsi, 32, 0, true},
    {"edi", &user_regs_struct::rdi, 32, 0, true},
    {"esp", &user_regs_struct::rsp, 32, 0, true},
    {"ebp", &user_regs_struct::rbp, 32, 0, true},
    {"r8d", &user_regs_struct::r8, 32, 0, true},
    {"r9d", &user_regs_struct::r9, 32, 0, true},
    {"r10d", &user_regs_struct::r10, 32, 0, true},
    {"r11d", &user_regs_struct::r11, 32, 0, true},
    {"r12d", &user_regs_struct::r12, 32, 0, true},
    {"r13d", &user_regs_struct::r13, 32, 0, true},
    {"r14d", &user_regs_struct::r14, 32, 0, true},
    {"r15d", &user_regs_struct::r15, 32, 0, true},
    {"ax", &user_regs_struct::rax, 16, 0, false},
    {"bx", &user_regs_struct::rbx, 16, 0, false},
    {"cx", &user_regs_struct::rcx, 16, 0, false},
    {"dx", &user_regs_struct::rdx, 16, 0, false},
    {"si", &user_regs_struct::rsi, 16, 0, false},
    {"di", &user_regs_struct::rdi, 16, 0, false},
    {"sp", &user_regs_struct::rsp, 16, 0, false},
    {"bp", &user_regs_struct::rbp, 16, 0, false},
    {"r8w", &user_regs_struct::r8, 16, 0, false},
    {"r9w", &user_regs_struct::r9, 16, 0, false},
    {"r10w", &user_regs_struct::r10, 16, 0, false},
    {"r11w", &user_regs_struct::r11, 16, 0, false},
    {"r12w", &user_regs_struct::r12, 16, 0, false},
    {"r13w", &user_regs_struct::r13, 16, 0, false},
    {"r14w", &user_regs_struct::r14, 16, 0, false},
    {"r15w", &user_regs_struct::r15, 16, 0, false},
    {"al", &user_regs_struct::rax, 8, 0, false},
    {"bl", &user_regs_struct::rbx, 8, 0, false},
    {"cl", &user_regs_struct::rcx, 8, 0, false},
    {"dl", &user_regs_struct::rdx, 8, 0, false},
    {"sil", &user_regs_struct::rsi, 8, 0, false},
    {"dil", &user_regs_struct::rdi, 8, 0, false},
    {"spl", &user_regs_struct::rsp, 8, 0, false},
    {"bpl", &user_regs_struct::rbp, 8, 0, false},
    {"r8b", &user_regs_struct::r8, 8, 0, false},
    {"r9b", &user_regs_struct::r9, 8, 0, false},
    {"r10b", &user_regs_struct::r10, 8, 0, false},
    {"r11b", &user_regs_struct::r11, 8, 0, false},
    {"r12b", &user_regs_struct::r12, 8, 0, false},
    {"r13b", &user_regs_struct::r13, 8, 0, false},
    {"r14b", &user_regs_struct::r14, 8, 0, false},
    {"r15b", &user_regs_struct::r15, 8, 0, false},
    {"ah", &user_regs_struct::rax, 8, 8, false},
    {"bh", &user_regs_struct::rbx, 8, 8, false},
    {"ch", &user_regs_struct::rcx, 8, 8, false},
    {"dh", &user_regs_struct::rdx, 8, 8, false},
};

inline const RegisterAlias* find_register_alias(const std::string& name) {
    for (const auto& alias : kRegisterAliases) {
        if (alias.name == name) {
            return &alias;
        }
    }
    return nullptr;
}

inline std::uint64_t read_register_alias(const user_regs_struct& regs, const RegisterAlias& alias) {
    const std::uint64_t value = static_cast<std::uint64_t>(regs.*(alias.field));
    if (alias.width_bits >= 64) {
        return value;
    }
    const std::uint64_t width_mask = (std::uint64_t{1} << alias.width_bits) - 1;
    return (value >> alias.shift_bits) & width_mask;
}

inline void apply_register_alias(user_regs_struct& regs, const RegisterAlias& alias, std::uint64_t value) {
    auto& field = regs.*(alias.field);
    if (alias.width_bits >= 64) {
        field = value;
        return;
    }

    const std::uint64_t width_mask = (std::uint64_t{1} << alias.width_bits) - 1;
    if (alias.zero_extend) {
        field = value & width_mask;
        return;
    }

    const std::uint64_t shifted_mask = width_mask << alias.shift_bits;
    const std::uint64_t current = static_cast<std::uint64_t>(field);
    const std::uint64_t patched =
        (current & ~shifted_mask) | ((value & width_mask) << alias.shift_bits);
    field = patched;
}

}  // namespace senri::detail

#endif
