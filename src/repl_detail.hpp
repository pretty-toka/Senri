#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace senri {

class PtraceSession;

namespace repl_detail {

bool parse_u64(const std::string& text, std::uint64_t& value);
bool parse_hex_bytes(const std::vector<std::string>& tokens, std::size_t start_index, std::vector<std::uint8_t>& out);
std::vector<std::string> split_tokens(const std::string& line);
void print_help();
bool resolve_address_token(PtraceSession& session, const std::string& token, std::uintptr_t& out_addr);
void print_memory_values(std::uintptr_t base, const std::vector<std::uint8_t>& bytes, std::size_t unit_size);
std::string build_prompt(const PtraceSession& session);

}  // namespace repl_detail

}  // namespace senri
