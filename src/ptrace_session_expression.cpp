#include "senri/ptrace_session.hpp"

#include "ptrace_register_aliases.hpp"
#include "ptrace_session_detail.hpp"

#include <cctype>
#include <cstdint>
#include <optional>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>

#if defined(__linux__)
#include <sys/ptrace.h>
#include <sys/user.h>
#endif

namespace senri {

namespace {

#if defined(__linux__)
bool resolve_register_operand(const PtraceSession& session, const std::string& name, std::uint64_t& value) {
    if (!session.is_active() || !session.is_stopped()) {
        return false;
    }

    user_regs_struct regs {};
    if (ptrace(PTRACE_GETREGS, session.active_tid(), nullptr, &regs) == -1) {
        return false;
    }

    const auto* alias = detail::find_register_alias(detail::to_lower(name));
    if (alias == nullptr) {
        return false;
    }
    value = detail::read_register_alias(regs, *alias);
    return true;
}
#endif

class ExpressionParser {
public:
    ExpressionParser(PtraceSession& session, std::string expression)
        : session_(session), expression_(std::move(expression)) {}

    bool parse(std::uint64_t& value) {
        skip_spaces();
        const auto parsed = parse_logical_or();
        if (!parsed.has_value()) {
            return false;
        }
        skip_spaces();
        if (!eof()) {
            return false;
        }
        value = *parsed;
        return true;
    }

private:
    PtraceSession& session_;
    std::string expression_;
    std::size_t pos_ = 0;

    bool eof() const {
        return pos_ >= expression_.size();
    }

    char peek() const {
        return eof() ? '\0' : expression_[pos_];
    }

    void skip_spaces() {
        while (!eof() && std::isspace(static_cast<unsigned char>(expression_[pos_])) != 0) {
            ++pos_;
        }
    }

    bool consume(char ch) {
        skip_spaces();
        if (peek() != ch) {
            return false;
        }
        ++pos_;
        return true;
    }

    bool consume(const char* token) {
        skip_spaces();
        const std::string_view needle(token);
        if (expression_.compare(pos_, needle.size(), needle) != 0) {
            return false;
        }
        pos_ += needle.size();
        return true;
    }

    std::optional<std::uint64_t> parse_logical_or() {
        auto lhs = parse_logical_and();
        if (!lhs.has_value()) {
            return std::nullopt;
        }

        while (consume("||")) {
            auto rhs = parse_logical_and();
            if (!rhs.has_value()) {
                return std::nullopt;
            }
            *lhs = ((*lhs != 0U) || (*rhs != 0U)) ? 1U : 0U;
        }
        return lhs;
    }

    std::optional<std::uint64_t> parse_logical_and() {
        auto lhs = parse_bitwise_or();
        if (!lhs.has_value()) {
            return std::nullopt;
        }

        while (consume("&&")) {
            auto rhs = parse_bitwise_or();
            if (!rhs.has_value()) {
                return std::nullopt;
            }
            *lhs = ((*lhs != 0U) && (*rhs != 0U)) ? 1U : 0U;
        }
        return lhs;
    }

    std::optional<std::uint64_t> parse_bitwise_or() {
        auto lhs = parse_bitwise_xor();
        if (!lhs.has_value()) {
            return std::nullopt;
        }

        while (true) {
            skip_spaces();
            if (expression_.compare(pos_, 2, "||") == 0 || peek() != '|') {
                return lhs;
            }
            ++pos_;
            auto rhs = parse_bitwise_xor();
            if (!rhs.has_value()) {
                return std::nullopt;
            }
            *lhs |= *rhs;
        }
    }

    std::optional<std::uint64_t> parse_bitwise_xor() {
        auto lhs = parse_bitwise_and();
        if (!lhs.has_value()) {
            return std::nullopt;
        }

        while (consume('^')) {
            auto rhs = parse_bitwise_and();
            if (!rhs.has_value()) {
                return std::nullopt;
            }
            *lhs ^= *rhs;
        }
        return lhs;
    }

    std::optional<std::uint64_t> parse_bitwise_and() {
        auto lhs = parse_equality();
        if (!lhs.has_value()) {
            return std::nullopt;
        }

        while (true) {
            skip_spaces();
            if (expression_.compare(pos_, 2, "&&") == 0 || peek() != '&') {
                return lhs;
            }
            ++pos_;
            auto rhs = parse_equality();
            if (!rhs.has_value()) {
                return std::nullopt;
            }
            *lhs &= *rhs;
        }
    }

    std::optional<std::uint64_t> parse_equality() {
        auto lhs = parse_relational();
        if (!lhs.has_value()) {
            return std::nullopt;
        }

        while (true) {
            if (consume("==")) {
                auto rhs = parse_relational();
                if (!rhs.has_value()) {
                    return std::nullopt;
                }
                *lhs = (*lhs == *rhs) ? 1U : 0U;
                continue;
            }
            if (consume("!=")) {
                auto rhs = parse_relational();
                if (!rhs.has_value()) {
                    return std::nullopt;
                }
                *lhs = (*lhs != *rhs) ? 1U : 0U;
                continue;
            }
            return lhs;
        }
    }

    std::optional<std::uint64_t> parse_relational() {
        auto lhs = parse_shift();
        if (!lhs.has_value()) {
            return std::nullopt;
        }

        while (true) {
            if (consume("<=")) {
                auto rhs = parse_shift();
                if (!rhs.has_value()) {
                    return std::nullopt;
                }
                *lhs = (*lhs <= *rhs) ? 1U : 0U;
                continue;
            }
            if (consume(">=")) {
                auto rhs = parse_shift();
                if (!rhs.has_value()) {
                    return std::nullopt;
                }
                *lhs = (*lhs >= *rhs) ? 1U : 0U;
                continue;
            }
            if (consume('<')) {
                auto rhs = parse_shift();
                if (!rhs.has_value()) {
                    return std::nullopt;
                }
                *lhs = (*lhs < *rhs) ? 1U : 0U;
                continue;
            }
            if (consume('>')) {
                auto rhs = parse_shift();
                if (!rhs.has_value()) {
                    return std::nullopt;
                }
                *lhs = (*lhs > *rhs) ? 1U : 0U;
                continue;
            }
            return lhs;
        }
    }

    std::optional<std::uint64_t> parse_shift() {
        auto lhs = parse_additive();
        if (!lhs.has_value()) {
            return std::nullopt;
        }

        while (true) {
            if (consume("<<")) {
                auto rhs = parse_additive();
                if (!rhs.has_value() || *rhs >= 64U) {
                    return std::nullopt;
                }
                *lhs <<= *rhs;
                continue;
            }
            if (consume(">>")) {
                auto rhs = parse_additive();
                if (!rhs.has_value() || *rhs >= 64U) {
                    return std::nullopt;
                }
                *lhs >>= *rhs;
                continue;
            }
            return lhs;
        }
    }

    std::optional<std::uint64_t> parse_additive() {
        auto lhs = parse_multiplicative();
        if (!lhs.has_value()) {
            return std::nullopt;
        }

        while (true) {
            if (consume('+')) {
                auto rhs = parse_multiplicative();
                if (!rhs.has_value()) {
                    return std::nullopt;
                }
                *lhs += *rhs;
                continue;
            }
            if (consume('-')) {
                auto rhs = parse_multiplicative();
                if (!rhs.has_value()) {
                    return std::nullopt;
                }
                *lhs -= *rhs;
                continue;
            }
            return lhs;
        }
    }

    std::optional<std::uint64_t> parse_multiplicative() {
        auto lhs = parse_unary();
        if (!lhs.has_value()) {
            return std::nullopt;
        }

        while (true) {
            if (consume('*')) {
                auto rhs = parse_unary();
                if (!rhs.has_value()) {
                    return std::nullopt;
                }
                *lhs *= *rhs;
                continue;
            }
            if (consume('/')) {
                auto rhs = parse_unary();
                if (!rhs.has_value() || *rhs == 0U) {
                    return std::nullopt;
                }
                *lhs /= *rhs;
                continue;
            }
            if (consume('%')) {
                auto rhs = parse_unary();
                if (!rhs.has_value() || *rhs == 0U) {
                    return std::nullopt;
                }
                *lhs %= *rhs;
                continue;
            }
            return lhs;
        }
    }

    std::optional<std::uint64_t> parse_unary() {
        skip_spaces();
        if (eof()) {
            return std::nullopt;
        }

        if (consume('+')) {
            return parse_unary();
        }
        if (consume('-')) {
            auto value = parse_unary();
            if (!value.has_value()) {
                return std::nullopt;
            }
            return static_cast<std::uint64_t>(0U - *value);
        }
        if (consume('!')) {
            auto value = parse_unary();
            if (!value.has_value()) {
                return std::nullopt;
            }
            return (*value == 0U) ? 1U : 0U;
        }
        if (consume('~')) {
            auto value = parse_unary();
            if (!value.has_value()) {
                return std::nullopt;
            }
            return ~(*value);
        }
        if (consume('*')) {
            auto address = parse_unary();
            if (!address.has_value()) {
                return std::nullopt;
            }
            std::vector<std::uint8_t> bytes;
            if (!session_.read_memory(static_cast<std::uintptr_t>(*address), sizeof(std::uint64_t), bytes) ||
                bytes.size() < sizeof(std::uint64_t)) {
                return std::nullopt;
            }

            std::uint64_t value = 0;
            for (std::size_t i = 0; i < sizeof(std::uint64_t); ++i) {
                value |= static_cast<std::uint64_t>(bytes[i]) << (8 * i);
            }
            return value;
        }
        if (consume('(')) {
            auto value = parse_logical_or();
            if (!value.has_value() || !consume(')')) {
                return std::nullopt;
            }
            return value;
        }

        return parse_primary();
    }

    std::optional<std::uint64_t> parse_primary() {
        skip_spaces();
        if (eof()) {
            return std::nullopt;
        }

        const std::size_t start = pos_;
        if (expression_[pos_] == '$') {
            ++pos_;
        }

        if (pos_ < expression_.size() &&
            (std::isalpha(static_cast<unsigned char>(expression_[pos_])) != 0 || expression_[pos_] == '_')) {
            ++pos_;
            while (pos_ < expression_.size() &&
                   (std::isalnum(static_cast<unsigned char>(expression_[pos_])) != 0 || expression_[pos_] == '_')) {
                ++pos_;
            }
        } else {
            while (pos_ < expression_.size() &&
                   (std::isalnum(static_cast<unsigned char>(expression_[pos_])) != 0 || expression_[pos_] == 'x' ||
                    expression_[pos_] == 'X')) {
                ++pos_;
            }
        }

        const std::string token = expression_.substr(start, pos_ - start);
        if (token.empty()) {
            return std::nullopt;
        }

        if (token[0] == '$') {
            std::uint64_t value = 0;
            if (!resolve_register_operand(session_, token.substr(1), value)) {
                return std::nullopt;
            }
            return value;
        }

        std::uint64_t register_value = 0;
        if (resolve_register_operand(session_, token, register_value)) {
            return register_value;
        }

        try {
            std::size_t parsed = 0;
            const std::uint64_t numeric = std::stoull(token, &parsed, 0);
            if (parsed == token.size()) {
                return numeric;
            }
        } catch (...) {
        }

        const auto symbol = session_.resolve_symbol(token);
        if (symbol.has_value()) {
            return *symbol;
        }

        return std::nullopt;
    }
};

}  // namespace

bool PtraceSession::evaluate_expression(const std::string& expression, std::uint64_t& value) {
    if (!ensure_stopped("evaluate expression")) {
        return false;
    }
    ExpressionParser parser(*this, expression);
    if (!parser.parse(value)) {
        std::ostringstream oss;
        oss << "invalid expression: " << expression;
        detail::log_err(oss.str());
        return false;
    }
    return true;
}

bool PtraceSession::evaluate_condition_expression(const std::string& expression, bool& value) {
    std::uint64_t raw = 0;
    if (!evaluate_expression(expression, raw)) {
        return false;
    }
    value = raw != 0U;
    return true;
}

bool PtraceSession::read_register_value(const std::string& name, std::uint64_t& value) const {
    return resolve_register_operand(*this, name, value);
}

}  // namespace senri
