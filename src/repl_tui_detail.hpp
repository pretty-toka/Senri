#pragma once

#include <string>
#include <vector>

namespace senri {

class PtraceSession;

namespace tui_detail {

std::vector<std::string> build_stack_lines(PtraceSession& session, std::ptrdiff_t offset_bytes);

}  // namespace tui_detail

}  // namespace senri
