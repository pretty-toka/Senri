# Senri

Senri is a lightweight Linux debugger for reverse engineering practice, implemented in C++20 on top of `ptrace`.

## Features

- process control: `run`, `attach`, `detach`
- execution control: `continue` (`c`), `si`
- software breakpoint (`INT3`) set/remove/list
- register view/set (`regs`, `setreg`)
- memory inspect (`x/<count><fmt><size> <addr>`)
- symbol-aware address resolution (`b main`, `disas main`)
- Capstone-based runtime disassembly
- PIE/ASLR-aware symbol address handling
- `/proc/<pid>/maps` view (`maps`)
- ptrace event reporting (`fork`, `vfork`, `clone`, `exec`, `exit`)

## Platform

- OS: Linux (including WSL)
- Architecture: x86_64 target process
- Compiler: GCC or Clang (C++20)
- Build system: CMake (>= 3.20)

## Build

### Preset build (recommended)

```bash
cmake --preset debug
cmake --build --preset debug -j
```

Output binary:

- `build/senri`

### Manual build

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Debug
cmake --build build -j
```

## Install (`senri` command)

```bash
cmake --preset release
cmake --build --preset release -j
cmake --install build-release --prefix ~/.local
```

Add to `PATH` (choose your shell):

```bash
# bash
echo 'export PATH="$HOME/.local/bin:$PATH"' >> ~/.bashrc
source ~/.bashrc

# zsh (oh-my-zsh)
echo 'export PATH="$HOME/.local/bin:$PATH"' >> ~/.zshrc
source ~/.zshrc
```

Then run:

```bash
senri
```

## Quick Start

```text
senri
run <target> [args...]
b main
c
regs
disas main 10
```

## REPL Commands

- `help` - show command list
- `run <path> [args...]` - launch target
- `attach <pid>` - attach to existing process
- `detach` - detach current session
- `status` - show session state
- `continue` / `c` - continue execution
- `si` - execute one instruction
- `regs` - print registers
- `setreg <reg> <value>` - modify register value
- `b <addr|symbol>` - set breakpoint
- `del <addr|symbol>` - remove breakpoint
- `bl` - list breakpoints
- `x/<count><fmt><size> <addr>` - inspect memory
- `disas <addr|symbol> [count]` - disassemble around address
- `maps` - print `/proc/<pid>/maps`
- `pid` - print active pid
- `quit` / `q` - exit

## External Libraries / Tools Used

| Name | Type | Used for | Notes |
|---|---|---|---|
| Linux `ptrace` API | system API | process control, breakpoints, stepping, register/memory access | core debugger backend |
| Capstone (v5) | library | runtime disassembly (`disas`) | linked via `pkg-config` if available, otherwise fetched by CMake `FetchContent` |
| GNU `nm` (binutils) | external tool | symbol address lookup | used to resolve symbol names to addresses |
| `/proc/<pid>/maps` | procfs interface | memory map view, PIE base detection | used by `maps` command and symbol relocation logic |
| CMake | build tool | configure/build/install | presets included (`debug`, `release`) |

## Project Structure

```text
include/senri/
  ptrace_session.hpp
  repl.hpp
src/
  main.cpp
  repl.cpp
  repl_helpers.cpp
  repl_detail.hpp
  ptrace_session_core.cpp
  ptrace_session_lifecycle.cpp
  ptrace_session_execution.cpp
  ptrace_session_inspect.cpp
  ptrace_session_utils.cpp
  ptrace_session_detail.hpp
```

## Current Scope / Limitations

- Linux-only implementation
- currently focused on x86_64 flow
- no GUI/TUI frontend (CLI only)
