# Senri

Senri is a lightweight Linux debugger for reverse engineering practice, implemented in C++20 on top of `ptrace`.

## Features

- process control: `run` (`r`), `start`, `set args`, `attach`, `detach`, `kill`
- fork/syscall control: `set follow-fork-mode`, `catch syscall`, `syscall`
- delta tracing: `delta`, `delta regs`, `delta stack`
- execution control: `continue` (`c`), `si`/`s`, `next`/`ni`/`n`, `until`/`u`, `finish`/`f`
- software breakpoint (`INT3`) set/remove/list, temporary breakpoints, enable/disable, expression-based conditions
- hardware watchpoint set/remove/list (`watch`, `awatch`, `rwatch`, `delw`, `wl`)
- register view/set (`regs`, `info registers`, `setreg`) with common x86_64 aliases
- expression evaluation (`print`, `p`) for registers, symbols, dereference, arithmetic, bitwise, and logical operators
- memory inspect/dump/search/patch (`x/...`, `dump`, `find`, `findstr`, `patch`)
- frame navigation (`bt`, `frame`, `up`, `down`, `info frame`)
- thread inspection/switching (`info threads`, `thread`)
- ANSI split-screen TUI (`tui`) with pane focus, key-driven scrolling, registers, disassembly, memory, stack, and state panes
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
start <target> [args...]
set follow-fork-mode child
catch syscall on
syscall
i r
tbreak mix_values
condition verify_token $rdi != 0
u verify_token
p $rip
x/3i $rip
x/2gx $rsp
tui
scroll stack down 4
tui
disas main 10
```

## REPL Commands

- `help` - show command list
- `run [path] [args...]` / `r [path] [args...]` - launch target or rerun last target
- `start [path] [args...]` - run target and stop at `main` when available
- `set args [args...]` - set default arguments for future `run` / `start`
- `set follow-fork-mode [=] <parent|child>` - choose active process after `fork` / `vfork`
- `attach <pid>` - attach to existing process
- `detach` - detach current session
- `kill` - terminate current target
- `catch syscall [on|off]` - toggle syscall-stop mode
- `delta [status|on|off|show]` - stop-to-stop diff of tracked state
- `delta regs <on|off>` - include register changes in delta output
- `delta stack <n>` - track the top `n` qwords at `RSP` for delta output
- `tui` - enter the split-screen TUI
- `status` - show session state
- `continue` / `c` - continue execution
- `si` / `s` - execute one instruction
- `next` / `ni` / `n` - step over calls
- `until` / `u <addr|symbol>` - continue until a specific address
- `finish` / `f` - run until the current function returns
- `syscall` - continue until the next syscall stop
- `regs` - print registers
- `info registers` / `i r` - gdb-style register alias
- `info threads` / `i t` - list currently traced threads
- `thread <tid>` - switch active thread
- `print` / `p <expr>` - evaluate a simple expression
- `setreg <reg> <value>` - modify register value (`eax`, `ax`, `al`, `ah`, `r8d`, ...)
- `b <addr|symbol>` - set breakpoint
- `tbreak <addr|symbol>` - set one-shot breakpoint
- `del <addr|symbol>` - remove breakpoint
- `enable <addr|symbol>` - enable breakpoint
- `disable <addr|symbol>` - disable breakpoint
- `condition <addr|symbol> <expr|clear>` - set or clear a breakpoint condition
- `bl` - list breakpoints
- `info breakpoints` / `i b` - gdb-style breakpoint alias
- `watch <addr|symbol> [size]` - set a write watchpoint (1/2/4/8 bytes)
- `awatch <addr|symbol> [size]` - set an access watchpoint
- `rwatch <addr|symbol> [size]` - access-watch fallback on x86_64
- `delw <addr|symbol>` - remove a watchpoint
- `wl` - list watchpoints
- `info watchpoints` / `i w` - gdb-style watchpoint alias
- `x/<count><fmt><size> <addr>` - inspect memory
- `x/3i <addr|expr>` - disassemble from an address expression
- `x/s <addr|expr>` - print a C string from memory
- `x/2gx <addr|expr>` - print giant-word hex values
- `dump <addr|symbol> <size> <path>` - dump a memory range to a file
- `find <addr|symbol> <size> <hex-bytes...>` - search memory for raw bytes
- `findstr <addr|symbol> <size> <text...>` - search memory for ASCII text
- `patch <addr|symbol> <hex-bytes...>` - patch memory bytes
- `bt` - print a frame-pointer backtrace
- `frame [n]` - show or select a frame
- `up [n]` / `down [n]` - move between frames
- `info frame` - print details for the selected frame
- `disas <addr|symbol> [count]` - disassemble around address
- `maps` - print `/proc/<pid>/maps`
- `info proc mappings` - gdb-style maps alias
- `pid` - print active pid
- `focus <addr|symbol>` - set the TUI memory pane base address
- `scroll <disasm|mem|stack> <up|down> [count]` - scroll a TUI pane
- `refresh` - redraw the TUI panes
- `quit` / `q` - exit

### Input Notes

- In the normal CLI prompt, `r` is an alias for `run`
- When typing `r <path>`, `run <path>`, or `start <path>` in an interactive terminal, `Tab` completes the target path
- When `delta on` is enabled, every stop prints a compact diff of changed registers and tracked stack slots
- Breakpoint conditions use the same expression engine as `print`, so forms like `(rdi == 2) && (*(rsp) != 0)` work
- `print` supports registers/symbols, `*`, `/`, `%`, `+`, `-`, `<<`, `>>`, `&`, `|`, `^`, `!`, `~`, comparisons, `&&`, `||`, and parentheses
- `x` accepts direct addresses, symbols, and expressions such as `$rip`, `rsp+0x20`, or `main+0x10`
- In `tui`, `Tab` or `h/l` changes the focused pane, `j/k` scrolls, `J/K` page-scrolls, `r` refreshes, and `q` exits
- `rwatch` falls back to an access watchpoint because x86_64 debug registers do not support true read-only traps
- `info threads` can switch only to tids currently traced by this session

## External Libraries / Tools Used

| Name | Type | Used for | Notes |
|---|---|---|---|
| Linux `ptrace` API | system API | process control, breakpoints, stepping, register/memory access | core debugger backend |
| ANSI escape sequences | terminal capability | full-screen TUI drawing and redraw | no `ncurses` dependency |
| x86_64 debug registers (`DR0-DR7`) | CPU facility via `ptrace` | hardware watchpoints | supports up to 4 slots, write/access traps |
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
  repl_terminal.cpp
  repl_terminal.hpp
  repl_commands_delta.cpp
  repl_commands.cpp
  repl_commands_session.cpp
  repl_commands_execution.cpp
  repl_commands_breakpoints.cpp
  repl_commands_frames.cpp
  repl_commands_inspect.cpp
  repl_helpers.cpp
  repl_detail.hpp
  repl_tui.cpp
  repl_tui_detail.hpp
  repl_tui_stack.cpp
  ptrace_session_core.cpp
  ptrace_session_lifecycle.cpp
  ptrace_session_execution.cpp
  ptrace_session_breakpoints.cpp
  ptrace_session_delta.cpp
  ptrace_session_expression.cpp
  ptrace_session_inspect.cpp
  ptrace_session_stack.cpp
  ptrace_session_threads.cpp
  ptrace_session_memory_tools.cpp
  ptrace_register_aliases.hpp
  ptrace_session_registers.cpp
  ptrace_session_utils.cpp
  ptrace_session_detail.hpp
```

## Current Scope / Limitations

- Linux-only implementation
- currently focused on x86_64 flow
- backtrace expects frame pointers (`-fno-omit-frame-pointer` gives best results)
- watchpoints currently use x86_64 hardware debug registers; `rwatch` is approximated as an access watchpoint
- thread switching works only for tids traced by the current ptrace session
- TUI uses ANSI terminal control and is intended for Linux terminals / WSL shells
