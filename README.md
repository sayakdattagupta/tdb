<p align="center">
  <img src="assets/banner.svg" alt="tdb" width="420">
</p>

A tiny debugger for x86_64 Linux, written in pure C using `ptrace`. It sets a software breakpoint in a program, stops it every time that breakpoint is hit, prints the registers, and lets the program resume.

---

# Features
- Launches a target under `ptrace` and stops it before its first instruction runs
- Works with PIE binaries: finds the randomized load base in `/proc/<pid>/maps` at runtime
- Software breakpoints using `int3` (`0xCC`)
- Register dump on every hit (`rip`, `rsp`, `rbp`, `rax`, `rdi`, `rsi`)
- Persistent breakpoints: steps over the original instruction and re-arms after every hit
- Signals that aren't meant for the debugger (e.g. `SIGSEGV`) are passed through to the target
- Reports the target's exit status and the total number of hits

## Example
```
$ ./tdb target/testprog 1149

[tdb] breakpoint set at 0x5604ee386149 (original byte 0x55)
Welcome to the test program

[tdb] hit #1
  rip: 0x00005604ee38614a   rax: 0x0000000000000002
  rsp: 0x00007ffe537a7938   rdi: 0x0000000000000002
  rbp: 0x00007ffe537a7950   rsi: 0x0000000000000003

Sum of 2 and 3 is: 5

[tdb] hit #2
  rip: 0x00005604ee38614a   rax: 0x0000000000000003
  rsp: 0x00007ffe537a7938   rdi: 0x0000000000000003
  rbp: 0x00007ffe537a7950   rsi: 0x0000000000000004

Sum of 3 and 4 is: 7

[tdb] hit #3
  rip: 0x00005604ee38614a   rax: 0x0000000000000004
  rsp: 0x00007ffe537a7938   rdi: 0x0000000000000004
  rbp: 0x00007ffe537a7950   rsi: 0x0000000000000005

Sum of 4 and 5 is: 9
Thanks for using my program!

[tdb] Child exited normally with status 0

[tdb] Number of hits: 3
```
`1149` is the offset of the first instruction of `sum(a, b)` in `target/testprog`. The arguments show up in `rdi` and `rsi` on every call.

# How it works
1. `tdb` forks. The child calls `PTRACE_TRACEME` and then `execvp`s the target, so the kernel stops it with a `SIGTRAP` right after `exec`, before any of its code has run.
2. At that stop, `tdb` reads `/proc/<pid>/maps`, finds the target's mapping with file offset 0 (the load base), and adds the offset passed on the command line to get the real address.
3. It reads the 8-byte word at that address with `PTRACE_PEEKDATA`, saves it, and writes it back with the lowest byte replaced by `0xCC` using `PTRACE_POKEDATA`.
4. When the CPU executes the `int3`, the child stops with `SIGTRAP` and `rip` one byte past the breakpoint. `tdb` reads the registers with `PTRACE_GETREGS`, checks that `rip - 1` is its breakpoint, and prints them.
5. To continue, it restores the original word, moves `rip` back to the breakpoint address with `PTRACE_SETREGS`, executes that one instruction with `PTRACE_SINGLESTEP`, writes `0xCC` back, and resumes with `PTRACE_CONT`.

# Getting Started
## Prerequisites
- GCC
- GNU Make
- x86_64 Linux environment

## Running
`make` builds both `tdb` and the test program in `target/`.

Find the offset of the instruction you want to break on:
```
objdump -d --disassemble=sum target/testprog
```
The number to the left of each instruction is its offset (e.g. `1149` for the first instruction of `sum`). Then run:
```
./tdb target/testprog 1149
```
Offsets are in hex, with or without the `0x`.

Use `make clean` to clean up build artifacts.

# License
Distributed under the GNU GPLv3.0 License.
