// ============================================================================
//  arch.inc — x86-64 (Linux). GNU as, Intel syntax.
//
//  Calling convention: System V AMD64, extended for multi-value returns.
//    args      rdi, rsi, rdx, rcx, r8, r9        (same order as x0..x5 on arm64)
//    results   rax, then rdx, then rcx           ((ptr, len) => rax:rdx;
//                                                 (type, a, b) => rax, rdx, rcx)
//    callee-saved   rbx, r12, r13, r14, r15, rbp (rbp is the frame pointer)
//    caller-saved   rax, rcx, rdx, rsi, rdi, r8-r11 — assume any call kills them
//    rsp is 16-byte aligned at every `call`.
//  Strings are usually passed as slices: (rdi = ptr, rsi = len).
//
//  Comments in x86 files use '#'. Note that GNU as macro names are
//  case-insensitive and shadow instructions: the ENTER/LEAVE macros below
//  replace the `enter`/`leave` instructions, which must not be used.
// ============================================================================
.intel_syntax noprefix
// Lets shared includes (thread.inc) pick their x86-64 branch.
.equ ARCH_X86_64, 1

// Load the address of a symbol (RIP-relative).
.macro LA reg, sym
    lea \reg, [rip + \sym]
.endm

// Load a 64-bit global value.
.macro LDG reg, sym
    mov \reg, qword ptr [rip + \sym]
.endm

// Store a 64-bit register into a global (tmp is accepted for arm64 parity).
.macro STG reg, sym, tmp=
    mov qword ptr [rip + \sym], \reg
.endm

// REG_BOUNDS rs, re, name — rs = the first entry of registry <name>, re = its
// end (registry.inc); the linker's __start_/__stop_ symbols (ELF).
.macro REG_BOUNDS rs, re, name
    lea \rs, [rip + __start_ingot_\name]
    lea \re, [rip + __stop_ingot_\name]
.endm

// Load the address of an inline C string literal.
.macro LSTR reg, text
    SECTION_CSTRING
l_str_\@: .asciz "\text"
    SECTION_TEXT
    lea \reg, [rip + l_str_\@]
.endm

.macro FN name
    SECTION_TEXT
    .globl \name
    .p2align 4
\name:
.endm

// Frame: rbp + the five callee-saved registers, plus `locals` bytes of
// 16-byte-aligned scratch at [rsp] .. [rsp + locals - 1].
//     ENTER        // no locals
//     ENTER 32     // 32 bytes at [rsp]
// LEAVE restores everything (any rsp adjustment in between is undone).
.macro ENTER locals=0
    push rbp
    mov rbp, rsp
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp, 8 + ((\locals + 15) & ~15)
.endm

.macro LEAVE
    lea rsp, [rbp - 40]
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret
.endm

// ---------------------------------------------------------------------------
//  Controller helpers
// ---------------------------------------------------------------------------
// view_with "key", <reg holding cstr>
.macro WITH_CSTR key, reg
    mov rsi, \reg
    LSTR rdi, "\key"
    call _view_with_cstr
.endm

.macro WITH_LIT key, text
    LSTR rsi, "\text"
    LSTR rdi, "\key"
    call _view_with_cstr
.endm

.macro VIEW name
    LSTR rdi, "\name"
    call _view
.endm
