// ============================================================================
//  arch.inc — AArch64 (Apple Silicon, or any arm64 Linux)
//
//  Calling convention: standard AAPCS64 / Apple arm64 ABI.
//    x0-x7   arguments / results        x19-x28  callee-saved
//    x9-x15  scratch                    x29 fp, x30 lr, sp 16-byte aligned
//  Strings are usually passed as slices: (x0 = ptr, x1 = len).
// ============================================================================

// Load the address of a symbol (PC-relative, PIE safe).
.macro LA reg, sym
.if OS_DARWIN
    adrp \reg, \sym@PAGE
    add  \reg, \reg, \sym@PAGEOFF
.else
    adrp \reg, \sym
    add  \reg, \reg, :lo12:\sym
.endif
.endm

// Load a 64-bit global value.
.macro LDG reg, sym
.if OS_DARWIN
    adrp \reg, \sym@PAGE
    ldr  \reg, [\reg, \sym@PAGEOFF]
.else
    adrp \reg, \sym
    ldr  \reg, [\reg, :lo12:\sym]
.endif
.endm

// Store a 64-bit register into a global (clobbers \tmp).
.macro STG reg, sym, tmp
.if OS_DARWIN
    adrp \tmp, \sym@PAGE
    str  \reg, [\tmp, \sym@PAGEOFF]
.else
    adrp \tmp, \sym
    str  \reg, [\tmp, :lo12:\sym]
.endif
.endm

// REG_BOUNDS rs, re, name — rs = the first entry of registry <name>, re = its
// end (registry.inc). Mach-O: ld64's section$start$/section$end$ symbols;
// ELF: the linker's __start_/__stop_ symbols.
.macro REG_BOUNDS rs, re, name
.if OS_DARWIN
    adrp \rs, "section$start$__DATA$__ig_\name"@PAGE
    add  \rs, \rs, "section$start$__DATA$__ig_\name"@PAGEOFF
    adrp \re, "section$end$__DATA$__ig_\name"@PAGE
    add  \re, \re, "section$end$__DATA$__ig_\name"@PAGEOFF
.else
    adrp \rs, __start_ingot_\name
    add  \rs, \rs, :lo12:__start_ingot_\name
    adrp \re, __stop_ingot_\name
    add  \re, \re, :lo12:__stop_ingot_\name
.endif
.endm

// Load the address of an inline C string literal.
.macro LSTR reg, text
    SECTION_CSTRING
l_str_\@: .asciz "\text"
    SECTION_TEXT
    LA \reg, l_str_\@
.endm

// Function entry/exit with a frame record plus N callee-saved pairs.
.macro FN name
    SECTION_TEXT
    .globl \name
    .p2align 2
\name:
.endm

.macro ENTER
    stp x29, x30, [sp, #-96]!
    mov x29, sp
    stp x19, x20, [sp, #16]
    stp x21, x22, [sp, #32]
    stp x23, x24, [sp, #48]
    stp x25, x26, [sp, #64]
    stp x27, x28, [sp, #80]
.endm

.macro LEAVE
    ldp x19, x20, [sp, #16]
    ldp x21, x22, [sp, #32]
    ldp x23, x24, [sp, #48]
    ldp x25, x26, [sp, #64]
    ldp x27, x28, [sp, #80]
    ldp x29, x30, [sp], #96
    ret
.endm

// ---------------------------------------------------------------------------
//  Controller helpers
// ---------------------------------------------------------------------------
// view_with "key", <reg holding cstr>
.macro WITH_CSTR key, reg
    mov x1, \reg
    LSTR x0, "\key"
    bl _view_with_cstr
.endm

.macro WITH_LIT key, text
    LSTR x1, "\text"
    LSTR x0, "\key"
    bl _view_with_cstr
.endm

.macro VIEW name
    LSTR x0, "\name"
    bl _view
.endm
