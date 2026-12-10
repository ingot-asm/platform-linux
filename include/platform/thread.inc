// ============================================================================
//  platform/thread.inc — the thread block: the fixed header of every thread's
//  context region and the macros that find it (TCTX, TLA, TLDG, TSTG).
//  Part of the platform interface (PACKAGES.md, "The packages"): every
//  platform package ships this file IDENTICALLY (tools/packages.sh checks),
//  because the platform creates the regions and Core lays its per-thread
//  state (core/thread.inc, TVAR) after TC_V. Needs os.inc and arch.inc first.
//  Pure data + macros: no instructions outside macros, // comments only.
//
//  Every thread (the main thread included, from its first instruction) owns
//  one context block. TCTX xN loads its address:
//    Linux  — TPIDR_EL0 holds it (clone(CLONE_SETTLS) for workers, _start
//             sets it for the main thread).
//    Darwin — TPIDR_EL0 belongs to libSystem, so the context lives at the
//             base of the thread's stack region, which is aligned to
//             TSTACK_REGION: ctx = sp & ~(TSTACK_REGION-1). Workers are
//             created by pthread_create on such a region; the main thread
//             switches to one in _main before anything else runs.
//    Linux x86-64 — the fs base is the context (arch_prctl(ARCH_SET_FS) in
//             _start, clone(CLONE_SETTLS) for workers): TCTX = fs:[0].
//  Both clobber only xN. Never use TCTX while sp points outside the
//  thread's own stack (no sigaltstack anywhere; signal handlers run on it).
//
//  Region layout (both OSes):  [ctx: TC_PAGES][guard page][stack ... top)
// ============================================================================

.equ TC_SELF,      0            /* the context's own address */
.equ TC_SQL,       8            /* owned by the SQL engine (T2): 0 at thread start, allocated lazily, freed at thread exit by _sqlite_t_exit_hook (HOOK_THREAD_EXIT) */
.equ TC_ID,        16           /* small thread id: main 0, workers 1, 2, ... */
// --- the thread runtime's own fields (Foundation/Threads, Support/Memory) --
.equ TC_TID,       24           /* u32 kernel tid (Linux: CLONE_CHILD_CLEARTID word, 0 once exited) */
.equ TC_STATE,     28           /* u32: TS_* */
.equ TC_REGION,    32           /* base of the mmap'd region (= the context on Darwin/Linux workers) */
.equ TC_RSIZE,     40           /* bytes mapped */
.equ TC_PTHREAD,   48           /* Darwin: pthread_t */
.equ TC_NEXT,      56           /* the pool's list of live workers */
.equ TC_IDLE_US,   64           /* _platform_now_us when the worker last finished a request */
.equ TC_REQS,      72           /* requests served (debug counter) */
.equ TC_ARENA,     128          /* the request arena: ARN_SIZE (≤ 128) bytes, see mem.inc */
.equ TC_V,         256          /* per-thread engine state: the T_* offsets below */
.equ TC_PAGES,     0x40000      /* 256 KiB reserved for the context (touched lazily) */
.equ TSTACK_REGION, 0x800000    /* 8 MiB: Darwin's region size and alignment */
.equ TSTACK_GUARD, 0x4000       /* guard page below the stack (16 KiB: Darwin's page) */

.equ TS_FREE,      0
.equ TS_IDLE,      1
.equ TS_BUSY,      2
.equ TS_EXITING,   3

// Architecture: arch/x86_64/arch.inc defines ARCH_X86_64 (arm64 defines
// nothing), so the AArch64 macros below are the .else branch, unchanged.
.ifdef ARCH_X86_64
// x86-64 (Linux only): the fs base IS the context block (arch_prctl
// ARCH_SET_FS in _start; clone(CLONE_SETTLS) for workers), and TC_SELF = 0
// holds its own address, so one fs-relative load yields the pointer and every
// field is a direct fs:[off] access. None of these touch the flags.
// TCTX reg            reg = context        mov reg, qword ptr fs:[0]
// TLA reg, T_off      reg = &context[off]  TCTX + lea reg, [reg + off]
// TLDG reg, T_off     reg = context[off]   mov reg, qword ptr fs:[off]
// TSTG reg, T_off[, tmp]  context[off] = reg  mov qword ptr fs:[off], reg
//                     (tmp accepted for arm64 parity, never touched)
// All clobber only reg. For other widths use fs:[T_x] directly, e.g.
//   mov eax, dword ptr fs:[TC_STATE]   /  inc qword ptr fs:[TC_REQS]
.macro TCTX reg
    mov  \reg, qword ptr fs:[TC_SELF]
.endm
.macro TLA reg, off
    mov  \reg, qword ptr fs:[TC_SELF]
    lea  \reg, [\reg + (\off)]
.endm
.macro TLDG reg, off
    mov  \reg, qword ptr fs:[\off]
.endm
.macro TSTG reg, off, tmp=
    mov  qword ptr fs:[\off], \reg
.endm
.else
// TCTX xN — xN = the current thread's context (clobbers nothing else).
.macro TCTX reg
.if OS_DARWIN
    mov  \reg, sp
    and  \reg, \reg, #~(TSTACK_REGION - 1)
.else
    mrs  \reg, tpidr_el0
.endif
.endm

// TLA xN, T_off       xN = &context[T_off]           (clobbers only xN)
// TLDG xN, T_off      xN = 64-bit context[T_off]      (clobbers only xN)
// TSTG xM, T_off, xT  context[T_off] = xM             (clobbers xT)
.macro TLA reg, off
    TCTX \reg
.if ((\off) >> 12)
    add  \reg, \reg, #((\off) >> 12), lsl #12
.endif
.if ((\off) & 0xfff)
    add  \reg, \reg, #((\off) & 0xfff)
.endif
.endm
.macro TLDG reg, off
    TCTX \reg
    ldr  \reg, [\reg, #(\off)]
.endm
.macro TSTG reg, off, tmp
    TCTX \tmp
    str  \reg, [\tmp, #(\off)]
.endm
.endif

