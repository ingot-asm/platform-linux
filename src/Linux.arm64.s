// ============================================================================
//  Platform — Linux on arm64. No libc: a static ELF that talks to the kernel
//  with `svc #0` (syscall number in x8, args in x0-x5, result or -errno in x0).
//
//  It provides the process entry point and the libc-shaped functions the
//  framework calls, so the framework itself is the same code as on macOS:
//
//    _read _write _open _close _lseek _access
//    _socket _setsockopt _bind _listen _accept _signal
//    _time _clock_gettime_nsec_np _localtime_r _getenv _platform_random_bytes
//
//  plus the file layer of the database (same names and contract on every
//  target; Darwin.arm64.s wraps libSystem to match):
//
//    fd    _platform_open3(path, flags, mode)          O_* flags from os.inc
//    n     _platform_sys_pread(fd, buf, len, off)      one call: may be short
//    n     _platform_sys_pwrite(fd, buf, len, off)     one call: may be short
//    0     _platform_sys_fsync(fd)
//    0     _platform_sys_ftruncate(fd, len)
//    size  _platform_fstat_size(fd)
//    0     _platform_sys_unlink(path)
//    0     _platform_sys_getcwd(buf, size)           D5: the working directory (C string)
//    0     _platform_fcntl_lock(fd, type, start, len)  F_SETLK (never waits), whence
//                                             SEEK_SET, type F_RDLCK/F_WRLCK/
//                                             F_UNLCK; busy = -EAGAIN/-EACCES
//    us    _platform_now_us()                          UTC microseconds since the epoch
//
//  and the memory manager's (Support/Chunks):
//
//    addr  _platform_sys_mmap(addr, len, prot, flags)  anonymous (fd -1, offset 0);
//                                             -errno on failure
//    0     _platform_sys_munmap(addr, len)
//    0     _platform_sys_madvise(addr, len, advice)    MADV_RELEASE from os.inc
//
//  (pread/pwrite/fsync/ftruncate/unlink carry a _sys_ prefix because on
//  Darwin the plain names are libSystem's -1/errno functions.)
//
//  and the thread runtime's (Foundation/Threads, phase T):
//
//    tid   _platform_thread_start(ctx, entry)          clone(CLONE_VM|FS|FILES|SIGHAND|
//                                             THREAD|SYSVSEM|SETTLS|PARENT_SETTID|
//                                             CHILD_CLEARTID): TLS = ctx, stack =
//                                             the top of ctx's region; the new
//                                             thread runs entry(ctx), then exits
//    bool  _platform_thread_gone(ctx)                  the kernel cleared TC_TID (exited)
//    0     _platform_sys_mprotect(addr, len, prot)
//    0     _platform_sys_shutdown(fd, how)
//    n     _platform_poll_in(fd, timeout_ms)           > 0: readable (or error/hangup)
//    0     _platform_sig_install(sig, handler)         no SA_RESTART: syscalls see EINTR
//    0     _platform_sig_block(unblock)                0: block SIGINT+SIGTERM in the
//                                             calling thread, 1: unblock
//    0     _platform_set_nonblock(fd, on)
//
//  and the synchronisation and file identity Core and Sqlite need (P1-0e;
//  before, Core/Sync and Sqlite/Os reached the OS themselves):
//
//    void  _platform_mutex_lock(m*)                 m: 8 bytes, zero = unlocked;
//    void  _platform_mutex_unlock(m*)               not recursive
//    void  _platform_spin_pause()                   yield once; preserves every
//                                             register but x30, and the flags
//    void  _platform_sleep_us(us)
//    n     _platform_cpu_count()                    online CPUs; 4 when unknown
//    (dev, ino) _platform_file_id(fd)               x0:x1; (0, 0) when fstat fails
//
//  Errors come back as -errno rather than -1/errno; every caller only tests
//  the sign. _localtime_r reports UTC (there is no tz database without libc).
// ============================================================================
.include "os.inc"
.include "arch.inc"
.include "platform/thread.inc"

SECTION_CSTRING
.globl _platform_arch, _platform_os, _platform_format
_platform_arch:   .asciz "arm64"
_platform_os:     .asciz "Linux"
_platform_format: .asciz "ELF"

SECTION_DATA
.p2align 3
_environ: .quad 0

// <asm-generic/unistd.h>
.equ SYS_getcwd,        17
.equ SYS_fcntl,         25
.equ SYS_unlinkat,      35
.equ SYS_ftruncate,     46
.equ SYS_faccessat,     48
.equ SYS_openat,        56
.equ SYS_close,         57
.equ SYS_lseek,         62
.equ SYS_read,          63
.equ SYS_write,         64
.equ SYS_pread64,       67
.equ SYS_pwrite64,      68
.equ SYS_fstat,         80
.equ SYS_fsync,         82
.equ SYS_exit_group,    94
.equ SYS_clock_gettime, 113
.equ SYS_rt_sigaction,  134
.equ SYS_socket,        198
.equ SYS_bind,          200
.equ SYS_listen,        201
.equ SYS_accept,        202
.equ SYS_setsockopt,    208
.equ SYS_munmap,        215
.equ SYS_mmap,          222
.equ SYS_madvise,       233
.equ SYS_getrandom,     278
.equ SYS_ppoll,         73
.equ SYS_exit,          93
.equ SYS_rt_sigprocmask, 135
.equ SYS_rt_sigreturn,  139
.equ SYS_shutdown,      210
.equ SYS_clone,         220
.equ SYS_mprotect,      226
.equ SYS_futex,         98
.equ SYS_nanosleep,     101
.equ SYS_sched_yield,   124
.equ SYS_sched_getaffinity, 123
.equ FUTEX_WAIT_PRIVATE, 128
.equ FUTEX_WAKE_PRIVATE, 129

// clone flags: VM|FS|FILES|SIGHAND|THREAD|SYSVSEM|SETTLS|PARENT_SETTID|CHILD_CLEARTID
.equ CLONE_THREAD_FLAGS, 0x100 | 0x200 | 0x400 | 0x800 | 0x10000 | 0x40000 | 0x80000 | 0x100000 | 0x200000
.equ SA_RESTORER,       0x04000000
.equ F_GETFL,           3
.equ F_SETFL,           4
.equ O_NONBLOCK_L,      0x800

.equ AT_FDCWD,        -100
.equ CLOCK_REALTIME,  0
.equ CLOCK_MONOTONIC, 1

// ---------------------------------------------------------------------------
//  Process entry. The kernel leaves [sp] = argc, then argv[], NULL, envp[].
// ---------------------------------------------------------------------------
FN _start
    mov x29, #0
    mov x30, #0
    ldr x0, [sp]                    // argc
    add x1, sp, #8                  // argv
    add x2, x1, x0, lsl #3
    add x2, x2, #8                  // envp = argv + argc + 1
    STG x2, _environ, x9
    mov x19, x0
    mov x20, x1
    // the main thread's context (thread.inc): TPIDR_EL0 points at it
    mov x0, #0
    mov x1, #TC_PAGES
    mov x2, #(PROT_READ | PROT_WRITE)
    mov x3, #(MAP_PRIVATE | MAP_ANON)
    bl _platform_sys_mmap
    tbnz x0, #63, 1f
    str x0, [x0, #TC_SELF]
    str x0, [x0, #TC_REGION]
    mov x9, #TC_PAGES
    str x9, [x0, #TC_RSIZE]
    msr tpidr_el0, x0
    mov x0, x19
    mov x1, x20
    bl _foundation_kernel_main
    mov x8, #SYS_exit_group
    svc #0
1:  mov x0, #70                     // no memory for the main context
    mov x8, #SYS_exit_group
    svc #0

// Straight pass-through syscalls: the C signature matches the kernel's.
.macro SYSCALL name, nr
FN \name
    mov x8, #\nr
    svc #0
    ret
.endm

SYSCALL _read,       SYS_read
SYSCALL _write,      SYS_write
SYSCALL _close,      SYS_close
SYSCALL _lseek,      SYS_lseek
SYSCALL _socket,     SYS_socket
SYSCALL _setsockopt, SYS_setsockopt
SYSCALL _bind,       SYS_bind
SYSCALL _listen,     SYS_listen
SYSCALL _accept,     SYS_accept
SYSCALL _platform_sys_pread,     SYS_pread64
SYSCALL _platform_sys_pwrite,    SYS_pwrite64
SYSCALL _platform_sys_fsync,     SYS_fsync
SYSCALL _platform_sys_ftruncate, SYS_ftruncate

SYSCALL _platform_sys_munmap,    SYS_munmap
SYSCALL _platform_sys_mprotect,  SYS_mprotect
SYSCALL _platform_sys_shutdown,  SYS_shutdown
SYSCALL _platform_sys_madvise,   SYS_madvise

// addr _platform_sys_mmap(addr, len, prot, flags) — anonymous memory: fd -1, offset 0
FN _platform_sys_mmap
    mov x4, #-1
    mov x5, #0
    mov x8, #SYS_mmap
    svc #0
    ret

// int _open(path, flags) — openat(AT_FDCWD, path, flags, 0)
FN _open
    mov x2, x1
    mov x1, x0
    mov x0, #AT_FDCWD
    mov x3, #0
    mov x8, #SYS_openat
    svc #0
    ret

// int _platform_open3(path, flags, mode) — openat(AT_FDCWD, path, flags, mode)
FN _platform_open3
    mov x3, x2
    mov x2, x1
    mov x1, x0
    mov x0, #AT_FDCWD
    mov x8, #SYS_openat
    svc #0
    ret

// int _platform_sys_getcwd(buf, size) — D5: the working directory as a C string in
// buf; 0, or -errno (-ERANGE when it does not fit)
FN _platform_sys_getcwd
    mov x8, #SYS_getcwd
    svc #0
    cmp x0, #0
    csel x0, xzr, x0, gt
    ret

// int _platform_sys_unlink(path) — unlinkat(AT_FDCWD, path, 0)
FN _platform_sys_unlink
    mov x1, x0
    mov x0, #AT_FDCWD
    mov x2, #0
    mov x8, #SYS_unlinkat
    svc #0
    ret

// long _platform_fstat_size(fd) — st_size, or -errno. struct stat (asm-generic) is
// 128 bytes with st_size at 48.
FN _platform_fstat_size
    sub sp, sp, #128
    mov x1, sp
    mov x8, #SYS_fstat
    svc #0
    tbnz x0, #63, 1f
    ldr x0, [sp, #48]
1:  add sp, sp, #128
    ret

// int _platform_fcntl_lock(fd, type, start, len) — fcntl(fd, F_SETLK, &flock).
// struct flock: l_type (short) 0, l_whence (short) 2, l_start 8, l_len 16,
// l_pid (int) 24; 32 bytes.
FN _platform_fcntl_lock
    sub sp, sp, #32
    strh w1, [sp]
    strh wzr, [sp, #2]              // SEEK_SET
    str wzr, [sp, #4]
    stp x2, x3, [sp, #8]
    str xzr, [sp, #24]              // l_pid + padding
    mov x1, #F_SETLK
    mov x2, sp
    mov x8, #SYS_fcntl
    svc #0
    add sp, sp, #32
    ret

// uint64 _platform_now_us() — CLOCK_REALTIME in microseconds (UTC)
FN _platform_now_us
    sub sp, sp, #16
    mov x0, #CLOCK_REALTIME
    mov x1, sp
    mov x8, #SYS_clock_gettime
    svc #0
    ldp x9, x10, [sp]               // tv_sec, tv_nsec
    add sp, sp, #16
    mov x11, #1000
    udiv x10, x10, x11
    mov x11, #0x4240
    movk x11, #0xf, lsl #16         // 1,000,000
    madd x0, x9, x11, x10
    ret

// noreturn _platform_sys_exit(code) — exit_group at once: no atexit, no buffers
// (the crash oracle's DB_FAULT points, Database/Sqlite/Journal)
FN _platform_sys_exit
    mov x8, #SYS_exit_group
    svc #0
    b _platform_sys_exit

// int _access(path, mode) — faccessat(AT_FDCWD, path, mode)
FN _access
    mov x2, x1
    mov x1, x0
    mov x0, #AT_FDCWD
    mov x8, #SYS_faccessat
    svc #0
    ret

// _signal(sig, handler) — only used for signal(SIGPIPE, SIG_IGN)
FN _signal
    sub sp, sp, #32                 // struct sigaction: handler, flags, restorer, mask
    stp x1, xzr, [sp]
    stp xzr, xzr, [sp, #16]
    mov x1, sp
    mov x2, #0
    mov x3, #8                      // sizeof(sigset_t)
    mov x8, #SYS_rt_sigaction
    svc #0
    add sp, sp, #32
    ret

// time_t _time(time_t *out) — seconds since the epoch
FN _time
    mov x10, x0
    sub sp, sp, #16
    mov x0, #CLOCK_REALTIME
    mov x1, sp
    mov x8, #SYS_clock_gettime
    svc #0
    ldr x0, [sp]
    add sp, sp, #16
    cbz x10, 1f
    str x0, [x10]
1:  ret

// uint64 _clock_gettime_nsec_np(clock) — monotonic nanoseconds (clock ignored)
FN _clock_gettime_nsec_np
    sub sp, sp, #16
    mov x0, #CLOCK_MONOTONIC
    mov x1, sp
    mov x8, #SYS_clock_gettime
    svc #0
    ldp x9, x10, [sp]               // tv_sec, tv_nsec
    add sp, sp, #16
    movz x11, #0xca00
    movk x11, #0x3b9a, lsl #16      // 1,000,000,000
    madd x0, x9, x11, x10
    ret

// struct tm *_localtime_r(const time_t *t, struct tm *out) — UTC.
// Fills tm_sec, tm_min, tm_hour, tm_mday, tm_mon, tm_year (ints at 0..20).
// Date math is Howard Hinnant's civil_from_days.
FN _localtime_r
    ldr x2, [x0]                    // t (assumed >= 1970)
    mov x9, #0x5180
    movk x9, #0x1, lsl #16          // 86400
    udiv x3, x2, x9                 // days
    msub x4, x3, x9, x2             // seconds into the day
    mov x9, #3600
    udiv x5, x4, x9
    str w5, [x1, #8]                // tm_hour
    msub x4, x5, x9, x4
    mov x9, #60
    udiv x5, x4, x9
    str w5, [x1, #4]                // tm_min
    msub x4, x5, x9, x4
    str w4, [x1]                    // tm_sec
    // z = days + 719468; era = z / 146097; doe = z - era * 146097
    mov x9, #0xfa6c
    movk x9, #0xa, lsl #16          // 719468
    add x3, x3, x9
    mov x9, #0x3ab1
    movk x9, #0x2, lsl #16          // 146097
    udiv x4, x3, x9                 // era
    msub x5, x4, x9, x3             // doe
    // yoe = (doe - doe/1460 + doe/36524 - doe/146096) / 365
    mov x9, #1460
    udiv x6, x5, x9
    sub x6, x5, x6
    mov x9, #36524
    udiv x7, x5, x9
    add x6, x6, x7
    mov x9, #0x3ab0
    movk x9, #0x2, lsl #16          // 146096
    udiv x7, x5, x9
    sub x6, x6, x7
    mov x9, #365
    udiv x6, x6, x9                 // yoe
    // y = yoe + era * 400
    mov x9, #400
    madd x7, x4, x9, x6             // y
    // doy = doe - (365*yoe + yoe/4 - yoe/100)
    mov x9, #365
    mul x10, x6, x9
    add x10, x10, x6, lsr #2
    mov x9, #100
    udiv x11, x6, x9
    sub x10, x10, x11
    sub x10, x5, x10                // doy
    // mp = (5*doy + 2) / 153; d = doy - (153*mp + 2)/5 + 1
    add x11, x10, x10, lsl #2
    add x11, x11, #2
    mov x9, #153
    udiv x11, x11, x9               // mp
    mul x12, x11, x9
    add x12, x12, #2
    mov x9, #5
    udiv x12, x12, x9
    sub x12, x10, x12
    add x12, x12, #1
    str w12, [x1, #12]              // tm_mday
    // m = mp < 10 ? mp + 3 : mp - 9 ; tm_mon = m - 1 ; y += (m <= 2)
    add x13, x11, #3
    sub x14, x11, #9
    cmp x11, #10
    csel x13, x13, x14, lo          // m (1..12)
    sub x14, x13, #1
    str w14, [x1, #16]              // tm_mon
    cmp x13, #2
    cinc x7, x7, ls
    sub x7, x7, #1900
    str w7, [x1, #20]               // tm_year
    mov x0, x1
    ret

// char *_getenv(name) — scans the envp captured by _start
FN _getenv
    LDG x9, _environ
    cbz x9, 9f
1:  ldr x10, [x9], #8               // "KEY=value"
    cbz x10, 9f
    mov x11, #0
2:  ldrb w12, [x0, x11]
    ldrb w13, [x10, x11]
    cbz w12, 3f
    cmp w12, w13
    b.ne 1b
    add x11, x11, #1
    b 2b
3:  cmp w13, #61                    // '='
    b.ne 1b
    add x0, x10, x11
    add x0, x0, #1
    ret
9:  mov x0, #0
    ret

// ---------------------------------------------------------------------------
//  long _platform_random_bytes(buf, len) — fill buf from the kernel CSPRNG.
//  0 on success, -errno on failure (getrandom may return short reads).
// ---------------------------------------------------------------------------
FN _platform_random_bytes
    mov x9, x0
    mov x10, x1
1:  cbz x10, 2f
    mov x0, x9
    mov x1, x10
    mov x2, #0
    mov x8, #SYS_getrandom
    svc #0
    cmn x0, #4                      // -EINTR: retry
    b.eq 1b
    tbnz x0, #63, 3f
    add x9, x9, x0
    sub x10, x10, x0
    b 1b
2:  mov x0, #0
3:  ret

// ---------------------------------------------------------------------------
//  Threads (phase T)
// ---------------------------------------------------------------------------
// tid _platform_thread_start(ctx, entry) — the child starts on ctx's region top with
// [sp] = ctx, entry; TPIDR_EL0 = ctx. TC_TID is written before clone returns
// (PARENT_SETTID) and cleared + futex-woken by the kernel when the thread is
// gone (CHILD_CLEARTID), so its region can then be unmapped.
FN _platform_thread_start
    ldr x9, [x0, #TC_REGION]
    ldr x10, [x0, #TC_RSIZE]
    add x9, x9, x10
    and x9, x9, #~15
    stp x0, x1, [x9, #-16]!         // the child pops these
    mov x1, x9                      // newsp
    add x2, x0, #TC_TID             // parent_tid
    mov x3, x0                      // tls
    mov x4, x2                      // child_tid
    movz x0, #(CLONE_THREAD_FLAGS & 0xffff)
    movk x0, #(CLONE_THREAD_FLAGS >> 16), lsl #16
    mov x8, #SYS_clone
    svc #0
    cbz x0, 1f
    ret                             // parent: tid or -errno
1:  ldp x0, x1, [sp], #16           // child
    mov x29, #0
    mov x30, #0
    blr x1
    mov x0, #0
    mov x8, #SYS_exit               // this thread only
    svc #0
    b 1b

// bool _platform_thread_gone(ctx)
FN _platform_thread_gone
    add x9, x0, #TC_TID
    ldar w9, [x9]
    cmp w9, #0
    cset x0, eq
    ret

// n _platform_poll_in(fd, timeout_ms) — ppoll on one fd for POLLIN
FN _platform_poll_in
    sub sp, sp, #32
    str w0, [sp]                    // struct pollfd { fd, events, revents }
    mov w9, #1                      // POLLIN
    str w9, [sp, #4]
    mov x9, #1000
    udiv x10, x1, x9
    msub x11, x10, x9, x1
    mov x9, #0x4240
    movk x9, #0xf, lsl #16          // ms → ns
    mul x11, x11, x9
    stp x10, x11, [sp, #16]
    mov x0, sp
    mov x1, #1
    add x2, sp, #16
    mov x3, #0
    mov x4, #8
    mov x8, #SYS_ppoll
    svc #0
    add sp, sp, #32
    ret

// _platform_sig_install(sig, handler) — rt_sigaction without SA_RESTART
FN _platform_sig_install
    sub sp, sp, #32                 // handler, flags, restorer, mask
    mov x9, #SA_RESTORER
    stp x1, x9, [sp]
    LA x9, l_sig_restorer
    stp x9, xzr, [sp, #16]
    mov x1, sp
    mov x2, #0
    mov x3, #8
    mov x8, #SYS_rt_sigaction
    svc #0
    add sp, sp, #32
    ret
l_sig_restorer:
    mov x8, #SYS_rt_sigreturn
    svc #0

// _platform_sig_block(unblock) — SIGINT and SIGTERM, this thread
FN _platform_sig_block
    sub sp, sp, #16
    mov x9, #0x4002                 // 1 << (SIGINT-1) | 1 << (SIGTERM-1)
    str x9, [sp]
    mov x1, sp
    mov x2, #0
    mov x3, #8
    mov x8, #SYS_rt_sigprocmask     // x0: 0 SIG_BLOCK, 1 SIG_UNBLOCK
    svc #0
    add sp, sp, #16
    ret

// _platform_set_nonblock(fd, on)
FN _platform_set_nonblock
    mov x10, x0
    mov x11, x1
    mov x1, #F_GETFL
    mov x8, #SYS_fcntl
    svc #0
    tbnz x0, #63, 9f
    orr x2, x0, #O_NONBLOCK_L
    bic x9, x0, #O_NONBLOCK_L
    cmp x11, #0
    csel x2, x2, x9, ne
    mov x0, x10
    mov x1, #F_SETFL
    mov x8, #SYS_fcntl
    svc #0
9:  ret

// ---------------------------------------------------------------------------
//  Synchronisation (Core's _core_mutex_* etc. branch here): Drepper's futex
//  mutex on the low 32 bits (0 free, 1 held, 2 held with waiters),
//  FUTEX_WAIT_PRIVATE / FUTEX_WAKE_PRIVATE.
// ---------------------------------------------------------------------------
FN _platform_mutex_lock
1:  ldaxr w9, [x0]                  // fast path: 0 → 1
    cbnz w9, 2f
    mov w10, #1
    stxr w11, w10, [x0]
    cbnz w11, 1b
    ret
2:  clrex
    mov x12, x0
3:  ldaxr w9, [x12]                 // c = xchg(m, 2)
    mov w10, #2
    stxr w11, w10, [x12]
    cbnz w11, 3b
    cbz w9, 9f                      // it was free: ours (marked contended)
    mov x0, x12
    mov x1, #FUTEX_WAIT_PRIVATE
    mov x2, #2
    mov x3, #0
    mov x8, #SYS_futex
    svc #0
    b 3b
9:  ret

FN _platform_mutex_unlock
1:  ldxr w9, [x0]                   // old = xchg(m, 0), release
    stlxr w10, wzr, [x0]
    cbnz w10, 1b
    cmp w9, #2
    b.eq 2f
    ret
2:  mov x1, #FUTEX_WAKE_PRIVATE
    mov x2, #1
    mov x8, #SYS_futex
    svc #0
    ret

// _platform_spin_pause — sched_yield; every register but x30 and the flags survive
FN _platform_spin_pause
    stp x0, x8, [sp, #-16]!
    mrs x8, nzcv
    stp x8, xzr, [sp, #-16]!
    mov x8, #SYS_sched_yield
    svc #0
    ldp x8, xzr, [sp], #16
    msr nzcv, x8
    ldp x0, x8, [sp], #16
    ret

// void _platform_sleep_us(us)
FN _platform_sleep_us
    sub sp, sp, #16
    mov x9, #0x4240
    movk x9, #0xf, lsl #16          // 1,000,000
    udiv x10, x0, x9
    msub x11, x10, x9, x0
    mov x9, #1000
    mul x11, x11, x9
    stp x10, x11, [sp]
    mov x0, sp
    mov x1, #0
    mov x8, #SYS_nanosleep
    svc #0
    add sp, sp, #16
    ret

// n _platform_cpu_count() — the bits of sched_getaffinity(0)
FN _platform_cpu_count
    sub sp, sp, #128
    mov x0, #0
    mov x1, #128
    mov x2, sp
    mov x8, #SYS_sched_getaffinity
    svc #0
    cmp x0, #0
    b.le 8f
    mov x10, #0                     // count
    mov x11, #0                     // byte
1:  ldrb w9, [sp, x11]
2:  cbz w9, 3f
    sub w12, w9, #1
    and w9, w9, w12
    add x10, x10, #1
    b 2b
3:  add x11, x11, #1
    cmp x11, x0
    b.lo 1b
    cbz x10, 8f
    mov x0, x10
    add sp, sp, #128
    ret
8:  mov x0, #4
    add sp, sp, #128
    ret

// (dev, ino) _platform_file_id(fd) — (0, 0) when fstat fails. struct stat:
// st_dev u64 @0, st_ino u64 @8. Sqlite's inode table keys its locks by it
// (on Windows: the volume serial number and file index).
FN _platform_file_id
    stp x29, x30, [sp, #-16]!
    mov x29, sp
    sub sp, sp, #144
    mov x1, sp
    mov x8, #SYS_fstat
    svc #0
    tbnz x0, #63, 8f
    ldp x0, x1, [sp]
    b 9f
8:  mov x0, #0
    mov x1, #0
9:  add sp, sp, #144
    ldp x29, x30, [sp], #16
    ret
