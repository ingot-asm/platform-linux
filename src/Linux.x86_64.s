// ============================================================================
//  Platform — Linux on x86-64. No libc: a static ELF that talks to the kernel
//  with `syscall` (number in rax, args in rdi, rsi, rdx, r10, r8, r9; result
//  or -errno in rax; rcx and r11 are clobbered).
//
//  It provides the process entry point and the libc-shaped functions the
//  framework calls (the same set as framework/Platform/Linux.arm64.s):
//
//    _read _write _open _close _lseek _access
//    _socket _setsockopt _bind _listen _accept _signal
//    _time _clock_gettime_nsec_np _localtime_r _getenv _platform_random_bytes
//
//  and the memory manager's (Support/Chunks):
//
//    addr  _platform_sys_mmap(addr, len, prot, flags)  anonymous (fd -1, offset 0);
//                                             -errno on failure
//    0     _platform_sys_munmap(addr, len)
//    0     _platform_sys_madvise(addr, len, advice)    MADV_RELEASE from os.inc
//    0     _platform_sys_getcwd(buf, size)             D5: the working directory (C string)
//
//  and the thread runtime's (Foundation/Threads, phase T):
//
//    tid   _platform_thread_start(ctx, entry)          clone(CLONE_VM|FS|FILES|SIGHAND|
//                                             THREAD|SYSVSEM|SETTLS|PARENT_SETTID|
//                                             CHILD_CLEARTID): TLS (fs base) =
//                                             ctx, stack = the top of ctx's
//                                             region; the new thread runs
//                                             entry(ctx), then exits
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
//  before, Core/Sync and Sqlite/Os made these system calls themselves):
//
//    void  _platform_mutex_lock(m*)                 m: 8 bytes, zero = unlocked;
//    void  _platform_mutex_unlock(m*)               not recursive (Drepper's futex
//                                             mutex on the low 32 bits)
//    void  _platform_spin_pause()                   sched_yield; preserves every
//                                             register and the flags
//    void  _platform_sleep_us(us)
//    n     _platform_cpu_count()                    online CPUs; 4 when unknown
//    (dev, ino) _platform_file_id(fd)               rax:rdx; (0, 0) when fstat fails
//
//  Errors come back as -errno rather than -1/errno; every caller only tests
//  the sign. _localtime_r reports UTC (there is no tz database without libc).
// ============================================================================
.include "os.inc"
.include "arch.inc"
.include "platform/thread.inc"

SECTION_CSTRING
.globl _platform_arch, _platform_os, _platform_format
_platform_arch:   .asciz "x86_64"
_platform_os:     .asciz "Linux"
_platform_format: .asciz "ELF"

SECTION_DATA
.p2align 3
_environ: .quad 0

# <asm/unistd_64.h>
.equ SYS_read,          0
.equ SYS_write,         1
.equ SYS_open,          2
.equ SYS_close,         3
.equ SYS_fstat,         5
.equ SYS_mmap,          9
.equ SYS_munmap,        11
.equ SYS_lseek,         8
.equ SYS_rt_sigaction,  13
.equ SYS_pread64,       17
.equ SYS_pwrite64,      18
.equ SYS_access,        21
.equ SYS_madvise,       28
.equ SYS_socket,        41
.equ SYS_accept,        43
.equ SYS_bind,          49
.equ SYS_listen,        50
.equ SYS_setsockopt,    54
.equ SYS_fcntl,         72
.equ SYS_fsync,         74
.equ SYS_ftruncate,     77
.equ SYS_unlink,        87
.equ SYS_getcwd,        79
.equ SYS_clock_gettime, 228
.equ SYS_exit_group,    231
.equ SYS_getrandom,     318
.equ SYS_mprotect,      10
.equ SYS_rt_sigprocmask, 14
.equ SYS_rt_sigreturn,  15
.equ SYS_shutdown,      48
.equ SYS_clone,         56
.equ SYS_exit,          60
.equ SYS_arch_prctl,    158
.equ SYS_ppoll,         271
.equ ARCH_SET_FS,       0x1002
.equ SYS_futex,         202
.equ SYS_nanosleep,     35
.equ SYS_sched_yield,   24
.equ SYS_sched_getaffinity, 204
.equ FUTEX_WAIT_PRIVATE, 128
.equ FUTEX_WAKE_PRIVATE, 129

# clone flags: VM|FS|FILES|SIGHAND|THREAD|SYSVSEM|SETTLS|PARENT_SETTID|CHILD_CLEARTID
.equ CLONE_THREAD_FLAGS, 0x100 | 0x200 | 0x400 | 0x800 | 0x10000 | 0x40000 | 0x80000 | 0x100000 | 0x200000
.equ SA_RESTORER,       0x04000000
.equ F_GETFL,           3
.equ F_SETFL,           4
.equ O_NONBLOCK_L,      0x800

.equ CLOCK_REALTIME,  0
.equ CLOCK_MONOTONIC, 1

# ---------------------------------------------------------------------------
#  Process entry. The kernel leaves [rsp] = argc, then argv[], NULL, envp[].
# ---------------------------------------------------------------------------
FN _start
    xor ebp, ebp
    mov rdi, qword ptr [rsp]                # argc
    lea rsi, [rsp + 8]                      # argv
    lea rdx, [rsi + rdi * 8 + 8]            # envp = argv + argc + 1
    mov qword ptr [rip + _environ], rdx
    mov r12, rdi
    mov r13, rsi
    # the main thread's context (thread.inc): the fs base points at it
    xor edi, edi
    mov esi, TC_PAGES
    mov edx, PROT_READ | PROT_WRITE
    mov ecx, MAP_PRIVATE | MAP_ANON
    call _platform_sys_mmap                          # rsp is 16-aligned here
    test rax, rax
    js 1f
    mov qword ptr [rax + TC_SELF], rax
    mov qword ptr [rax + TC_REGION], rax
    mov qword ptr [rax + TC_RSIZE], TC_PAGES
    mov edi, ARCH_SET_FS
    mov rsi, rax
    mov eax, SYS_arch_prctl
    syscall
    test rax, rax
    jnz 1f
    mov rdi, r12
    mov rsi, r13
    call _foundation_kernel_main
    mov edi, eax
    mov eax, SYS_exit_group
    syscall
1:  mov edi, 70                             # no memory for the main context
    mov eax, SYS_exit_group
    syscall

# Pass-through syscalls: the C signature matches the kernel's. (Named
# SYSCALL_FN because macro names would shadow the `syscall` instruction.)
.macro SYSCALL_FN name, nr
FN \name
    mov r10, rcx
    mov eax, \nr
    syscall
    ret
.endm

SYSCALL_FN _read,       SYS_read
SYSCALL_FN _write,      SYS_write
SYSCALL_FN _close,      SYS_close
SYSCALL_FN _lseek,      SYS_lseek
SYSCALL_FN _socket,     SYS_socket
SYSCALL_FN _setsockopt, SYS_setsockopt
SYSCALL_FN _bind,       SYS_bind
SYSCALL_FN _listen,     SYS_listen
SYSCALL_FN _accept,     SYS_accept
SYSCALL_FN _access,     SYS_access
SYSCALL_FN _platform_sys_pread,     SYS_pread64
SYSCALL_FN _platform_sys_pwrite,    SYS_pwrite64
SYSCALL_FN _platform_sys_fsync,     SYS_fsync
SYSCALL_FN _platform_sys_ftruncate, SYS_ftruncate
SYSCALL_FN _platform_sys_unlink,    SYS_unlink

# int _platform_sys_getcwd(buf, size) — D5: the working directory as a C string in
# buf; 0, or -errno (-ERANGE when it does not fit). The kernel returns the
# length (> 0) on success.
FN _platform_sys_getcwd
    mov eax, SYS_getcwd
    syscall
    xor ecx, ecx
    test rax, rax
    cmovg rax, rcx
    ret
SYSCALL_FN _platform_open3,         SYS_open
SYSCALL_FN _platform_sys_munmap,    SYS_munmap
SYSCALL_FN _platform_sys_mprotect,  SYS_mprotect
SYSCALL_FN _platform_sys_shutdown,  SYS_shutdown
SYSCALL_FN _platform_sys_madvise,   SYS_madvise

# addr _platform_sys_mmap(addr, len, prot, flags) — anonymous memory: fd -1, offset 0
FN _platform_sys_mmap
    mov r10, rcx
    mov r8, -1
    xor r9d, r9d
    mov eax, SYS_mmap
    syscall
    ret

# noreturn _platform_sys_exit(code) — exit_group at once: no atexit, no buffers
# (the crash oracle's DB_FAULT points, Database/Sqlite/Journal)
FN _platform_sys_exit
    mov eax, SYS_exit_group
    syscall
    jmp _platform_sys_exit

# long _platform_fstat_size(fd) — st_size, or -errno. struct stat is 144 bytes with
# st_size at 48.
FN _platform_fstat_size
    sub rsp, 152
    mov rsi, rsp
    mov eax, SYS_fstat
    syscall
    test rax, rax
    js 1f
    mov rax, qword ptr [rsp + 48]
1:  add rsp, 152
    ret

# int _platform_fcntl_lock(fd, type, start, len) — fcntl(fd, F_SETLK, &flock).
# struct flock: l_type (short) 0, l_whence (short) 2, l_start 8, l_len 16,
# l_pid (int) 24; 32 bytes.
FN _platform_fcntl_lock
    sub rsp, 40
    mov word ptr [rsp], si
    mov word ptr [rsp + 2], 0               # SEEK_SET
    mov dword ptr [rsp + 4], 0
    mov qword ptr [rsp + 8], rdx
    mov qword ptr [rsp + 16], rcx
    mov qword ptr [rsp + 24], 0             # l_pid + padding
    mov esi, F_SETLK
    mov rdx, rsp
    mov eax, SYS_fcntl
    syscall
    add rsp, 40
    ret

# uint64 _platform_now_us() — CLOCK_REALTIME in microseconds (UTC)
FN _platform_now_us
    sub rsp, 24
    mov edi, CLOCK_REALTIME
    mov rsi, rsp
    mov eax, SYS_clock_gettime
    syscall
    mov rax, qword ptr [rsp + 8]            # tv_nsec
    xor edx, edx
    mov ecx, 1000
    div rcx
    imul rcx, qword ptr [rsp], 1000000      # tv_sec
    add rax, rcx
    add rsp, 24
    ret

# int _open(path, flags) — open(path, flags, 0)
FN _open
    xor edx, edx
    mov eax, SYS_open
    syscall
    ret

# _signal(sig, handler) — only used for signal(SIGPIPE, SIG_IGN)
FN _signal
    sub rsp, 40                             # struct sigaction: handler, flags, restorer, mask
    mov qword ptr [rsp], rsi
    mov qword ptr [rsp + 8], 0
    mov qword ptr [rsp + 16], 0
    mov qword ptr [rsp + 24], 0
    mov rsi, rsp
    xor edx, edx
    mov r10d, 8                             # sizeof(sigset_t)
    mov eax, SYS_rt_sigaction
    syscall
    add rsp, 40
    ret

# time_t _time(time_t *out) — seconds since the epoch
FN _time
    push rdi
    sub rsp, 16
    mov edi, CLOCK_REALTIME
    mov rsi, rsp
    mov eax, SYS_clock_gettime
    syscall
    mov rax, qword ptr [rsp]
    add rsp, 16
    pop rdi
    test rdi, rdi
    jz 1f
    mov qword ptr [rdi], rax
1:  ret

# uint64 _clock_gettime_nsec_np(clock) — monotonic nanoseconds (clock ignored)
FN _clock_gettime_nsec_np
    sub rsp, 24
    mov edi, CLOCK_MONOTONIC
    mov rsi, rsp
    mov eax, SYS_clock_gettime
    syscall
    imul rax, qword ptr [rsp], 1000000000   # tv_sec
    add rax, qword ptr [rsp + 8]            # tv_nsec
    add rsp, 24
    ret

# struct tm *_localtime_r(const time_t *t, struct tm *out) — UTC.
# Fills tm_sec, tm_min, tm_hour, tm_mday, tm_mon, tm_year (ints at 0..20).
# Date math is Howard Hinnant's civil_from_days. Unsigned: t >= 1970.
FN _localtime_r
    mov r8, rsi                             # out
    mov rax, qword ptr [rdi]
    xor edx, edx
    mov ecx, 86400
    div rcx                                 # rax = days, rdx = second of day
    mov r9, rax                             # days
    mov rax, rdx
    xor edx, edx
    mov ecx, 3600
    div rcx
    mov dword ptr [r8 + 8], eax             # tm_hour
    mov rax, rdx
    xor edx, edx
    mov ecx, 60
    div rcx
    mov dword ptr [r8 + 4], eax             # tm_min
    mov dword ptr [r8], edx                 # tm_sec
    # z = days + 719468; era = z / 146097; doe = z % 146097
    lea rax, [r9 + 719468]
    xor edx, edx
    mov ecx, 146097
    div rcx
    mov r9, rax                             # era
    mov r10, rdx                            # doe
    # yoe = (doe - doe/1460 + doe/36524 - doe/146096) / 365
    mov r11, r10
    mov rax, r10
    xor edx, edx
    mov ecx, 1460
    div rcx
    sub r11, rax
    mov rax, r10
    xor edx, edx
    mov ecx, 36524
    div rcx
    add r11, rax
    mov rax, r10
    xor edx, edx
    mov ecx, 146096
    div rcx
    sub r11, rax
    mov rax, r11
    xor edx, edx
    mov ecx, 365
    div rcx
    mov r11, rax                            # yoe
    # y = yoe + era * 400
    imul r9, r9, 400
    add r9, r11                             # y
    # doy = doe - (365*yoe + yoe/4 - yoe/100)
    imul rsi, r11, 365
    mov rax, r11
    shr rax, 2
    add rsi, rax
    mov rax, r11
    xor edx, edx
    mov ecx, 100
    div rcx
    sub rsi, rax
    sub r10, rsi                            # doy
    # mp = (5*doy + 2) / 153
    lea rax, [r10 + r10 * 4 + 2]
    xor edx, edx
    mov ecx, 153
    div rcx
    mov r11, rax                            # mp
    # d = doy - (153*mp + 2)/5 + 1
    imul rax, r11, 153
    add rax, 2
    xor edx, edx
    mov ecx, 5
    div rcx
    sub r10, rax
    inc r10
    mov dword ptr [r8 + 12], r10d           # tm_mday
    # m = mp < 10 ? mp + 3 : mp - 9 ; tm_mon = m - 1 ; y += (m <= 2)
    lea rax, [r11 + 3]
    lea rcx, [r11 - 9]
    cmp r11, 10
    cmovae rax, rcx                         # m (1..12)
    lea rcx, [rax - 1]
    mov dword ptr [r8 + 16], ecx            # tm_mon
    cmp rax, 2
    ja 1f
    inc r9
1:  sub r9, 1900
    mov dword ptr [r8 + 20], r9d            # tm_year
    mov rax, r8
    ret

# char *_getenv(name) — scans the envp captured by _start
FN _getenv
    mov r8, qword ptr [rip + _environ]
    test r8, r8
    jz 9f
1:  mov r9, qword ptr [r8]                  # "KEY=value"
    add r8, 8
    test r9, r9
    jz 9f
    xor ecx, ecx
2:  movzx eax, byte ptr [rdi + rcx]
    movzx edx, byte ptr [r9 + rcx]
    test eax, eax
    jz 3f
    cmp eax, edx
    jne 1b
    inc rcx
    jmp 2b
3:  cmp edx, 61                             # '='
    jne 1b
    lea rax, [r9 + rcx + 1]
    ret
9:  xor eax, eax
    ret

# ---------------------------------------------------------------------------
#  long _platform_random_bytes(buf, len) — fill buf from the kernel CSPRNG.
#  0 on success, -errno on failure (getrandom may return short reads).
# ---------------------------------------------------------------------------
FN _platform_random_bytes
    mov r8, rdi
    mov r9, rsi
1:  test r9, r9
    jz 2f
    mov rdi, r8
    mov rsi, r9
    xor edx, edx
    mov eax, SYS_getrandom
    syscall
    cmp rax, -4                             # -EINTR: retry
    je 1b
    test rax, rax
    js 3f
    add r8, rax
    sub r9, rax
    jmp 1b
2:  xor eax, eax
3:  ret

# ---------------------------------------------------------------------------
#  Threads (phase T)
# ---------------------------------------------------------------------------
# tid _platform_thread_start(ctx, entry) — the child starts on ctx's region top with
# [rsp] = ctx, entry; fs base = ctx. TC_TID is written before clone returns
# (PARENT_SETTID) and cleared + futex-woken by the kernel when the thread is
# gone (CHILD_CLEARTID), so its region can then be unmapped.
# x86-64 raw clone: (flags, newsp, parent_tid, child_tid, tls).
FN _platform_thread_start
    mov rax, qword ptr [rdi + TC_REGION]
    add rax, qword ptr [rdi + TC_RSIZE]
    and rax, -16
    mov qword ptr [rax - 16], rdi           # the child pops these
    mov qword ptr [rax - 8], rsi
    lea rsi, [rax - 16]                     # newsp
    lea rdx, [rdi + TC_TID]                 # parent_tid
    mov r10, rdx                            # child_tid
    mov r8, rdi                             # tls
    mov edi, CLONE_THREAD_FLAGS
    mov eax, SYS_clone
    syscall
    test rax, rax
    jz 1f
    ret                                     # parent: tid or -errno
1:  pop rdi                                 # child: ctx
    pop rax                                 # entry; rsp = region top (16-aligned)
    xor ebp, ebp
    call rax                                # entry(ctx)
2:  xor edi, edi
    mov eax, SYS_exit                       # this thread only
    syscall
    jmp 2b

# bool _platform_thread_gone(ctx)
FN _platform_thread_gone
    mov ecx, dword ptr [rdi + TC_TID]       # x86 loads are acquire loads
    xor eax, eax
    test ecx, ecx
    sete al
    ret

# n _platform_poll_in(fd, timeout_ms) — ppoll on one fd for POLLIN
FN _platform_poll_in
    sub rsp, 40
    mov dword ptr [rsp], edi                # struct pollfd { fd, events, revents }
    mov dword ptr [rsp + 4], 1              # POLLIN
    mov rax, rsi
    xor edx, edx
    mov ecx, 1000
    div rcx
    mov qword ptr [rsp + 16], rax           # tv_sec
    imul rdx, rdx, 1000000                  # ms → ns
    mov qword ptr [rsp + 24], rdx
    mov rdi, rsp
    mov esi, 1
    lea rdx, [rsp + 16]
    xor r10d, r10d
    mov r8d, 8
    mov eax, SYS_ppoll
    syscall
    add rsp, 40
    ret

# _platform_sig_install(sig, handler) — rt_sigaction without SA_RESTART. x86-64
# requires SA_RESTORER: the kernel returns from the handler into it.
FN _platform_sig_install
    sub rsp, 40                             # handler, flags, restorer, mask
    mov qword ptr [rsp], rsi
    mov qword ptr [rsp + 8], SA_RESTORER
    lea rax, [rip + l_sig_restorer]
    mov qword ptr [rsp + 16], rax
    mov qword ptr [rsp + 24], 0
    mov rsi, rsp
    xor edx, edx
    mov r10d, 8
    mov eax, SYS_rt_sigaction
    syscall
    add rsp, 40
    ret
l_sig_restorer:
    mov eax, SYS_rt_sigreturn
    syscall
    hlt

# _platform_sig_block(unblock) — SIGINT and SIGTERM, this thread
FN _platform_sig_block
    sub rsp, 24
    mov qword ptr [rsp], 0x4002             # 1 << (SIGINT-1) | 1 << (SIGTERM-1)
    mov rsi, rsp                            # rdi: 0 SIG_BLOCK, 1 SIG_UNBLOCK
    xor edx, edx
    mov r10d, 8
    mov eax, SYS_rt_sigprocmask
    syscall
    add rsp, 24
    ret

# _platform_set_nonblock(fd, on)
FN _platform_set_nonblock
    mov r8, rdi
    mov r9, rsi
    mov esi, F_GETFL
    mov eax, SYS_fcntl
    syscall
    test rax, rax
    js 9f
    mov rdx, rax
    or rdx, O_NONBLOCK_L
    and rax, ~O_NONBLOCK_L
    test r9, r9
    cmovz rdx, rax
    mov rdi, r8
    mov esi, F_SETFL
    mov eax, SYS_fcntl
    syscall
9:  ret

# ---------------------------------------------------------------------------
#  Synchronisation (Core's _core_mutex_* etc. branch here). The mutex is
#  Drepper's futex mutex ("Futexes Are Tricky", mutex 2) on the low 32 bits
#  (0 free, 1 held, 2 held with waiters): lock cmpxchg 0 → 1, else xchg 2 +
#  FUTEX_WAIT_PRIVATE until the xchg sees 0; unlock is xchg 0 and
#  FUTEX_WAKE_PRIVATE one waiter when the old value was 2. xchg with memory
#  is implicitly locked: a full barrier on both sides.
# ---------------------------------------------------------------------------
FN _platform_mutex_lock
    xor eax, eax                            # fast path: 0 → 1
    mov ecx, 1
    lock cmpxchg dword ptr [rdi], ecx
    jnz 1f
    ret
1:  mov eax, 2                              # c = xchg(m, 2)
    xchg eax, dword ptr [rdi]
    test eax, eax
    jz 9f                                   # it was free: ours (marked contended)
    mov r8, rdi
    mov esi, FUTEX_WAIT_PRIVATE
    mov edx, 2
    xor r10d, r10d
    mov eax, SYS_futex
    syscall
    mov rdi, r8
    jmp 1b
9:  ret

FN _platform_mutex_unlock
    xor eax, eax                            # old = xchg(m, 0)
    xchg eax, dword ptr [rdi]
    cmp eax, 2
    je 2f
    ret
2:  mov esi, FUTEX_WAKE_PRIVATE
    mov edx, 1
    mov eax, SYS_futex
    syscall
    ret

# _platform_spin_pause — every register and the flags survive (syscall
# itself clobbers rax, rcx, r11)
FN _platform_spin_pause
    pushfq
    push rax
    push rcx
    push r11
    mov eax, SYS_sched_yield
    syscall
    pop r11
    pop rcx
    pop rax
    popfq
    ret

# void _platform_sleep_us(us)
FN _platform_sleep_us
    sub rsp, 24
    mov rax, rdi
    xor edx, edx
    mov ecx, 1000000
    div rcx
    mov qword ptr [rsp], rax                # struct timespec
    imul rdx, rdx, 1000
    mov qword ptr [rsp + 8], rdx
    mov rdi, rsp
    xor esi, esi
    mov eax, SYS_nanosleep
    syscall
    add rsp, 24
    ret

# n _platform_cpu_count() — the bits of sched_getaffinity(0)
FN _platform_cpu_count
    sub rsp, 136
    xor edi, edi
    mov esi, 128
    mov rdx, rsp
    mov eax, SYS_sched_getaffinity
    syscall
    test rax, rax
    jle 8f                                  # rax = bytes of mask written
    xor ecx, ecx                            # byte
    xor edx, edx                            # count
1:  movzx esi, byte ptr [rsp + rcx]
2:  test esi, esi
    jz 3f
    lea edi, [rsi - 1]
    and esi, edi
    inc rdx
    jmp 2b
3:  inc rcx
    cmp rcx, rax
    jb 1b
    test rdx, rdx
    jz 8f
    mov rax, rdx
    add rsp, 136
    ret
8:  mov eax, 4
    add rsp, 136
    ret

# (dev, ino) _platform_file_id(fd) — (0, 0) when fstat fails. struct stat
# (144 bytes): st_dev u64 @0, st_ino u64 @8. Sqlite's inode table keys
# its locks by it (on Windows: the volume serial number and file index).
FN _platform_file_id
    sub rsp, 152
    mov rsi, rsp
    mov eax, SYS_fstat                      # rdi = fd
    syscall
    test rax, rax
    js 8f
    mov rax, qword ptr [rsp]
    mov rdx, qword ptr [rsp + 8]
    add rsp, 152
    ret
8:  xor eax, eax
    xor edx, edx
    add rsp, 152
    ret
