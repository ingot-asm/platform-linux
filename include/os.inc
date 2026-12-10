// ============================================================================
//  os.inc — Linux (ELF, static, no libc). The kernel is reached with raw
//  syscalls; framework/Platform/Linux.<arch>.s provides the handful of
//  libc-shaped entry points the framework calls (_read, _socket, ...).
// ============================================================================
.equ OS_DARWIN, 0
.equ OS_LINUX, 1

.macro SECTION_TEXT
    .text
.endm
.macro SECTION_CSTRING
    .section .rodata.str
.endm
.macro SECTION_DATA
    .data
.endm
.macro SECTION_CONST
    .section .rodata
.endm

// Registries (MODULES.md "Extension points"): one data section per registry,
// filled by any object file; the linker gives its bounds as __start_/__stop_
// symbols (REG_BOUNDS in arch.inc). Entries are .quad records (registry.inc).
.macro REGISTRY_SECTION name
    .section ingot_\name,"aw"
    .p2align 3
.endm

// Zero-filled storage; does not change the current section.
.macro BSS name, size, align
    .pushsection .bss
    .p2align \align
\name: .space \size
    .popsection
.endm

// <asm-generic/socket.h> (same values on arm64 and x86_64)
.equ SOL_SOCKET,   1
.equ SO_REUSEADDR, 2
.equ SO_RCVTIMEO,  20
// struct sockaddr_in starts with sin_family (u16)
.equ SOCKADDR_FAMILY_HALF, 2

// <asm-generic/fcntl.h> — open(2) flags and POSIX record locks
// (identical on arm64 and x86_64 Linux; Darwin's values differ)
.equ O_RDONLY,    0
.equ O_WRONLY,    1
.equ O_RDWR,      2
.equ O_CREAT,     0x40
.equ O_EXCL,      0x80
.equ O_TRUNC,     0x200
.equ O_APPEND,    0x400
.equ O_CLOEXEC,   0x80000
.equ F_SETLK,     6
.equ F_RDLCK,     0
.equ F_WRLCK,     1
.equ F_UNLCK,     2
.equ SEEK_SET,    0
// errno values the database layer tests for (-errno from the wrappers)
.equ ENOENT,      2
.equ EINTR,       4
.equ EIO,         5
.equ EBADF,       9
.equ EAGAIN,      11
.equ EACCES,      13
.equ EEXIST,      17
.equ ENOSPC,      28
// <asm-generic/mman-common.h> — the memory manager (Support/Chunks)
.equ PROT_READ,     1
.equ PROT_WRITE,    2
.equ MAP_PRIVATE,   2
.equ MAP_ANON,      0x20        /* MAP_ANONYMOUS */
.equ MAP_NORESERVE, 0x4000
.equ MADV_RELEASE,  4           /* MADV_DONTNEED: the pages are dropped (read back as zeros) */
.equ ENOMEM,        12
