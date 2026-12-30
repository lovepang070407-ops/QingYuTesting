#pragma once

#include <stdint.h>
#include <stddef.h>
#include <sys/syscall.h>
#include <linux/stat.h>

#ifndef __NR_unlinkat
#define __NR_unlinkat 35
#endif
#ifndef __NR_getdents64
#define __NR_getdents64 61
#endif
#ifndef __NR_pread64
#define __NR_pread64 67
#endif
#ifndef __NR_newfstatat
#define __NR_newfstatat 79
#endif
#ifndef __NR_fstat
#define __NR_fstat 80
#endif
#ifndef __NR_uname
#define __NR_uname 160
#endif
#ifndef __NR_getpid
#define __NR_getpid 172
#endif
#ifndef __NR_gettid
#define __NR_gettid 178
#endif
#ifndef __NR_statx
#define __NR_statx 291
#endif
#ifndef __NR_faccessat2
#define __NR_faccessat2 439
#endif

struct qy_kstatfs {
    long f_type;
    long f_bsize;
    uint64_t f_blocks;
    uint64_t f_bfree;
    uint64_t f_bavail;
    uint64_t f_files;
    uint64_t f_ffree;
    struct { int val[2]; } f_fsid;
    long f_namelen;
    long f_frsize;
    long f_flags;
    long f_spare[4];
};

#if defined(__aarch64__)
static inline long qy_raw_syscall6(long nr, long a0, long a1, long a2,
                                   long a3, long a4, long a5) {
    register long x8 asm("x8") = nr;
    register long x0 asm("x0") = a0;
    register long x1 asm("x1") = a1;
    register long x2 asm("x2") = a2;
    register long x3 asm("x3") = a3;
    register long x4 asm("x4") = a4;
    register long x5 asm("x5") = a5;
    asm volatile("svc #0"
                 : "+r"(x0)
                 : "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5), "r"(x8)
                 : "memory");
    return x0;
}
#else
#error "QingYuTesting requires arm64-v8a"
#endif

static inline long qy_sys_openat(int dfd, const char *path, int flags, int mode) {
    return qy_raw_syscall6(__NR_openat, dfd, (long)path, flags, mode, 0, 0);
}
static inline long qy_sys_close(int fd) {
    return qy_raw_syscall6(__NR_close, fd, 0, 0, 0, 0, 0);
}
static inline long qy_sys_getdents64(int fd, void *dirp, unsigned int count) {
    return qy_raw_syscall6(__NR_getdents64, fd, (long)dirp, count, 0, 0, 0);
}
static inline long qy_sys_pread64(int fd, void *buf, size_t count, long long offset) {
    return qy_raw_syscall6(__NR_pread64, fd, (long)buf, (long)count, offset, 0, 0);
}
static inline long qy_sys_read(int fd, void *buf, size_t count) {
    return qy_raw_syscall6(__NR_read, fd, (long)buf, (long)count, 0, 0, 0);
}
static inline long qy_sys_write(int fd, const void *buf, size_t count) {
    return qy_raw_syscall6(__NR_write, fd, (long)buf, (long)count, 0, 0, 0);
}
static inline long qy_sys_unlinkat(int dfd, const char *path, int flags) {
    return qy_raw_syscall6(__NR_unlinkat, dfd, (long)path, flags, 0, 0, 0);
}
static inline long qy_sys_faccessat(int dfd, const char *path, int mode) {
    return qy_raw_syscall6(__NR_faccessat, dfd, (long)path, mode, 0, 0, 0);
}
static inline long qy_sys_faccessat2(int dfd, const char *path, int mode, int flags) {
    return qy_raw_syscall6(__NR_faccessat2, dfd, (long)path, mode, flags, 0, 0);
}
static inline long qy_sys_newfstatat(int dfd, const char *path, void *stbuf, int flags) {
    return qy_raw_syscall6(__NR_newfstatat, dfd, (long)path, (long)stbuf, flags, 0, 0);
}
static inline long qy_sys_fstat(int fd, void *stbuf) {
    return qy_raw_syscall6(__NR_fstat, fd, (long)stbuf, 0, 0, 0, 0);
}
static inline long qy_sys_statx(int dfd, const char *path, int flags,
                                unsigned int mask, struct statx *stx) {
    return qy_raw_syscall6(__NR_statx, dfd, (long)path, flags, mask, (long)stx, 0);
}
static inline long qy_sys_statfs(const char *path, struct qy_kstatfs *buf) {
    return qy_raw_syscall6(__NR_statfs, (long)path, (long)buf, 0, 0, 0, 0);
}
static inline long qy_sys_fstatfs(int fd, struct qy_kstatfs *buf) {
    return qy_raw_syscall6(__NR_fstatfs, fd, (long)buf, 0, 0, 0, 0);
}
static inline long qy_sys_readlinkat(int dfd, const char *path, char *buf, size_t sz) {
    return qy_raw_syscall6(__NR_readlinkat, dfd, (long)path, (long)buf, (long)sz, 0, 0);
}
static inline long qy_sys_getpriority(int which, int who) {
    return qy_raw_syscall6(__NR_getpriority, which, who, 0, 0, 0, 0);
}
static inline long qy_sys_ioprio_get(int which, int who) {
    return qy_raw_syscall6(__NR_ioprio_get, which, who, 0, 0, 0, 0);
}
static inline long qy_sys_getpid(void) {
    return qy_raw_syscall6(__NR_getpid, 0, 0, 0, 0, 0, 0);
}
static inline long qy_sys_gettid(void) {
    return qy_raw_syscall6(__NR_gettid, 0, 0, 0, 0, 0, 0);
}
static inline long qy_sys_uname(void *buf) {
    return qy_raw_syscall6(__NR_uname, (long)buf, 0, 0, 0, 0, 0);
}
