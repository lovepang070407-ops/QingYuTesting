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

#ifndef __NR_getxattr
#define __NR_getxattr 8
#endif
#ifndef __NR_lgetxattr
#define __NR_lgetxattr 9
#endif
#ifndef __NR_fgetxattr
#define __NR_fgetxattr 10
#endif
#ifndef __NR_listxattr
#define __NR_listxattr 11
#endif
#ifndef __NR_llistxattr
#define __NR_llistxattr 12
#endif
#ifndef __NR_mkdirat
#define __NR_mkdirat 34
#endif
#ifndef __NR_renameat
#define __NR_renameat 38
#endif
#ifndef __NR_fchmodat
#define __NR_fchmodat 53
#endif
#ifndef __NR_pipe2
#define __NR_pipe2 59
#endif
#ifndef __NR_lseek
#define __NR_lseek 62
#endif
#ifndef __NR_sendfile
#define __NR_sendfile 71
#endif
#ifndef __NR_utimensat
#define __NR_utimensat 88
#endif
#ifndef __NR_clock_gettime
#define __NR_clock_gettime 113
#endif
#ifndef __NR_socketpair
#define __NR_socketpair 199
#endif
#ifndef __NR_setsockopt
#define __NR_setsockopt 208
#endif
#ifndef __NR_getsockopt
#define __NR_getsockopt 209
#endif
#ifndef __NR_sendmsg
#define __NR_sendmsg 211
#endif
#ifndef __NR_recvmsg
#define __NR_recvmsg 212
#endif
#ifndef __NR_munmap
#define __NR_munmap 215
#endif
#ifndef __NR_mmap
#define __NR_mmap 222
#endif
#ifndef __NR_renameat2
#define __NR_renameat2 276
#endif
#ifndef __NR_copy_file_range
#define __NR_copy_file_range 285
#endif
#ifndef __NR_preadv2
#define __NR_preadv2 286
#endif
#ifndef __NR_fchmodat2
#define __NR_fchmodat2 452
#endif
#ifndef __NR_statmount
#define __NR_statmount 457
#endif
#ifndef __NR_listmount
#define __NR_listmount 458
#endif

static inline long qy_sys_getxattr(const char *path, const char *name, void *val, size_t sz) {
    return qy_raw_syscall6(__NR_getxattr, (long)path, (long)name, (long)val, (long)sz, 0, 0);
}
static inline long qy_sys_lgetxattr(const char *path, const char *name, void *val, size_t sz) {
    return qy_raw_syscall6(__NR_lgetxattr, (long)path, (long)name, (long)val, (long)sz, 0, 0);
}
static inline long qy_sys_fgetxattr(int fd, const char *name, void *val, size_t sz) {
    return qy_raw_syscall6(__NR_fgetxattr, fd, (long)name, (long)val, (long)sz, 0, 0);
}
static inline long qy_sys_listxattr(const char *path, char *list, size_t sz) {
    return qy_raw_syscall6(__NR_listxattr, (long)path, (long)list, (long)sz, 0, 0, 0);
}
static inline long qy_sys_llistxattr(const char *path, char *list, size_t sz) {
    return qy_raw_syscall6(__NR_llistxattr, (long)path, (long)list, (long)sz, 0, 0, 0);
}
static inline long qy_sys_mkdirat(int dfd, const char *path, int mode) {
    return qy_raw_syscall6(__NR_mkdirat, dfd, (long)path, mode, 0, 0, 0);
}
static inline long qy_sys_renameat(int odfd, const char *opath, int ndfd, const char *npath) {
    return qy_raw_syscall6(__NR_renameat, odfd, (long)opath, ndfd, (long)npath, 0, 0);
}
static inline long qy_sys_renameat2(int odfd, const char *opath, int ndfd, const char *npath, unsigned int flags) {
    return qy_raw_syscall6(__NR_renameat2, odfd, (long)opath, ndfd, (long)npath, flags, 0);
}
static inline long qy_sys_fchmodat(int dfd, const char *path, int mode, int flags) {
    return qy_raw_syscall6(__NR_fchmodat, dfd, (long)path, mode, flags, 0, 0);
}
static inline long qy_sys_fchmodat2(int dfd, const char *path, int mode, int flags) {
    return qy_raw_syscall6(__NR_fchmodat2, dfd, (long)path, mode, flags, 0, 0);
}
static inline long qy_sys_pipe2(int fds[2], int flags) {
    return qy_raw_syscall6(__NR_pipe2, (long)fds, flags, 0, 0, 0, 0);
}
static inline long qy_sys_lseek(int fd, long long off, int whence) {
    return qy_raw_syscall6(__NR_lseek, fd, (long)off, whence, 0, 0, 0);
}
static inline long qy_sys_sendfile(int out_fd, int in_fd, long long *off, size_t count) {
    return qy_raw_syscall6(__NR_sendfile, out_fd, in_fd, (long)off, (long)count, 0, 0);
}
static inline long qy_sys_utimensat(int dfd, const char *path, const void *times, int flags) {
    return qy_raw_syscall6(__NR_utimensat, dfd, (long)path, (long)times, flags, 0, 0);
}
static inline long qy_sys_clock_gettime(int clk_id, void *tp) {
    return qy_raw_syscall6(__NR_clock_gettime, clk_id, (long)tp, 0, 0, 0, 0);
}
static inline long qy_sys_socketpair(int domain, int type, int proto, int sv[2]) {
    return qy_raw_syscall6(__NR_socketpair, domain, type, proto, (long)sv, 0, 0);
}
static inline long qy_sys_setsockopt(int fd, int lvl, int opt, const void *val, int len) {
    return qy_raw_syscall6(__NR_setsockopt, fd, lvl, opt, (long)val, len, 0);
}
static inline long qy_sys_getsockopt(int fd, int lvl, int opt, void *val, void *len) {
    return qy_raw_syscall6(__NR_getsockopt, fd, lvl, opt, (long)val, (long)len, 0);
}
static inline long qy_sys_sendmsg(int fd, const void *msg, int flags) {
    return qy_raw_syscall6(__NR_sendmsg, fd, (long)msg, flags, 0, 0, 0);
}
static inline long qy_sys_recvmsg(int fd, void *msg, int flags) {
    return qy_raw_syscall6(__NR_recvmsg, fd, (long)msg, flags, 0, 0, 0);
}
static inline long qy_sys_mmap(void *addr, size_t len, int prot, int flags, int fd, long long off) {
    return qy_raw_syscall6(__NR_mmap, (long)addr, (long)len, prot, flags, fd, (long)off);
}
static inline long qy_sys_munmap(void *addr, size_t len) {
    return qy_raw_syscall6(__NR_munmap, (long)addr, (long)len, 0, 0, 0, 0);
}
static inline long qy_sys_copy_file_range(int fd_in, long long *off_in, int fd_out, long long *off_out, size_t len, unsigned int flags) {
    return qy_raw_syscall6(__NR_copy_file_range, fd_in, (long)off_in, fd_out, (long)off_out, (long)len, flags);
}
static inline long qy_sys_preadv2(int fd, const void *iov, int vlen, unsigned long pos_l, unsigned long pos_h, int flags) {
    return qy_raw_syscall6(__NR_preadv2, fd, (long)iov, vlen, (long)pos_l, (long)pos_h, flags);
}
static inline long qy_sys_statmount(const void *req, void *buf, size_t bufsize, unsigned int flags) {
    return qy_raw_syscall6(__NR_statmount, (long)req, (long)buf, (long)bufsize, flags, 0, 0);
}
static inline long qy_sys_listmount(const void *req, uint64_t *ids, size_t nr, unsigned int flags) {
    return qy_raw_syscall6(__NR_listmount, (long)req, (long)ids, (long)nr, flags, 0, 0);
}
