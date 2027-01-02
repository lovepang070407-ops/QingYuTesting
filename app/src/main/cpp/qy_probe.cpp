#include "qy_syscall.h"

#include <jni.h>
#include <android/log.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <link.h>
#include <sched.h>
#include <sys/mman.h>
#ifndef __NR_setxattr
#define __NR_setxattr 5
#endif
#ifndef __NR_openat2
#define __NR_openat2 437
#endif
#ifndef __NR_mkdirat
#define __NR_mkdirat 34
#endif
#ifndef STATX_MNT_ID
#define STATX_MNT_ID 0x00001000U
#endif
#ifndef STATX_MNT_ID_UNIQUE
#define STATX_MNT_ID_UNIQUE 0x00004000U
#endif
static_assert(offsetof(struct statx, stx_dev_minor) == 0x8c, "statx layout");
static_assert(sizeof(struct statx) >= 0x98, "statx size");
struct qy_open_how {
    uint64_t flags;
    uint64_t mode;
    uint64_t resolve;
};
static inline long qy_sys_openat2(int dfd, const char *path,
                                  const struct qy_open_how *how, size_t sz) {
    return qy_raw_syscall6(__NR_openat2, dfd, (long)path, (long)how, (long)sz, 0, 0);
}
static inline uint64_t qy_statx_mnt_id(const struct statx &sx) {
    uint64_t mid = 0;
    __builtin_memcpy(&mid, reinterpret_cast<const uint8_t *>(&sx) + 0x90, sizeof(mid));
    return mid;
}
#include <stdio.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <signal.h>
#include <ucontext.h>
#include <mutex>
#ifndef QY_O_PATH
#define QY_O_PATH 0x200000
#endif
#ifndef QY_AT_EMPTY_PATH
#define QY_AT_EMPTY_PATH 0x1000
#endif
#ifndef QY_UTIME_OMIT
#define QY_UTIME_OMIT ((1L << 30) - 2L)
#endif
#ifndef SO_PEERSEC
#define SO_PEERSEC 31
#endif
#ifndef SO_PASSSEC
#define SO_PASSSEC 34
#endif
#ifndef SCM_SECURITY
#define SCM_SECURITY 0x03
#endif
#include <sys/system_properties.h>
#include <time.h>
#include <math.h>
#include <pthread.h>
#include <sys/auxv.h>
#ifndef HWCAP_CPUID
#define HWCAP_CPUID (1UL << 11)
#endif
#include <sys/utsname.h>
#include <unistd.h>

#include <atomic>
#include <map>

#include <algorithm>
#include <set>
#include <string>
#include <vector>

extern char **environ;

namespace {

constexpr long QY_MAGIC_EXT4 = 0xEF53L;
constexpr long QY_MAGIC_EROFS = 0xE0F5E1E2L;
constexpr long QY_MAGIC_F2FS = 0xF2F52010L;
constexpr long QY_MAGIC_OVERLAY = 0x794C7630L;
constexpr long QY_MAGIC_TMPFS = 0x01021994L;

struct ProbeItem {
    std::string id;
    std::string category;
    std::string title;
    std::string weather; // SUN | CLOUD | RAIN
    std::string summary;
    std::string detail;
};

struct LoadedRange {
    uintptr_t start;
    uintptr_t end;
    std::string name;
};

std::string jsonEscape(const std::string &s) {
    std::string out;
    out.reserve(s.size() + 16);
    for (unsigned char c : s) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    char buf[8];
                    snprintf(buf, sizeof(buf), "\\u%04x", c);
                    out += buf;
                } else {
                    out.push_back((char)c);
                }
        }
    }
    return out;
}

std::string readRawFileRc(const char *path, long &openRc, size_t maxBytes = 512 * 1024) {
    long fd = qy_sys_openat(AT_FDCWD, path, O_RDONLY | O_CLOEXEC, 0);
    openRc = fd;
    if (fd < 0) return "";
    std::string out;
    char buf[4096];
    while (out.size() < maxBytes) {
        long n = qy_sys_read((int)fd, buf, sizeof(buf));
        if (n <= 0) break;
        out.append(buf, (size_t)n);
    }
    qy_sys_close((int)fd);
    return out;
}

std::string readRawFile(const char *path, size_t maxBytes = 512 * 1024) {
    long rc = 0;
    return readRawFileRc(path, rc, maxBytes);
}

std::string trimCopy(const std::string &s) {
    size_t a = 0, b = s.size();
    while (a < b && (s[a] == ' ' || s[a] == '\n' || s[a] == '\r' || s[a] == '\t' || s[a] == '\0')) a++;
    while (b > a && (s[b - 1] == ' ' || s[b - 1] == '\n' || s[b - 1] == '\r' || s[b - 1] == '\t' || s[b - 1] == '\0')) b--;
    return s.substr(a, b - a);
}

std::string fsMagicName(long t) {
    switch (t) {
        case QY_MAGIC_EROFS: return "erofs";
        case QY_MAGIC_EXT4: return "ext4";
        case QY_MAGIC_F2FS: return "f2fs";
        case QY_MAGIC_OVERLAY: return "overlayfs";
        case QY_MAGIC_TMPFS: return "tmpfs";
        default: {
            char b[32];
            snprintf(b, sizeof(b), "0x%lx", t);
            return b;
        }
    }
}

uint64_t fnv1aFile(int fd) {
    uint64_t h = 0xcbf29ce484222325ULL;
    char buf[4096];
    while (true) {
        long n = qy_sys_read(fd, buf, sizeof(buf));
        if (n <= 0) break;
        for (long i = 0; i < n; i++) {
            h ^= (uint8_t)buf[i];
            h *= 0x100000001b3ULL;
        }
    }
    return h;
}

class SafeMemReader {
public:
    SafeMemReader() {
        if (pipe(pfd_) == 0) {
            fcntl(pfd_[0], F_SETFD, FD_CLOEXEC);
            fcntl(pfd_[1], F_SETFD, FD_CLOEXEC);
        } else {
            pfd_[0] = pfd_[1] = -1;
        }
    }
    ~SafeMemReader() {
        if (pfd_[0] >= 0) qy_sys_close(pfd_[0]);
        if (pfd_[1] >= 0) qy_sys_close(pfd_[1]);
    }
    bool read(const void *addr, void *out, size_t len) const {
        if (pfd_[0] < 0 || !addr || len == 0 || len > 256) return false;
        long w = qy_sys_write(pfd_[1], addr, len);
        if (w != (long)len) return false;
        long r = qy_sys_read(pfd_[0], out, len);
        return r == (long)len;
    }
private:
    int pfd_[2];
};

std::vector<LoadedRange> collectLoadedRanges() {
    std::vector<LoadedRange> out;
    dl_iterate_phdr([](struct dl_phdr_info *info, size_t, void *data) -> int {
        auto *vec = static_cast<std::vector<LoadedRange> *>(data);
        const char *name = info->dlpi_name ? info->dlpi_name : "";
        for (int i = 0; i < info->dlpi_phnum; i++) {
            const auto &ph = info->dlpi_phdr[i];
            if (ph.p_type != PT_LOAD) continue;
            uintptr_t s = (uintptr_t)info->dlpi_addr + ph.p_vaddr;
            uintptr_t e = s + ph.p_memsz;
            vec->push_back({s, e, name});
        }
        return 0;
    }, &out);
    return out;
}

const LoadedRange *findRangeForAddr(const std::vector<LoadedRange> &ranges, uintptr_t addr) {
    for (const auto &r : ranges) {
        if (addr >= r.start && addr < r.end) return &r;
    }
    return nullptr;
}

bool rangeOverlapsAny(const std::vector<LoadedRange> &ranges, uintptr_t s, uintptr_t e) {
    for (const auto &r : ranges) {
        if (s < r.end && e > r.start) return true;
    }
    return false;
}

// 1. svc #0 vs libc 一致性
ProbeItem probeSvcVsLibc() {
    ProbeItem item{"svc_vs_libc", "syscall", "裸 svc #0 与 libc 一致性", "SUN", "", ""};
    const char *targets[] = {
        "/system/bin/su",
        "/system/xbin/su",
        "/sbin/su",
        "/vendor/bin/su",
        "/system/etc/hosts",
        "/system/build.prop"
    };
    std::string diffs;
    int mismatch = 0;
    for (const char *p : targets) {
        long rawRc = qy_sys_faccessat(AT_FDCWD, p, F_OK);
        int rawErr = (rawRc < 0) ? (int)(-rawRc) : 0;

        errno = 0;
        int libcRc = faccessat(AT_FDCWD, p, F_OK, 0);
        int libcErr = (libcRc < 0) ? errno : 0;

        if ((rawRc == 0) != (libcRc == 0) || rawErr != libcErr) {
            mismatch++;
            char line[256];
            snprintf(line, sizeof(line), "%s: svc=%ld(err=%d) vs libc=%d(err=%d)\n",
                     p, rawRc, rawErr, libcRc, libcErr);
            diffs += line;
        } else {
            char line[192];
            snprintf(line, sizeof(line), "%s: 同步 (rc=%ld, err=%d)\n", p, rawRc, rawErr);
            item.detail += line;
        }
    }
    if (mismatch > 0) {
        item.weather = "RAIN";
        item.summary = "发现 " + std::to_string(mismatch) + " 处 libc 与裸系统调用不一致（疑似用户态 Hook）";
        item.detail = diffs + "\n" + item.detail;
    } else {
        item.summary = "6 组关键路径 svc #0 与 libc 返回完全一致";
    }
    return item;
}

// 2. VFS 路径规范化 + FD readlink + fstatfs 分区一致性
ProbeItem probeVfsIntegrity() {
    ProbeItem item{"vfs_canon_fd", "vfs", "VFS 规范化 / FD / statfs 一致性", "SUN", "", ""};
    std::string miText = readRawFile("/proc/self/mountinfo", 512 * 1024);
    auto classifyOverlay = [&](const char *targetPath) -> int {
        // -1: mountinfo 不可读, 0: 合法ROM原生overlay, 1: mountinfo中找不到对应overlay(疑似隐藏), 2: 含/data/或框架特征
        if (miText.empty() || !targetPath || targetPath[0] != '/') return -1;
        std::string tp(targetPath);
        size_t bestLen = 0;
        std::string bestLine;
        size_t pos = 0;
        while (pos < miText.size()) {
            size_t nl = miText.find('\n', pos);
            std::string line = (nl == std::string::npos) ? miText.substr(pos) : miText.substr(pos, nl - pos);
            pos = (nl == std::string::npos) ? miText.size() : nl + 1;
            if (line.empty()) continue;
            std::string mp;
            int col = 0;
            size_t i = 0;
            while (i < line.size()) {
                while (i < line.size() && line[i] == ' ') i++;
                size_t j = i;
                while (j < line.size() && line[j] != ' ') j++;
                if (col == 4) { mp = line.substr(i, j - i); break; }
                col++;
                i = j;
            }
            if (mp.empty()) continue;
            bool match = (tp == mp) || (mp == "/") ||
                         (tp.size() > mp.size() && tp.compare(0, mp.size(), mp) == 0 && tp[mp.size()] == '/');
            if (match && mp.size() >= bestLen) {
                bestLen = mp.size();
                bestLine = std::move(line);
            }
        }
        if (bestLine.empty()) return -1;
        if (bestLine.find(" - overlay ") == std::string::npos) return 1;
        if (bestLine.find("/data/adb") != std::string::npos ||
            bestLine.find("lowerdir=/data/") != std::string::npos ||
            bestLine.find("magisk") != std::string::npos ||
            bestLine.find("kernelsu") != std::string::npos ||
            bestLine.find("apatch") != std::string::npos) {
            return 2;
        }
        return 0;
    };
    struct CheckTarget {
        const char *canon;
        const char *dot;
        const char *dslash;
        const char *dir;
        const char *base;
    };
    const CheckTarget list[] = {
        {"/system/etc/hosts", "/system/./etc/hosts", "/system//etc/hosts", "/system/etc", "hosts"},
        {"/system/build.prop", "/system/./build.prop", "/system//build.prop", "/system", "build.prop"},
        {"/vendor/build.prop", "/vendor/./build.prop", "/vendor//build.prop", "/vendor", "build.prop"}
    };

    int rain = 0;
    int cloud = 0;
    for (const auto &t : list) {
        struct statx sx1{}, sx2{}, sx3{}, sx4{};
        long r1 = qy_sys_statx(AT_FDCWD, t.canon, 0, STATX_BASIC_STATS, &sx1);
        long r2 = qy_sys_statx(AT_FDCWD, t.dot, 0, STATX_BASIC_STATS, &sx2);
        long r3 = qy_sys_statx(AT_FDCWD, t.dslash, 0, STATX_BASIC_STATS, &sx3);

        long dfd = qy_sys_openat(AT_FDCWD, t.dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0);
        long r4 = -1;
        if (dfd >= 0) {
            r4 = qy_sys_statx((int)dfd, t.base, 0, STATX_BASIC_STATS, &sx4);
        }

        char line[384];
        snprintf(line, sizeof(line), "[%s] r=(%ld,%ld,%ld,%ld) dev=(%u:%u/%u:%u/%u:%u/%u:%u) ino=(%llu/%llu/%llu/%llu)\n",
                 t.canon, r1, r2, r3, r4,
                 sx1.stx_dev_major, sx1.stx_dev_minor,
                 sx2.stx_dev_major, sx2.stx_dev_minor,
                 sx3.stx_dev_major, sx3.stx_dev_minor,
                 sx4.stx_dev_major, sx4.stx_dev_minor,
                 (unsigned long long)sx1.stx_ino, (unsigned long long)sx2.stx_ino,
                 (unsigned long long)sx3.stx_ino, (unsigned long long)sx4.stx_ino);
        item.detail += line;

        if (r1 == 0 && ((r2 == 0 && (sx1.stx_ino != sx2.stx_ino || sx1.stx_dev_major != sx2.stx_dev_major || sx1.stx_dev_minor != sx2.stx_dev_minor)) ||
                        (r3 == 0 && (sx1.stx_ino != sx3.stx_ino || sx1.stx_dev_major != sx3.stx_dev_major || sx1.stx_dev_minor != sx3.stx_dev_minor)) ||
                        (r4 == 0 && (sx1.stx_ino != sx4.stx_ino || sx1.stx_dev_major != sx4.stx_dev_major || sx1.stx_dev_minor != sx4.stx_dev_minor)))) {
            rain++;
            item.detail += "  -> 异常：规范化/相对路径 dev 或 inode 不一致（可能被绕过 VFS）\n";
        }

        long fd = qy_sys_openat(AT_FDCWD, t.canon, O_RDONLY | O_CLOEXEC, 0);
        if (fd >= 0) {
            char fdPath[64], rl[384];
            snprintf(fdPath, sizeof(fdPath), "/proc/self/fd/%ld", fd);
            memset(rl, 0, sizeof(rl));
            long rln = qy_sys_readlinkat(AT_FDCWD, fdPath, rl, sizeof(rl) - 1);
            std::string linkStr = (rln > 0) ? std::string(rl, (size_t)rln) : "(err)";

            struct qy_kstatfs kfs{};
            long sfs = qy_sys_fstatfs((int)fd, &kfs);
            uint64_t h1 = fnv1aFile((int)fd);

            uint64_t h2 = h1;
            if (dfd >= 0) {
                long fdRel = qy_sys_openat((int)dfd, t.base, O_RDONLY | O_CLOEXEC, 0);
                if (fdRel >= 0) {
                    h2 = fnv1aFile((int)fdRel);
                    qy_sys_close((int)fdRel);
                }
            }

            snprintf(line, sizeof(line), "  fd->%s | fstatfs=%s (rc=%ld) | hash_match=%d\n",
                     linkStr.c_str(), (sfs == 0) ? fsMagicName(kfs.f_type).c_str() : "err",
                     sfs, (h1 == h2) ? 1 : 0);
            item.detail += line;

            if (h1 != h2) {
                rain++;
                item.detail += "  -> 异常：绝对路径与 openat 相对路径文件内容不一致！\n";
            }
            if (linkStr.find("/data/") != std::string::npos ||
                linkStr.find("/mnt/") != std::string::npos ||
                linkStr.find("modules") != std::string::npos) {
                rain++;
                item.detail += "  -> 异常：/proc/self/fd 暴露真实路径！\n";
            }
            if (sfs == 0 && kfs.f_type == QY_MAGIC_F2FS) {
                rain++;
                item.detail += "  -> 异常：只读系统文件 fstatfs 暴露 f2fs (/data 分区)！\n";
            } else if (sfs == 0 && kfs.f_type == QY_MAGIC_OVERLAY) {
                int ovlCls = classifyOverlay(t.canon);
                if (ovlCls == 0) {
                    item.detail += "  -> 说明：fstatfs 为可见 ROM 原生 overlayfs（与 mountinfo 一致）\n";
                } else if (ovlCls == 1) {
                    rain++;
                    item.detail += "  -> 异常：fstatfs 为 overlayfs 但 mountinfo 未列出（疑似隐藏挂载）！\n";
                } else if (ovlCls == 2) {
                    rain++;
                    item.detail += "  -> 异常：fstatfs 命中的 overlayfs 含 /data/ 或框架特征！\n";
                } else {
                    cloud++;
                    item.detail += "  -> 注意：fstatfs 为 overlayfs（mountinfo 不可读，无法核验来源）\n";
                }
            }
            qy_sys_close((int)fd);
        }
        if (dfd >= 0) qy_sys_close((int)dfd);
    }

    if (rain > 0) {
        item.weather = "RAIN";
        item.summary = "检测到 " + std::to_string(rain) + " 项 VFS / FD / 分区类型破绽";
    } else if (cloud > 0) {
        item.weather = "CLOUD";
        item.summary = "路径一致，但存在 " + std::to_string(cloud) + " 处 overlayfs 分区特征";
    } else {
        item.summary = "路径规范化、openat 相对路径、/proc/self/fd 与 fstatfs 全部一致";
    }
    return item;
}

// 3. 挂载表交叉扫描
ProbeItem probeMounts() {
    ProbeItem item{"mount_scan", "mount", "挂载表 (/proc/self/mountinfo & mounts)", "SUN", "", ""};
    auto runOnce = [&](int attempt) -> bool {
        item.weather = "SUN";
        item.summary.clear();
        item.detail.clear();
        std::string mi = readRawFile("/proc/self/mountinfo");
    std::string miThr = readRawFile("/proc/thread-self/mountinfo");
    char pidMiPath[64];
    snprintf(pidMiPath, sizeof(pidMiPath), "/proc/%ld/mountinfo", qy_sys_getpid());
    std::string miPid = readRawFile(pidMiPath);
    std::string ms = readRawFile("/proc/self/mounts");
    if (mi.empty() && ms.empty()) {
        item.weather = "CLOUD";
        item.summary = "无法读取 mountinfo/mounts";
        return true;
    }

    int rain = 0;
    int oemOvl = 0;
    size_t pos = 0;
    std::string hits;
    while (pos < mi.size()) {
        size_t nl = mi.find('\n', pos);
        std::string line = (nl == std::string::npos) ? mi.substr(pos) : mi.substr(pos, nl - pos);
        pos = (nl == std::string::npos) ? mi.size() : nl + 1;
        if (line.empty()) continue;

        bool bad = false;
        if (line.find("/data/adb") != std::string::npos ||
            line.find("magisk") != std::string::npos ||
            line.find("kernelsu") != std::string::npos ||
            line.find("apatch") != std::string::npos ||
            line.find("zygisk") != std::string::npos ||
            line.find("lowerdir=/data/") != std::string::npos) {
            bad = true;
        }
        if (bad) {
            rain++;
            hits += line + "\n";
        } else if (line.find(" - overlay ") != std::string::npos) {
            oemOvl++;
        }
    }

    int msExtra = 0;
    pos = 0;
    while (pos < ms.size()) {
        size_t nl = ms.find('\n', pos);
        std::string line = (nl == std::string::npos) ? ms.substr(pos) : ms.substr(pos, nl - pos);
        pos = (nl == std::string::npos) ? ms.size() : nl + 1;
        if (line.find("/data/adb") != std::string::npos ||
            line.find("magisk") != std::string::npos ||
            line.find("kernelsu") != std::string::npos ||
            line.find("apatch") != std::string::npos) {
            msExtra++;
            hits += "[mounts] " + line + "\n";
        }
    }

    long mstRc = 0;
    std::string mst = readRawFileRc("/proc/self/mountstats", mstRc);
    auto countLines = [](const std::string &str) {
        int c = 0;
        size_t i = 0;
        while (i < str.size()) {
            size_t n = str.find('\n', i);
            if (n == std::string::npos) { if (i < str.size()) c++; break; }
            if (n > i) c++;
            i = n + 1;
        }
        return c;
    };
    int miCnt = countLines(mi);
    int msCnt = countLines(ms);
    int mstCnt = 0;
    pos = 0;
    while (pos < mst.size()) {
        size_t nl = mst.find('\n', pos);
        std::string line = (nl == std::string::npos) ? mst.substr(pos) : mst.substr(pos, nl - pos);
        pos = (nl == std::string::npos) ? mst.size() : nl + 1;
        if (line.find(" mounted on ") != std::string::npos) mstCnt++;
    }
    int miThrCnt = countLines(miThr);
    int miPidCnt = countLines(miPid);
    int mMismatch = (!mi.empty() && !ms.empty() && miCnt != msCnt) ||
                    (!mi.empty() && mstCnt > 0 && miCnt != mstCnt) ||
                    (!miThr.empty() && miCnt != miThrCnt) ||
                    (!miPid.empty() && miCnt != miPidCnt);

    char buf[320];
    snprintf(buf, sizeof(buf),
             "retries=%d · 挂载计数(mi=%d thr=%d pid=%d mounts=%d mountstats=%d[rc=%ld]) · ROM原生overlay=%d · 可疑mi=%d ms=%d\n",
             attempt, miCnt, miThrCnt, miPidCnt, msCnt, mstCnt, mstRc, oemOvl, rain, msExtra);
    item.detail = buf;
    if (!hits.empty()) item.detail += "\n" + hits;

    if (rain > 0 || msExtra > 0) {
        item.weather = "RAIN";
        item.summary = "发现 " + std::to_string(rain + msExtra) + " 条可疑模块/框架挂载行";
    } else if (mMismatch) {
        item.weather = "CLOUD";
        item.summary = "mountinfo / mounts / mountstats 条目数不一致，疑有局部过滤";
    } else {
        if (mstCnt > 0) {
            item.summary = "三表挂载数一致，未见模块痕迹（忽略 " + std::to_string(oemOvl) + " 条 ROM 原生 overlay）";
        } else {
            item.summary = "mountinfo/mounts 一致（mountstats 不可读 rc=" + std::to_string(mstRc) + "），忽略 " + std::to_string(oemOvl) + " 条 ROM overlay";
        }
    }
    return (rain > 0 || msExtra > 0 || !mMismatch);
    };
    for (int attempt = 0; attempt < 3; attempt++) {
        if (runOnce(attempt)) break;
        if (attempt < 2) usleep(5000);
    }
    return item;
}

// 4. SELinux 状态与上下文侧信道
ProbeItem probeSelinux() {
    ProbeItem item{"selinux_audit", "selinux", "SELinux 状态与上下文侧信道", "SUN", "", ""};
    std::string enf = readRawFile("/sys/fs/selinux/enforce", 64);
    std::string attrCur = readRawFile("/proc/self/attr/current", 256);

    uint32_t seVer = 0, seEnf = 0, seSeq = 0, sePload = 0;
    (void)seVer;
    bool haveStatus = false;
    {
        long fd = qy_sys_openat(AT_FDCWD, "/sys/fs/selinux/status", O_RDONLY | O_CLOEXEC, 0);
        if (fd >= 0) {
            uint32_t vals[4]{};
            long n = qy_sys_read((int)fd, vals, sizeof(vals));
            if (n >= 16) {
                haveStatus = true;
                seVer = vals[0];
                seSeq = vals[1];
                seEnf = vals[2];
                sePload = vals[3];
            }
            qy_sys_close((int)fd);
        }
    }

    auto probeCtx = [](const char *ctx, long &outRc, int &outErr) {
        long fd = qy_sys_openat(AT_FDCWD, "/sys/fs/selinux/context", O_WRONLY | O_CLOEXEC, 0);
        if (fd < 0) {
            outRc = fd;
            outErr = (int)(-fd);
            return;
        }
        long w = qy_sys_write((int)fd, ctx, strlen(ctx));
        qy_sys_close((int)fd);
        outRc = w;
        outErr = (w < 0) ? (int)(-w) : 0;
    };

    long baseRc = 0;
    int baseErr = 0;
    probeCtx("u:object_r:qy_nonexist_probe_9x:s0", baseRc, baseErr);

    const char *knownCtxs[] = {
        "u:r:ksu:s0",
        "u:r:magisk:s0",
        "u:r:apatch:s0",
        "u:r:rs_core:s0",
        "u:object_r:zygisk_file:s0",
        "u:object_r:xposed_file:s0"
    };

    int rain = 0;
    int cloud = 0;
    char hdr[256];
    snprintf(hdr, sizeof(hdr), "enforce='%s', status=(ok=%d ver=%u enf=%u seq=%u pload=%u), attr='%s', baseline=(rc=%ld err=%d)\n",
             enf.c_str(), haveStatus ? 1 : 0, seVer, seEnf, seSeq, sePload,
             attrCur.c_str(), baseRc, baseErr);
    item.detail += hdr;

    if (!enf.empty() && enf[0] == '0') rain++;
    if (haveStatus && (seEnf == 0 || sePload > 0 || seSeq > 0)) {
        if (seEnf == 0) rain++;
        else cloud++;
    }

    for (const char *c : knownCtxs) {
        long rc = 0;
        int err = 0;
        probeCtx(c, rc, err);
        char line[192];
        snprintf(line, sizeof(line), "%s -> rc=%ld err=%d\n", c, rc, err);
        item.detail += line;
        if (rc >= 0) {
            rain++;
        } else if (baseErr != 0 && err != baseErr && err != EACCES) {
            cloud++;
        }
    }

    if (rain > 0) {
        item.weather = "RAIN";
        item.summary = "检测到 SELinux 关闭或隐藏类型被识别！";
    } else if (cloud > 0) {
        item.weather = "CLOUD";
        item.summary = "SELinux Enforcing，但策略加载计数或上下文错误码存在差异";
    } else {
        if (!haveStatus && enf.empty()) {
            item.summary = "主进程受限 (selinuxfs rc=" + std::to_string(baseRc) + ")，请以 AppZygote Oracle 为准";
        } else {
            item.summary = "SELinux Enforcing (seq=" + std::to_string(seSeq) + ", pload=" + std::to_string(sePload) + ")，探测上下文均与基准一致";
        }
    }
    return item;
}

// 5. SU 路径 / 零宽路径 / UID 侧信道探测
ProbeItem probeSuUidAndZw(const std::vector<int> &watchUids) {
    ProbeItem item{"su_uid_zw", "root", "SU 路径 / 零宽字符 / UID 侧信道", "SUN", "", ""};
    const char *suPaths[] = {
        "/system/bin/su",
        "/system/xbin/su",
        "/sbin/su",
        "/vendor/bin/su",
        "/product/bin/su",
        "/system/bin/kp",
        "/system/bin/magisk",
        "/system/bin/ksud",
        "/data/adb/ksud",
        "/data/adb/apd"
    };

    int rain = 0;
    int cloud = 0;
    for (const char *p : suPaths) {
        long r1 = qy_sys_faccessat(AT_FDCWD, p, F_OK);
        long r2 = qy_sys_faccessat2(AT_FDCWD, p, F_OK, 0);
        char line[192];
        snprintf(line, sizeof(line), "%s: fa=%ld fa2=%ld\n", p, r1, r2);
        item.detail += line;
        if (r1 == 0 || r2 == 0) {
            rain++;
        } else if (r1 != -ENOENT && r1 != -EACCES) {
            cloud++;
        }
    }

    long normAndroid = qy_sys_faccessat(AT_FDCWD, "/sdcard/Android/data", F_OK);
    long zwAndroid = qy_sys_faccessat(AT_FDCWD, "/sdcard/Android/\xe2\x80\x8b" "data", F_OK);
    long zwObb = qy_sys_faccessat(AT_FDCWD, "/storage/emulated/0/Android/o\xe2\x80\x8b" "bb", F_OK);
    char zwLine[192];
    snprintf(zwLine, sizeof(zwLine), "zw_probe: normal=%ld zw_data=%ld zw_obb=%ld\n",
             normAndroid, zwAndroid, zwObb);
    item.detail += zwLine;

    int selfUid = (int)getuid();
    long selfPrio = qy_sys_getpriority(PRIO_PROCESS, 0);
    char selfLine[128];
    snprintf(selfLine, sizeof(selfLine), "self_uid=%d getpriority(0)=%ld\n", selfUid, selfPrio);
    item.detail += selfLine;

    int visibleOtherUids = 0;
    for (int uid : watchUids) {
        if (uid <= 0 || uid == selfUid) continue;
        long gp = qy_sys_getpriority(PRIO_USER, uid);
        long ip = qy_sys_ioprio_get(3, uid);
        char uline[160];
        snprintf(uline, sizeof(uline), "probe_uid=%d: getpriority=%ld ioprio_get=%ld\n", uid, gp, ip);
        item.detail += uline;
        if (gp >= 0 || ip >= 0) visibleOtherUids++;
    }

    if (visibleOtherUids > 0) {
        cloud++;
        item.detail += "  -> 提示：有指定测试 UID 可通过 getpriority/ioprio_get 探测到\n";
    }

    if (rain > 0) {
        item.weather = "RAIN";
        item.summary = "直接探测到 " + std::to_string(rain) + " 个 SU/框架可执行路径！";
    } else if (cloud > 0) {
        item.weather = "CLOUD";
        item.summary = "SU 路径隐藏正常，但存在 UID 侧信道可见或非标准 errno";
    } else {
        item.summary = "SU 路径全返回 ENOENT/EACCES，零宽与受测 UID 均未暴露";
    }
    return item;
}

// 6. Bionic 属性区 serial 原始计数 & ro.* 状态探测
ProbeItem probePropIntegrity() {
    ProbeItem item{"prop_integrity", "prop", "Bionic 属性 serial 计数 & 引导状态", "SUN", "", ""};
    const char *roProps[] = {
        "ro.boot.verifiedbootstate",
        "ro.boot.flash.locked",
        "ro.boot.vbmeta.device_state",
        "ro.boot.vbmeta.digest",
        "ro.debuggable",
        "ro.secure",
        "ro.adb.secure",
        "ro.boot.selinux",
        "service.adb.root",
        "service.adb.tcp.port",
        "ro.build.type",
        "ro.build.tags",
        "ro.build.fingerprint",
        "sys.oem_unlock_allowed"
    };

    int rain = 0;
    int cloud = 0;
    for (const char *name : roProps) {
        const prop_info *pi = __system_property_find(name);
        if (!pi) {
            item.detail += std::string(name) + ": (missing)\n";
            continue;
        }
        struct PropOut {
            std::string val;
            uint32_t serial = 0;
        } po;
        __system_property_read_callback(pi, [](void *cookie, const char *, const char *value, uint32_t ser) {
            auto *out = static_cast<PropOut *>(cookie);
            out->val = value ? value : "";
            out->serial = ser;
        }, &po);
        uint32_t serial = po.serial;

        uint32_t cntBits = serial & 0x00FEFFFFU; // 排除 length(top byte) 和 kLongFlag(1<<16)
        bool isRo = (strncmp(name, "ro.", 3) == 0);
        char line[384];
        snprintf(line, sizeof(line), "%s='%s' (serial=0x%08x cnt=0x%x)\n",
                 name, po.val.c_str(), serial, cntBits);
        item.detail += line;

        if (isRo && cntBits != 0) {
            rain++;
            item.detail += "  -> 异常：ro.* 属性被二次更新（serial 修改计数非零，疑似非隐身 resetprop）\n";
        }
        if ((strcmp(name, "ro.debuggable") == 0 && po.val == "1") ||
            (strcmp(name, "ro.secure") == 0 && po.val == "0") ||
            (strcmp(name, "ro.adb.secure") == 0 && po.val == "0") ||
            (strcmp(name, "service.adb.root") == 0 && po.val == "1") ||
            (strcmp(name, "ro.build.tags") == 0 && po.val.find("test-keys") != std::string::npos) ||
            (strcmp(name, "ro.boot.flash.locked") == 0 && po.val == "0") ||
            (strcmp(name, "ro.boot.verifiedbootstate") == 0 && po.val != "green" && !po.val.empty())) {
            cloud++;
            item.detail += "  -> 注意：引导/构建安全属性非量产绿锁态\n";
        }
    }

    std::string cmdline = readRawFile("/proc/cmdline", 16384);
    if (!cmdline.empty()) {
        item.detail += "\ncmdline 可读（已获取部分引导参数）\n";
    } else {
        item.detail += "\ncmdline 不可读（SELinux 正常隔离）\n";
    }

    if (rain > 0) {
        item.weather = "RAIN";
        item.summary = "发现 " + std::to_string(rain) + " 个 ro.* 属性 serial 修改计数非零！";
    } else if (cloud > 0) {
        item.weather = "CLOUD";
        item.summary = "属性 serial 全部为零，但引导/构建状态非标准量产值";
    } else {
        item.summary = "全部 ro.* 属性 serial=0 且引导状态为绿锁量产态";
    }
    return item;
}

// 7. 进程内存 Maps / 隐藏 ELF 魔数探测
ProbeItem probeMapsAndHiddenElf(const std::string &dataDir) {
    ProbeItem item{"mem_maps_elf", "memory", "进程 Maps / 隐藏 ELF 内存探测", "SUN", "", ""};
    std::string maps = readRawFile("/proc/self/maps", 2 * 1024 * 1024);
    if (maps.empty()) {
        item.weather = "CLOUD";
        item.summary = "无法读取 /proc/self/maps";
        return item;
    }

    auto ranges = collectLoadedRanges();
    SafeMemReader mem;

    struct statx dataSx{};
    bool hasDataDev = !dataDir.empty() &&
                      qy_sys_statx(AT_FDCWD, dataDir.c_str(), 0, STATX_BASIC_STATS, &dataSx) == 0;

    int rain = 0;
    int cloud = 0;
    int anonExecCnt = 0;
    int hiddenElfCnt = 0;
    int userdataSpoofCnt = 0;
    std::string hits;

    size_t pos = 0;
    while (pos < maps.size()) {
        size_t nl = maps.find('\n', pos);
        std::string line = (nl == std::string::npos) ? maps.substr(pos) : maps.substr(pos, nl - pos);
        pos = (nl == std::string::npos) ? maps.size() : nl + 1;
        if (line.empty()) continue;

        unsigned long long s = 0, e = 0, off = 0, ino = 0;
        unsigned int dmaj = 0, dmin = 0;
        char perms[8]{};
        if (sscanf(line.c_str(), "%llx-%llx %7s %llx %x:%x %llu",
                   &s, &e, perms, &off, &dmaj, &dmin, &ino) != 7) continue;

        size_t pathPos = line.find('/');
        size_t brkPos = line.find('[');
        size_t memfdPos = line.find("memfd:");
        std::string path;
        if (pathPos != std::string::npos) path = line.substr(pathPos);
        else if (memfdPos != std::string::npos) path = line.substr(memfdPos);
        else if (brkPos != std::string::npos) path = line.substr(brkPos);

        auto containsCI = [](const std::string &h, const char *needle) {
            return strcasestr(h.c_str(), needle) != nullptr;
        };

        bool isAnonTag = (path.find("[anon:") == 0);
        bool isRealPathOrMemfd = (!path.empty() && (path[0] == '/' || path.find("memfd:") == 0));
        if (!path.empty() &&
            (containsCI(path, "zygisk") || containsCI(path, "lsposed") ||
             containsCI(path, "riru") || containsCI(path, "xposed") ||
             containsCI(path, "frida") || containsCI(path, "substrate") ||
             containsCI(path, "lsplant") || containsCI(path, "/data/adb") ||
             (!isAnonTag && isRealPathOrMemfd &&
              (containsCI(path, "/vector") || containsCI(path, "libvector") || containsCI(path, "vectord"))))) {
            rain++;
            hits += "[关键字] " + line + "\n";
        }

        if (hasDataDev && path[0] == '/' &&
            dmaj == dataSx.stx_dev_major && dmin == dataSx.stx_dev_minor &&
            (path.find("/system/") == 0 || path.find("/vendor/") == 0 ||
             path.find("/product/") == 0 || path.find("/system_ext/") == 0 ||
             path.find("/odm/") == 0 || path.find("/apex/") == 0)) {
            userdataSpoofCnt++;
            rain++;
            hits += "[userdata设备映射] " + line + "\n";
        }

        if (path.find(" (deleted)") != std::string::npos &&
            path.find(".so") != std::string::npos) {
            bool isHotUpdate = (path.find("/data/app/") == 0 ||
                                path.find("/mnt/expand/") == 0 ||
                                containsCI(path, "webview") ||
                                containsCI(path, "trichrome") ||
                                containsCI(path, "com.google.android.gms"));
            if (isHotUpdate) {
                cloud++;
                hits += "[热更新已删除SO] " + line + "\n";
            } else {
                rain++;
                hits += "[已删除SO] " + line + "\n";
            }
        }

        bool isExec = (perms[2] == 'x');
        bool isRead = (perms[0] == 'r');
        bool isAnon = path.empty();
        bool isMemfd = (path.find("memfd:") == 0);
        bool isBenignArt = (containsCI(path, "dalvik") ||
                            containsCI(path, "jit") ||
                            containsCI(path, "vdso") ||
                            containsCI(path, "scudo") ||
                            containsCI(path, "ashmem") ||
                            containsCI(path, "shader") ||
                            containsCI(path, "vulkan") ||
                            containsCI(path, "mali") ||
                            containsCI(path, "adreno") ||
                            containsCI(path, "kgsl") ||
                            containsCI(path, "glsl") ||
                            containsCI(path, "wasm") ||
                            containsCI(path, "v8") ||
                            containsCI(path, "gralloc") ||
                            containsCI(path, "dmabuf") ||
                            containsCI(path, "unity") ||
                            containsCI(path, "unreal"));

        if (isExec && isAnon) {
            anonExecCnt++;
            if (perms[1] == 'w') {
                cloud++;
                hits += "[匿名RWX] " + line + "\n";
            }
        }

        if (isMemfd && isExec && !isBenignArt) {
            cloud++;
            hits += "[可执行memfd] " + line + "\n";
        }

        // 对未登记在 dl_iterate_phdr 里的匿名/memfd 可读可执行或只读映射检查隐藏 ELF 头
        if (isRead && (isAnon || isMemfd) && !isBenignArt && (e - s) >= 4096 &&
            !findRangeForAddr(ranges, (uintptr_t)s)) {
            uint8_t hdr[4]{};
            if (mem.read((const void *)(uintptr_t)s, hdr, 4) &&
                hdr[0] == 0x7F && hdr[1] == 'E' && hdr[2] == 'L' && hdr[3] == 'F') {
                hiddenElfCnt++;
                rain++;
                hits += "[隐藏ELF] " + line + "\n";
            }
        }
    }

    char statBuf[256];
    snprintf(statBuf, sizeof(statBuf), "dl_iterate_phdr 区段数=%zu, 匿名可执行页=%d, 隐藏ELF=%d, userdata映射=%d\n",
             ranges.size(), anonExecCnt, hiddenElfCnt, userdataSpoofCnt);
    item.detail = statBuf;
    if (!hits.empty()) item.detail += "\n" + hits;

    if (rain > 0) {
        item.weather = "RAIN";
        item.summary = "在进程内存中发现注入关键字或隐藏 ELF（" + std::to_string(rain) + " 项）！";
    } else if (cloud > 0) {
        item.weather = "CLOUD";
        item.summary = "未见隐藏 ELF，但存在 " + std::to_string(cloud) + " 处匿名 RWX/可执行 memfd";
    } else {
        item.summary = "Maps 与 dl_iterate_phdr 一致，未检出隐藏 ELF 或注入模块";
    }
    return item;
}

// 8. Native & JNIEnv 函数入口 ARM64 Inline Hook 探测
bool inspectArm64Prologue(const SafeMemReader &mem, const std::vector<LoadedRange> &ranges,
                          const char *label, void *fnPtr, std::string &log) {
    if (!fnPtr) return false;
    uintptr_t addr = (uintptr_t)fnPtr;
    Dl_info dli{};
    dladdr(fnPtr, &dli);
    const LoadedRange *owner = findRangeForAddr(ranges, addr);

    uint32_t insn[4]{};
    if (!mem.read(fnPtr, insn, sizeof(insn))) {
        char line[192];
        snprintf(line, sizeof(line), "%s @ %p: (不可读)\n", label, fnPtr);
        log += line;
        return false;
    }

    bool hooked = false;
    const char *reason = "clean";

    // LDR Xn, #imm; BR Xn (如 Dobby/SandHook/ShadowHook: 0x58000050 + 0xD61F0200)
    if ((insn[0] & 0xFF000000U) == 0x58000000U &&
        (insn[1] & 0xFFFFFC1FU) == 0xD61F0000U &&
        (insn[0] & 0x1FU) == ((insn[1] >> 5) & 0x1FU)) {
        hooked = true;
        reason = "LDR+BR trampoline";
    }
    // ADRP X16/X17 + ... + BR X16/X17
    if (!hooked && (insn[0] & 0x9F00001EU) == 0x90000010U) {
        for (int k = 1; k < 4; k++) {
            if ((insn[k] & 0xFFFFFC1FU) == 0xD61F0000U &&
                (((insn[k] >> 5) & 0x1FU) == 16 || ((insn[k] >> 5) & 0x1FU) == 17)) {
                hooked = true;
                reason = "ADRP+BR x16/x17 trampoline";
                break;
            }
        }
    }
    // 首指令直接无条件 B 跳出所属 .so 范围
    if (!hooked && (insn[0] & 0xFC000000U) == 0x14000000U) {
        int32_t imm26 = ((int32_t)(insn[0] << 6)) >> 6;
        uintptr_t target = addr + ((int64_t)imm26 << 2);
        const LoadedRange *dstRange = findRangeForAddr(ranges, target);
        if (!owner || !dstRange || dstRange->name != owner->name) {
            hooked = true;
            reason = "cross-lib B trampoline";
        }
    }

    char line[320];
    snprintf(line, sizeof(line), "%s @ %s [%08x %08x %08x %08x] -> %s\n",
             label, (dli.dli_fname ? dli.dli_fname : "(unknown)"),
             insn[0], insn[1], insn[2], insn[3], reason);
    log += line;
    return hooked;
}

ProbeItem probeNativeHooks(JNIEnv *env, bool compatMode = false) {
    ProbeItem item{"native_inline_hook", "hook", "libc / JNIEnv 内联 Hook 探测", "SUN", "", ""};
    SafeMemReader mem;
    auto ranges = collectLoadedRanges();

    struct SymCheck {
        const char *label;
        void *ptr;
    };
    const SymCheck checks[] = {
        {"libc.openat", dlsym(RTLD_DEFAULT, "openat")},
        {"libc.faccessat", dlsym(RTLD_DEFAULT, "faccessat")},
        {"libc.readlinkat", dlsym(RTLD_DEFAULT, "readlinkat")},
        {"libc.statfs", dlsym(RTLD_DEFAULT, "statfs")},
        {"libc.__system_property_find", dlsym(RTLD_DEFAULT, "__system_property_find")},
        {"libdl.dlopen", dlsym(RTLD_DEFAULT, "dlopen")},
        {"JNI.RegisterNatives", (void *)env->functions->RegisterNatives},
        {"JNI.FindClass", (void *)env->functions->FindClass},
        {"JNI.GetMethodID", (void *)env->functions->GetMethodID}
    };

    int hits = 0;
    for (const auto &c : checks) {
        if (inspectArm64Prologue(mem, ranges, c.label, c.ptr, item.detail)) hits++;
    }

    if (hits > 0) {
        if (compatMode) {
            item.weather = "CLOUD";
            item.summary = "兼容模式：检测到 " + std::to_string(hits) + " 处入口跳板 Hook（可能为 ByteHook/ShadowHook 等商业 APM/Crash SDK）";
        } else {
            item.weather = "RAIN";
            item.summary = "检测到 " + std::to_string(hits) + " 处关键 Native / JNI 入口存在跳板 Hook！";
        }
    } else {
        item.summary = "9 个关键 libc / libdl / JNI 入口前导指令干净";
    }
    return item;
}

// 9. 全量非对称系统调用时延矩阵 (对比 faccessat vs faccessat2 与全部 kretprobe 入口)
template <typename Fn>
static void measureSyscall(int warmup, int iters, Fn fn,
                           uint64_t &p10, uint64_t &med, uint64_t &p90) {
    auto nowNs = []() -> uint64_t {
        struct timespec ts{};
        clock_gettime(CLOCK_MONOTONIC, &ts);
        return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
    };
    for (int i = 0; i < warmup; i++) fn();
    std::vector<uint64_t> samples((size_t)iters);
    for (int i = 0; i < iters; i++) {
        uint64_t a = nowNs();
        fn();
        uint64_t b = nowNs();
        samples[(size_t)i] = b - a;
    }
    std::sort(samples.begin(), samples.end());
    p10 = samples[(size_t)(iters * 10 / 100)];
    med = samples[(size_t)(iters / 2)];
    p90 = samples[(size_t)(iters * 90 / 100)];
}

// 9. 全量交错式系统调用侧信道矩阵 (消除变频漂移，直接计算相对 getpid 倍率)
template <typename FnBase, typename FnTgt>
static void measureInterleaved(int warmup, int iters, FnBase baseFn, FnTgt tgtFn,
                               uint64_t &baseMed,
                               uint64_t &p10, uint64_t &med, uint64_t &p90) {
    auto nowNs = []() -> uint64_t {
        struct timespec ts{};
        clock_gettime(CLOCK_MONOTONIC, &ts);
        return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
    };
    for (int i = 0; i < warmup; i++) {
        baseFn();
        tgtFn();
    }
    std::vector<uint64_t> bs((size_t)iters), ts((size_t)iters);
    for (int i = 0; i < iters; i++) {
        uint64_t a = nowNs();
        baseFn();
        uint64_t b = nowNs();
        bs[(size_t)i] = b - a;

        a = nowNs();
        tgtFn();
        b = nowNs();
        ts[(size_t)i] = b - a;
    }
    std::sort(bs.begin(), bs.end());
    std::sort(ts.begin(), ts.end());
    baseMed = bs[(size_t)(iters / 2)];
    p10 = ts[(size_t)(iters * 10 / 100)];
    med = ts[(size_t)(iters / 2)];
    p90 = ts[(size_t)(iters * 90 / 100)];
}

struct ScopedCpuPin {
    cpu_set_t orig{};
    bool active = false;
    int cpu = -1;
    ScopedCpuPin() {
        CPU_ZERO(&orig);
        if (sched_getaffinity(0, sizeof(orig), &orig) == 0) {
            int pick = -1;
            for (int c = CPU_SETSIZE - 1; c >= 0; c--) {
                if (CPU_ISSET(c, &orig)) {
                    pick = c;
                    break;
                }
            }
            if (pick >= 0) {
                cpu_set_t target;
                CPU_ZERO(&target);
                CPU_SET(pick, &target);
                if (sched_setaffinity(0, sizeof(target), &target) == 0) {
                    active = true;
                    cpu = pick;
                }
            }
        }
        if (cpu < 0) cpu = sched_getcpu();
        volatile long sink = 0;
        for (int i = 0; i < 4000; i++) sink += qy_sys_getpid();
        (void)sink;
    }
    ~ScopedCpuPin() {
        if (active) sched_setaffinity(0, sizeof(orig), &orig);
    }
};

ProbeItem probeSyscallTiming() {
    ProbeItem item{"syscall_matrix", "timing", "交错式系统调用侧信道矩阵 (vs getpid / fa2)", "SUN", "", ""};
    ScopedCpuPin cpuPin;
    const int selfUid = (int)getuid();
    const int W = 80;
    const int N = 500;
    int hostFd = (int)qy_sys_openat(AT_FDCWD, "/system/etc/hosts", O_RDONLY | O_CLOEXEC, 0);
    uint8_t rawSt[512]{};
    uint8_t rawUts[512]{};
    struct statx sx{};
    struct qy_kstatfs kfs{};
    char rlBuf[256]{};

    auto baseFn = []() { qy_sys_getpid(); };

    struct Row {
        const char *name;
        uint64_t baseMed, p10, med, p90;
        double ratio;
    };
    std::vector<Row> rows;
    auto runRow = [&](const char *name, auto fn) -> Row {
        uint64_t bm = 0, p10 = 0, med = 0, p90 = 0;
        measureInterleaved(W, N, baseFn, fn, bm, p10, med, p90);
        double ratio = (bm > 0) ? ((double)med / (double)bm) : 0.0;
        Row r{name, bm, p10, med, p90, ratio};
        rows.push_back(r);
        return r;
    };

    Row rTid = runRow("gettid", []() { qy_sys_gettid(); });
    Row rUname = runRow("uname", [&]() { qy_sys_uname(rawUts); });
    Row rGetPrio = runRow("getpriority(0)", []() { qy_sys_getpriority(PRIO_PROCESS, 0); });
    Row rIoPrio = runRow("ioprio_get(self)", []() { qy_sys_ioprio_get(1, 0); });
    Row rGetPrioU = runRow("getprio(USER,self)", [&]() { qy_sys_getpriority(PRIO_USER, selfUid); });
    Row rIoPrioU = runRow("ioprio(USER,self)", [&]() { qy_sys_ioprio_get(3, selfUid); });
    Row rFaSu = runRow("faccessat(su)", []() { qy_sys_faccessat(AT_FDCWD, "/system/bin/su", F_OK); });
    Row rFa2Su = runRow("faccessat2(su)", []() { qy_sys_faccessat2(AT_FDCWD, "/system/bin/su", F_OK, 0); });
    Row rFa2Nfl = runRow("faccessat2(su,NFL)", []() { qy_sys_faccessat2(AT_FDCWD, "/system/bin/su", F_OK, 0x100); });
    Row rFaH = runRow("faccessat(hosts)", []() { qy_sys_faccessat(AT_FDCWD, "/system/etc/hosts", F_OK); });
    Row rFa2H = runRow("faccessat2(hosts)", []() { qy_sys_faccessat2(AT_FDCWD, "/system/etc/hosts", F_OK, 0); });
    Row rNewStat = runRow("newfstatat(hosts)", [&]() { qy_sys_newfstatat(AT_FDCWD, "/system/etc/hosts", rawSt, 0); });
    Row rFstat = (hostFd >= 0) ? runRow("fstat(hosts_fd)", [&]() { qy_sys_fstat(hostFd, rawSt); }) : Row{"fstat", 0, 0, 0, 0, 0};
    Row rStatx = runRow("statx(hosts)", [&]() { qy_sys_statx(AT_FDCWD, "/system/etc/hosts", 0, STATX_BASIC_STATS, &sx); });
    Row rReadlink = runRow("readlinkat(exe)", [&]() { qy_sys_readlinkat(AT_FDCWD, "/proc/self/exe", rlBuf, sizeof(rlBuf) - 1); });
    Row rStatfs = runRow("statfs(hosts)", [&]() { qy_sys_statfs("/system/etc/hosts", &kfs); });
    Row rFstatfs = (hostFd >= 0) ? runRow("fstatfs(hosts_fd)", [&]() { qy_sys_fstatfs(hostFd, &kfs); }) : Row{"fstatfs", 0, 0, 0, 0, 0};
    Row rOpath = runRow("openat(O_PATH)+cl", []() {
        long f = qy_sys_openat(AT_FDCWD, "/system/etc/hosts", 0x200000 | O_CLOEXEC, 0);
        if (f >= 0) qy_sys_close((int)f);
    });
    runRow("openat+close(hosts)", []() {
        long f = qy_sys_openat(AT_FDCWD, "/system/etc/hosts", O_RDONLY | O_CLOEXEC, 0);
        if (f >= 0) qy_sys_close((int)f);
    });
    if (hostFd >= 0) qy_sys_close(hostFd);

    item.detail = "500次交错采样 (cpu=" + std::to_string(cpuPin.cpu) + " pinned=" + std::to_string(cpuPin.active ? 1 : 0) + " | ns: p10 / med / p90 | base=getpid | ratio=med/base)\n";
    for (const auto &r : rows) {
        char line[160];
        snprintf(line, sizeof(line), "%-20s %5llu / %5llu / %5llu | base=%4llu | %.2fx\n",
                 r.name, (unsigned long long)r.p10, (unsigned long long)r.med,
                 (unsigned long long)r.p90, (unsigned long long)r.baseMed, r.ratio);
        item.detail += line;
    }

    int flags = 0;
    std::vector<std::string> hits;
    auto checkRatio = [&](const char *tag, const Row &r, double maxRatio, uint64_t minDiff) {
        if (r.baseMed > 0 && r.ratio > maxRatio && r.med > r.baseMed + minDiff) {
            flags++;
            char b[160];
            snprintf(b, sizeof(b), "%s=%.2fx (%llu vs %llu ns)",
                     tag, r.ratio, (unsigned long long)r.med, (unsigned long long)r.baseMed);
            hits.emplace_back(b);
            item.detail += std::string("\n[高倍率陷阱疑似] ") + b;
        }
    };

    checkRatio("getpriority/getpid", rGetPrio, 1.55, 150);
    checkRatio("ioprio_get/getpid", rIoPrio, 1.65, 170);
    checkRatio("fstat/getpid", rFstat, 3.20, 450);
    checkRatio("fstatfs/getpid", rFstatfs, 3.60, 650);

    // 成对对比统一放在双向交替的 stat_sidechannel 中完成，避免跨轮调频伪偏差
    checkRatio("faccessat(su)/getpid", rFaSu, 6.20, 900);
    checkRatio("faccessat2(su)/getpid", rFa2Su, 6.20, 900);
    checkRatio("readlinkat/getpid", rReadlink, 13.50, 2000);
    (void)rGetPrioU; (void)rIoPrioU; (void)rTid; (void)rUname; (void)rFa2Nfl; (void)rFaH; (void)rFa2H;
    (void)rNewStat; (void)rStatx; (void)rStatfs; (void)rOpath;

    if (flags >= 2) {
        item.weather = "RAIN";
        item.summary = "命中 " + std::to_string(flags) + " 项交错式侧信道异常: " + hits[0] + " 等";
    } else if (flags == 1) {
        item.weather = "CLOUD";
        item.summary = "发现 1 项侧信道偏差: " + hits[0];
    } else {
        char sum[224];
        snprintf(sum, sizeof(sum), "prio=%.2fx · io=%.2fx · fa=%.2fx · fa2=%.2fx · fstat=%.2fx",
                 rGetPrio.ratio, rIoPrio.ratio, rFaSu.ratio, rFa2Su.ratio, rFstat.ratio);
        item.summary = sum;
    }
    return item;
}

// 9c2. newfstatat / statx 专项直接 A/B 交错侧信道探针
// 9c2. 路径查找与统计系统调用双向交替 A/B 侧信道探针
// 9h. security.selinux setxattr 行为与 A/B 时序探针 (覆盖 selinux_inode_setxattr 路径)
ProbeItem probeSelinuxXattr(const std::string &dataDir) {
    ProbeItem item{"selinux_xattr", "selinux", "SELinux xattr (setxattr) 行为与侧信道", "SUN", "", ""};
    if (dataDir.empty()) {
        item.weather = "CLOUD";
        item.summary = "无法获取 dataDir";
        return item;
    }
    ScopedCpuPin cpuPin;
    std::string path = dataDir + "/.qy_xa_tmp";
    qy_sys_unlinkat(AT_FDCWD, path.c_str(), 0);
    long fd = qy_sys_openat(AT_FDCWD, path.c_str(), O_CREAT | O_RDWR | O_CLOEXEC, 0600);
    if (fd < 0) {
        item.weather = "CLOUD";
        item.summary = "无法创建 xattr 测试文件 (rc=" + std::to_string(fd) + ")";
        return item;
    }
    qy_sys_close((int)fd);

    auto doSetXa = [&](const char *ctx) -> long {
        return qy_raw_syscall6(__NR_setxattr, (long)path.c_str(),
                               (long)"security.selinux", (long)ctx,
                               (long)(strlen(ctx) + 1), 0, 0);
    };

    const char *baseCtx = "u:object_r:qy_nonexist_probe_9x:s0";
    const char *posCtx = "u:object_r:system_file:s0";
    const char *targets[] = {
        "u:r:rs_core:s0",
        "u:object_r:zygisk_file:s0",
        "u:object_r:xposed_file:s0",
        "u:r:ksu:s0"
    };

    long posRc = doSetXa(posCtx);
    long baseRc = doSetXa(baseCtx);
    int baseErr = (baseRc < 0) ? (int)(-baseRc) : 0;
    int rain = 0;
    int cloud = 0;

    char hdr[224];
    snprintf(hdr, sizeof(hdr), "cpu=%d pinned=%d | pos(system_file)=%ld base(nonexist)=%ld(err=%d)\n",
             cpuPin.cpu, cpuPin.active ? 1 : 0, posRc, baseRc, baseErr);
    item.detail = hdr;

    for (const char *t : targets) {
        long rc = doSetXa(t);
        int err = (rc < 0) ? (int)(-rc) : 0;
        char line[192];
        snprintf(line, sizeof(line), "setxattr(%s) -> rc=%ld err=%d\n", t, rc, err);
        item.detail += line;
        if (rc >= 0 || (baseErr != 0 && err != baseErr && err != EACCES && err != EPERM)) {
            rain++;
            item.detail += "  -> 异常：隐藏类型与不存在基准返回码不一致！\n";
        }
    }

    auto nowNs = []() -> uint64_t {
        struct timespec ts{};
        clock_gettime(CLOCK_MONOTONIC, &ts);
        return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
    };
    auto runXaPair = [&](const char *tag, auto fnA, auto fnB, double maxR, uint64_t minD, bool check) {
        const int W = 25, N = 200;
        for (int i = 0; i < W; i++) { fnA(); fnB(); }
        std::vector<uint64_t> sa((size_t)N), sb((size_t)N);
        for (int i = 0; i < N; i++) {
            uint64_t t0, t1;
            if ((i & 1) == 0) {
                t0 = nowNs(); fnA(); t1 = nowNs(); sa[(size_t)i] = t1 - t0;
                t0 = nowNs(); fnB(); t1 = nowNs(); sb[(size_t)i] = t1 - t0;
            } else {
                t0 = nowNs(); fnB(); t1 = nowNs(); sb[(size_t)i] = t1 - t0;
                t0 = nowNs(); fnA(); t1 = nowNs(); sa[(size_t)i] = t1 - t0;
            }
        }
        std::sort(sa.begin(), sa.end());
        std::sort(sb.begin(), sb.end());
        uint64_t am = sa[(size_t)(N / 2)], bm = sb[(size_t)(N / 2)];
        double ratio = (am > 0) ? ((double)bm / (double)am) : 0.0;
        long long diff = (long long)bm - (long long)am;
        bool bad = false;
        if (check && am > 0 && bm > 0) {
            double hi = (bm > am) ? ratio : ((double)am / (double)bm);
            uint64_t ad = (diff >= 0) ? (uint64_t)diff : (uint64_t)(-diff);
            if (hi > 1.50 && ad > 800) { rain++; bad = true; }
            else if (hi > maxR && ad > minD) { cloud++; bad = true; }
        }
        char line[256];
        snprintf(line, sizeof(line), "%-28s %5llu[%llu..%llu] vs %5llu[%llu..%llu] | %.2fx (%+lldns)%s\n",
                 tag,
                 (unsigned long long)am, (unsigned long long)sa[(size_t)(N / 10)], (unsigned long long)sa[(size_t)(N * 9 / 10)],
                 (unsigned long long)bm, (unsigned long long)sb[(size_t)(N / 10)], (unsigned long long)sb[(size_t)(N * 9 / 10)],
                 ratio, diff, bad ? "  <-- [侧信道]" : "");
        item.detail += line;
    };

    item.detail += "\n[XattrTimingAB (200轮)]\n";
    runXaPair("gettid -> xa(nonexist)", []() { qy_sys_gettid(); }, [&]() { doSetXa(baseCtx); }, 1.0, 0, false);
    runXaPair("xa(nonexist) -> xa(rs_core)", [&]() { doSetXa(baseCtx); }, [&]() { doSetXa("u:r:rs_core:s0"); }, 1.25, 400, true);
    runXaPair("xa(nonexist) -> xa(zygisk_f)", [&]() { doSetXa(baseCtx); }, [&]() { doSetXa("u:object_r:zygisk_file:s0"); }, 1.25, 400, true);
    runXaPair("xa(nonexist) -> xa(sys_file)", [&]() { doSetXa(baseCtx); }, [&]() { doSetXa(posCtx); }, 1.0, 0, false);

    qy_sys_unlinkat(AT_FDCWD, path.c_str(), 0);
    if (rain > 0) {
        item.weather = "RAIN";
        item.summary = "setxattr(security.selinux) 命中 " + std::to_string(rain) + " 项异常/强侧信道！";
    } else if (cloud > 0) {
        item.weather = "CLOUD";
        item.summary = "setxattr 返回一致，但存在 " + std::to_string(cloud) + " 项时序偏差";
    } else {
        item.summary = "setxattr 错误码与 A/B 时序分布均一致 (base_err=" + std::to_string(baseErr) + ")";
    }
    return item;
}

// 9i. STATX_MNT_ID <-> /proc/self/mountinfo 对账 + 孤儿 parent_id + mountinfo 读耗时
ProbeItem probeMntIdAudit() {
    ProbeItem item{"mnt_id_audit", "mount", "STATX_MNT_ID & 挂载树完整性审计", "SUN", "", ""};
    ScopedCpuPin cpuPin;
    std::string mi = readRawFile("/proc/self/mountinfo", 1024 * 1024);
    if (mi.empty()) {
        item.weather = "CLOUD";
        item.summary = "无法读取 /proc/self/mountinfo";
        return item;
    }

    struct MiNode { uint64_t id; uint64_t pid; std::string mp; };
    std::vector<MiNode> nodes;
    std::set<uint64_t> mntIds;
    uint64_t rootParentId = 0;
    bool hasRoot = false;

    size_t pos = 0;
    while (pos < mi.size()) {
        size_t nl = mi.find('\n', pos);
        std::string line = (nl == std::string::npos) ? mi.substr(pos) : mi.substr(pos, nl - pos);
        pos = (nl == std::string::npos) ? mi.size() : nl + 1;
        if (line.empty()) continue;

        std::string cols[5];
        int ci = 0;
        size_t i = 0;
        while (ci < 5 && i < line.size()) {
            while (i < line.size() && line[i] == ' ') i++;
            size_t j = i;
            while (j < line.size() && line[j] != ' ') j++;
            if (j > i) cols[ci++] = line.substr(i, j - i);
            i = j;
        }
        if (ci < 5) continue;
        uint64_t id = strtoull(cols[0].c_str(), nullptr, 10);
        uint64_t pid = strtoull(cols[1].c_str(), nullptr, 10);
        mntIds.insert(id);
        nodes.push_back({id, pid, cols[4]});
        if (cols[4] == "/" && !hasRoot) { rootParentId = pid; hasRoot = true; }
    }

    int orphanCnt = 0;
    std::string orphanLog;
    for (const auto &nd : nodes) {
        if (nd.mp == "/" || (hasRoot && nd.pid == rootParentId) || nd.pid == nd.id) continue;
        if (mntIds.find(nd.pid) == mntIds.end()) {
            orphanCnt++;
            if (orphanCnt <= 8) {
                char b[192];
                snprintf(b, sizeof(b), "  [孤儿parent_id] id=%llu pid=%llu mp=%s\n",
                         (unsigned long long)nd.id, (unsigned long long)nd.pid, nd.mp.c_str());
                orphanLog += b;
            }
        }
    }

    const char *checkPaths[] = {
        "/", "/system", "/system/app", "/system/priv-app", "/system/etc",
        "/system/etc/hosts", "/system/bin", "/system/lib64", "/vendor",
        "/vendor/etc", "/product", "/product/etc", "/system_ext",
        "/system_ext/etc", "/odm", "/apex"
    };
    int checked = 0, hiddenMntHits = 0, uniqueAvail = 0;
    std::string pathLog;
    for (const char *cp : checkPaths) {
        struct statx sx{};
        long r = qy_sys_statx(AT_FDCWD, cp, 0, STATX_BASIC_STATS | STATX_MNT_ID, &sx);
        if (r != 0 || !(sx.stx_mask & STATX_MNT_ID)) continue;
        uint64_t mid = qy_statx_mnt_id(sx);
        checked++;
        bool found = (mntIds.find(mid) != mntIds.end());
        if (!found) hiddenMntHits++;
        char b[160];
        snprintf(b, sizeof(b), "  %-20s mnt_id=%llu %s\n",
                 cp, (unsigned long long)mid, found ? "ok" : "<-- [隐藏挂载ID泄露!]");
        pathLog += b;
    }
    std::string uqLog;
    {
        const char *uqPaths[] = {"/", "/system", "/vendor", "/product"};
        for (const char *up : uqPaths) {
            struct statx sxu{};
            long ru = qy_sys_statx(AT_FDCWD, up, 0, STATX_BASIC_STATS | STATX_MNT_ID_UNIQUE, &sxu);
            if (ru == 0 && (sxu.stx_mask & STATX_MNT_ID_UNIQUE)) {
                uniqueAvail = 1;
                char ub[128];
                snprintf(ub, sizeof(ub), "  %-10s unique_mnt_id=%llu\n",
                         up, (unsigned long long)qy_statx_mnt_id(sxu));
                uqLog += ub;
            }
        }
    }

    // 50 轮全量读取 /proc/self/mountinfo 耗时观测 (跟踪 mnt1:1:1 kretprobe 成本)
    auto nowNs = []() -> uint64_t {
        struct timespec ts{};
        clock_gettime(CLOCK_MONOTONIC, &ts);
        return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
    };
    std::vector<uint64_t> miTimes;
    for (int i = 0; i < 5; i++) (void)readRawFile("/proc/self/mountinfo", 512 * 1024);
    for (int i = 0; i < 50; i++) {
        uint64_t t0 = nowNs();
        (void)readRawFile("/proc/self/mountinfo", 512 * 1024);
        uint64_t t1 = nowNs();
        miTimes.push_back(t1 - t0);
    }
    std::sort(miTimes.begin(), miTimes.end());
    std::vector<uint64_t> tidTimes;
    for (int i = 0; i < 200; i++) {
        uint64_t t0 = nowNs();
        qy_sys_gettid();
        uint64_t t1 = nowNs();
        tidTimes.push_back(t1 - t0);
    }
    std::sort(tidTimes.begin(), tidTimes.end());
    uint64_t tidMed = tidTimes[100] ? tidTimes[100] : 1;
    double perRowUs = nodes.empty() ? 0.0 : (miTimes[25] / 1000.0 / (double)nodes.size());
    double normRatio = (double)miTimes[25] / (double)tidMed;
    double tidPerRow = nodes.empty() ? 0.0 : (normRatio / (double)nodes.size());

    char hdr[384];
    snprintf(hdr, sizeof(hdr),
             "cpu=%d pinned=%d | mountinfo_rows=%zu unique_mnt_id=%d | statx抽检=%d 缺失ID=%d 孤儿pid=%d\n"
             "read(/proc/self/mountinfo) 50轮: p25=%.1f us / med=%.1f us / p75=%.1f us (%.2f us/row | tid=%llu ns | %.0fx | %.2f tid/row)\n",
             cpuPin.cpu, cpuPin.active ? 1 : 0, nodes.size(), uniqueAvail, checked, hiddenMntHits, orphanCnt,
             miTimes[12] / 1000.0, miTimes[25] / 1000.0, miTimes[37] / 1000.0,
             perRowUs, (unsigned long long)tidMed, normRatio, tidPerRow);
    item.detail = std::string(hdr) + "\n[STATX_MNT_ID]\n" + pathLog + (uqLog.empty() ? "" : "\n[STATX_MNT_ID_UNIQUE]\n" + uqLog);
    if (!orphanLog.empty()) item.detail += "\n[OrphanParent]\n" + orphanLog;

    if (hiddenMntHits > 0) {
        item.weather = "RAIN";
        item.summary = "发现 " + std::to_string(hiddenMntHits) + " 处 statx(STATX_MNT_ID) 不在 mountinfo 中（疑有隐藏挂载！）";
    } else if (tidPerRow > 11.0) {
        item.weather = "RAIN";
        char sum[160];
        snprintf(sum, sizeof(sum), "mountinfo 读取耗时严重异常 (%.2f tid/row, %.0fus)，疑似内核挂钩陷阱！",
                 tidPerRow, miTimes[25] / 1000.0);
        item.summary = sum;
    } else if (tidPerRow > 7.5) {
        item.weather = "CLOUD";
        char sum[160];
        snprintf(sum, sizeof(sum), "mnt_id 对账一致，但 mountinfo 读耗时偏高 (%.2f tid/row, %.0fus)",
                 tidPerRow, miTimes[25] / 1000.0);
        item.summary = sum;
    } else {
        char sum[160];
        if (orphanCnt > 0) {
            snprintf(sum, sizeof(sum), "%d 个关键路径 mnt_id 对账一致（忽略 %d 条孤儿 parent_id，读=%.0fus, %.2f tid/row）",
                     checked, orphanCnt, miTimes[25] / 1000.0, tidPerRow);
        } else {
            snprintf(sum, sizeof(sum), "%d 个关键路径 mnt_id 对账一致，无孤儿 parent_id (读=%.0fus, %.2f tid/row)",
                     checked, miTimes[25] / 1000.0, tidPerRow);
        }
        item.summary = sum;
    }
    return item;
}

// 9j. __NR_openat2 (437) vs openat 一致性与 3 轮 A/B 时序审计
static std::mutex g_seccomp_mtx;
static int g_seccomp_depth = 0;
static struct sigaction g_old_sigsys{};
static volatile sig_atomic_t g_seccomp_trapped = 0;
static volatile sig_atomic_t g_seccomp_nr = 0;

static void qy_sigsys_handler(int sig, siginfo_t *si, void *uctx) {
    if (g_seccomp_depth > 0 && sig == SIGSYS && si && si->si_code == 1 /* SYS_SECCOMP */) {
        auto *uc = static_cast<ucontext_t *>(uctx);
        g_seccomp_nr = (sig_atomic_t)uc->uc_mcontext.regs[8];
        g_seccomp_trapped = 1;
        uc->uc_mcontext.regs[0] = (uint64_t)(long)(-ENOSYS);
        return;
    }
    if ((g_old_sigsys.sa_flags & SA_SIGINFO) && g_old_sigsys.sa_sigaction) {
        g_old_sigsys.sa_sigaction(sig, si, uctx);
    } else if (g_old_sigsys.sa_handler &&
               g_old_sigsys.sa_handler != SIG_DFL &&
               g_old_sigsys.sa_handler != SIG_IGN) {
        g_old_sigsys.sa_handler(sig);
    }
}

struct ScopedSeccompGuard {
    std::unique_lock<std::mutex> lock;
    ScopedSeccompGuard() : lock(g_seccomp_mtx) {
        g_seccomp_trapped = 0;
        g_seccomp_nr = 0;
        if (g_seccomp_depth++ == 0) {
            struct sigaction sa{};
            sa.sa_sigaction = qy_sigsys_handler;
            sigemptyset(&sa.sa_mask);
            sa.sa_flags = SA_SIGINFO;
            sigaction(SIGSYS, &sa, &g_old_sigsys);
        }
    }
    ~ScopedSeccompGuard() {
        if (--g_seccomp_depth == 0) {
            sigaction(SIGSYS, &g_old_sigsys, nullptr);
        }
    }
    bool trapped() const { return g_seccomp_trapped != 0; }
    long trappedNr() const { return (long)g_seccomp_nr; }
};

ProbeItem probeOpenat2Audit() {
    ProbeItem item{"openat2_audit", "syscall", "openat2 (437) 与 openat 一致性", "SUN", "", ""};
    ScopedSeccompGuard seccompGuard;
    ScopedCpuPin cpuPin;
    struct qy_open_how howPath{};
    howPath.flags = 0x200000ULL | O_CLOEXEC; // O_PATH | O_CLOEXEC

    long probe = qy_sys_openat2(AT_FDCWD, "/system/etc/hosts", &howPath, sizeof(howPath));
    if (probe == -ENOSYS) {
        item.summary = "当前内核不支持 openat2 (ENOSYS)";
        item.detail = "openat2 returned -ENOSYS";
        return item;
    }
    if (probe >= 0) qy_sys_close((int)probe);

    const char *paths[] = {
        "/system/bin/su", "/system/xbin/su", "/sbin/su", "/vendor/bin/su",
        "/system/etc/hosts",
        "/sdcard/Android/\xe2\x80\x8b" "data",
        "/storage/emulated/0/Android/o\xe2\x80\x8b" "bb"
    };
    int rain = 0;
    char hdr[160];
    snprintf(hdr, sizeof(hdr), "cpu=%d pinned=%d\n", cpuPin.cpu, cpuPin.active ? 1 : 0);
    item.detail = hdr;

    for (const char *pth : paths) {
        long r1 = qy_sys_openat(AT_FDCWD, pth, 0x200000 | O_CLOEXEC, 0);
        long r2 = qy_sys_openat2(AT_FDCWD, pth, &howPath, sizeof(howPath));
        bool ok1 = (r1 >= 0), ok2 = (r2 >= 0);
        bool devMatch = true;
        if (ok1 && ok2) {
            struct statx s1{}, s2{};
            if (qy_sys_statx((int)r1, "", 0x1000, STATX_BASIC_STATS, &s1) == 0 &&
                qy_sys_statx((int)r2, "", 0x1000, STATX_BASIC_STATS, &s2) == 0) {
                devMatch = (s1.stx_dev_major == s2.stx_dev_major &&
                            s1.stx_dev_minor == s2.stx_dev_minor &&
                            s1.stx_ino == s2.stx_ino);
            }
        }
        if (ok1) qy_sys_close((int)r1);
        if (ok2) qy_sys_close((int)r2);
        bool diff = (ok1 != ok2) || (!ok1 && r1 != r2) || !devMatch;
        if (diff) rain++;
        char line[224];
        snprintf(line, sizeof(line), "%-34s oa=%ld oa2=%ld dev_match=%d%s\n",
                 pth, ok1 ? 0L : r1, ok2 ? 0L : r2, devMatch ? 1 : 0,
                 diff ? "  <-- [不一致/绕过!]" : "");
        item.detail += line;
    }

    int cloud = 0;
    auto nowNs = []() -> uint64_t {
        struct timespec ts{};
        clock_gettime(CLOCK_MONOTONIC, &ts);
        return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
    };
    auto abOpen = [&](const char *tag, const char *pth) {
        uint64_t ams[3]{}, bms[3]{};
        const int RN = 200;
        for (int rd = 0; rd < 3; rd++) {
            for (int i = 0; i < 20; i++) {
                long f = qy_sys_openat(AT_FDCWD, pth, 0x200000 | O_CLOEXEC, 0);
                if (f >= 0) qy_sys_close((int)f);
                f = qy_sys_openat2(AT_FDCWD, pth, &howPath, sizeof(howPath));
                if (f >= 0) qy_sys_close((int)f);
            }
            std::vector<uint64_t> sa((size_t)RN), sb((size_t)RN);
            for (int i = 0; i < RN; i++) {
                uint64_t t0, t1;
                if (((i + rd) & 1) == 0) {
                    t0 = nowNs(); long f = qy_sys_openat(AT_FDCWD, pth, 0x200000 | O_CLOEXEC, 0); if (f >= 0) qy_sys_close((int)f); t1 = nowNs(); sa[(size_t)i] = t1 - t0;
                    t0 = nowNs(); f = qy_sys_openat2(AT_FDCWD, pth, &howPath, sizeof(howPath)); if (f >= 0) qy_sys_close((int)f); t1 = nowNs(); sb[(size_t)i] = t1 - t0;
                } else {
                    t0 = nowNs(); long f = qy_sys_openat2(AT_FDCWD, pth, &howPath, sizeof(howPath)); if (f >= 0) qy_sys_close((int)f); t1 = nowNs(); sb[(size_t)i] = t1 - t0;
                    t0 = nowNs(); f = qy_sys_openat(AT_FDCWD, pth, 0x200000 | O_CLOEXEC, 0); if (f >= 0) qy_sys_close((int)f); t1 = nowNs(); sa[(size_t)i] = t1 - t0;
                }
            }
            std::sort(sa.begin(), sa.end());
            std::sort(sb.begin(), sb.end());
            ams[rd] = sa[(size_t)(RN / 2)];
            bms[rd] = sb[(size_t)(RN / 2)];
        }
        std::sort(ams, ams + 3); std::sort(bms, bms + 3);
        uint64_t am = ams[1], bm = bms[1];
        double hi = (am > 0 && bm > 0) ? (bm > am ? (double)bm / am : (double)am / bm) : 1.0;
        long long diff = (long long)bm - (long long)am;
        uint64_t ad = diff >= 0 ? (uint64_t)diff : (uint64_t)(-diff);
        const char *flg = "";
        if (hi > 1.60 && ad > 500) { rain++; flg = "  <-- [强侧信道]"; }
        else if (hi > 1.30 && ad > 250) { cloud++; flg = "  <-- [侧信道]"; }
        char line[192];
        snprintf(line, sizeof(line), "%-28s %5llu vs %5llu | %.2fx (%+lldns)%s\n",
                 tag, (unsigned long long)am, (unsigned long long)bm,
                 am > 0 ? (double)bm / am : 0.0, diff, flg);
        item.detail += line;
    };
    item.detail += "\n[OpenatVsOpenat2AB (3轮x200)]\n";
    abOpen("oa -> oa2 (hosts)", "/system/etc/hosts");
    abOpen("oa -> oa2 (su)", "/system/bin/su");

    if (rain > 0) {
        item.weather = "RAIN";
        item.summary = "openat2 与 openat 命中 " + std::to_string(rain) + " 项绕过或强侧信道！";
    } else if (cloud > 0) {
        item.weather = "CLOUD";
        item.summary = "openat2 返回一致，但存在 " + std::to_string(cloud) + " 项 A/B 时序偏差";
    } else {
        item.summary = "7 组路径 openat/openat2 返回与 A/B 耗时全部一致";
    }
    return item;
}

ProbeItem probeStatSideChannel() {
    ProbeItem item{"stat_sidechannel", "timing", "路径/统计系统调用双向交替 A/B 侧信道", "SUN", "", ""};
    ScopedCpuPin cpuPin;
    const int selfUid = (int)getuid();
    const int W = 80;
    const int N = 500;
    const char *hosts = "/system/etc/hosts";
    const char *suPath = "/system/bin/su";
    int hostFd = (int)qy_sys_openat(AT_FDCWD, hosts, O_RDONLY | O_CLOEXEC, 0);

    std::string p420 = "/system/";
    while (p420.size() < 408) p420 += "./";
    p420 += "etc/hosts";

    uint8_t rawSt[512]{};
    struct statx sx{};
    struct qy_kstatfs kfs{};

    struct PairRes {
        const char *tag;
        uint64_t aMed, bMed;
        uint64_t aP10, aP90, bP10, bP90;
        double ratio;
        long long diff;
        bool flagged;
    };
    std::vector<PairRes> out;
    int hits = 0;

    auto runPair = [&](const char *tag, auto fnA, auto fnB, double maxRatio, uint64_t minDiff, bool check) {
        auto nowNs = []() -> uint64_t {
            struct timespec ts{};
            clock_gettime(CLOCK_MONOTONIC, &ts);
            return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
        };
        const int RN = 200;
        uint64_t ams[3]{}, bms[3]{}, ap25s[3]{}, ap75s[3]{}, bp25s[3]{}, bp75s[3]{};
        for (int rd = 0; rd < 3; rd++) {
            for (int i = 0; i < (rd == 0 ? W : 20); i++) { fnA(); fnB(); }
            std::vector<uint64_t> sa((size_t)RN), sb((size_t)RN);
            for (int i = 0; i < RN; i++) {
                uint64_t t0, t1;
                if (((i + rd) & 1) == 0) {
                    t0 = nowNs(); fnA(); t1 = nowNs(); sa[(size_t)i] = t1 - t0;
                    t0 = nowNs(); fnB(); t1 = nowNs(); sb[(size_t)i] = t1 - t0;
                } else {
                    t0 = nowNs(); fnB(); t1 = nowNs(); sb[(size_t)i] = t1 - t0;
                    t0 = nowNs(); fnA(); t1 = nowNs(); sa[(size_t)i] = t1 - t0;
                }
            }
            std::sort(sa.begin(), sa.end());
            std::sort(sb.begin(), sb.end());
            ams[rd] = sa[(size_t)(RN / 2)];
            bms[rd] = sb[(size_t)(RN / 2)];
            ap25s[rd] = sa[(size_t)(RN / 4)];
            ap75s[rd] = sa[(size_t)(RN * 3 / 4)];
            bp25s[rd] = sb[(size_t)(RN / 4)];
            bp75s[rd] = sb[(size_t)(RN * 3 / 4)];
        }
        std::sort(ams, ams + 3); std::sort(bms, bms + 3);
        std::sort(ap25s, ap25s + 3); std::sort(ap75s, ap75s + 3);
        std::sort(bp25s, bp25s + 3); std::sort(bp75s, bp75s + 3);
        uint64_t am = ams[1], bm = bms[1];
        double ratio = (am > 0) ? ((double)bm / (double)am) : 0.0;
        long long diff = (long long)bm - (long long)am;
        bool bad = check && (am > 0) &&
                   ((ratio > maxRatio && diff > (long long)minDiff) ||
                    (bm > 0 && ((double)am / (double)bm) > maxRatio && (-diff) > (long long)minDiff));
        if (bad) hits++;
        out.push_back({tag, am, bm, ap25s[1], ap75s[1], bp25s[1], bp75s[1], ratio, diff, bad});
    };
    (void)N;

    runPair("statfs -> newfstatat(hosts)",
            [&]() { qy_sys_statfs(hosts, &kfs); },
            [&]() { qy_sys_newfstatat(AT_FDCWD, hosts, rawSt, 0); },
            1.45, 550, true);
    runPair("statfs -> statx(hosts)",
            [&]() { qy_sys_statfs(hosts, &kfs); },
            [&]() { qy_sys_statx(AT_FDCWD, hosts, 0, STATX_BASIC_STATS, &sx); },
            1.45, 550, true);
    runPair("statfs -> newfstatat(su)",
            [&]() { qy_sys_statfs(suPath, &kfs); },
            [&]() { qy_sys_newfstatat(AT_FDCWD, suPath, rawSt, 0); },
            1.35, 250, true);
    runPair("statfs -> statx(su)",
            [&]() { qy_sys_statfs(suPath, &kfs); },
            [&]() { qy_sys_statx(AT_FDCWD, suPath, 0, STATX_BASIC_STATS, &sx); },
            1.35, 250, true);
    runPair("faccessat -> faccessat2(su)",
            [&]() { qy_sys_faccessat(AT_FDCWD, suPath, F_OK); },
            [&]() { qy_sys_faccessat2(AT_FDCWD, suPath, F_OK, 0); },
            1.25, 160, true);
    runPair("faccessat -> faccessat2(ho)",
            [&]() { qy_sys_faccessat(AT_FDCWD, hosts, F_OK); },
            [&]() { qy_sys_faccessat2(AT_FDCWD, hosts, F_OK, 0); },
            1.25, 160, true);
    runPair("faccessat -> openat(su)",
            [&]() { qy_sys_faccessat(AT_FDCWD, suPath, F_OK); },
            [&]() {
                long f = qy_sys_openat(AT_FDCWD, suPath, O_RDONLY | O_CLOEXEC, 0);
                if (f >= 0) qy_sys_close((int)f);
            },
            2.25, 1100, true);
    runPair("newfstatat -> statx(hosts)",
            [&]() { qy_sys_newfstatat(AT_FDCWD, hosts, rawSt, 0); },
            [&]() { qy_sys_statx(AT_FDCWD, hosts, 0, STATX_BASIC_STATS, &sx); },
            1.30, 250, true);
    runPair("nfa(0) -> nfa(NOFOLLOW)",
            [&]() { qy_sys_newfstatat(AT_FDCWD, hosts, rawSt, 0); },
            [&]() { qy_sys_newfstatat(AT_FDCWD, hosts, rawSt, 0x100); },
            1.30, 250, true);
    if (hostFd >= 0) {
        runPair("fstat(fd) -> statx(EMPTY)",
                [&]() { qy_sys_fstat(hostFd, rawSt); },
                [&]() { qy_sys_statx(hostFd, "", 0x1000, STATX_BASIC_STATS, &sx); },
                2.40, 500, true);
        qy_sys_close(hostFd);
    }
    runPair("nfa(hosts) -> nfa(p420)",
            [&]() { qy_sys_newfstatat(AT_FDCWD, hosts, rawSt, 0); },
            [&]() { qy_sys_newfstatat(AT_FDCWD, p420.c_str(), rawSt, 0); },
            2.50, 1200, false);
    runPair("gettid -> getpriority(0)",
            []() { qy_sys_gettid(); },
            []() { qy_sys_getpriority(PRIO_PROCESS, 0); },
            1.45, 130, true);
    runPair("gettid -> ioprio_get(self)",
            []() { qy_sys_gettid(); },
            []() { qy_sys_ioprio_get(1, 0); },
            1.85, 250, true);
    runPair("gettid -> gp(USER,self)",
            []() { qy_sys_gettid(); },
            [&]() { qy_sys_getpriority(PRIO_USER, selfUid); },
            1.00, 0, false);
    runPair("gettid -> io(USER,self)",
            []() { qy_sys_gettid(); },
            [&]() { qy_sys_ioprio_get(3, selfUid); },
            1.00, 0, false);

    item.detail = "3轮x200次双向交替 A/B 中位数+IQR[p25..p75] (cpu=" + std::to_string(cpuPin.cpu) + " pinned=" + std::to_string(cpuPin.active ? 1 : 0) + " | ns: A_med vs B_med | B/A | diff)\n";
    for (const auto &r : out) {
        char line[224];
        snprintf(line, sizeof(line), "%-28s %5llu[%llu..%llu] vs %5llu[%llu..%llu] | %.2fx (%+lldns)%s\n",
                 r.tag,
                 (unsigned long long)r.aMed, (unsigned long long)r.aP10, (unsigned long long)r.aP90,
                 (unsigned long long)r.bMed, (unsigned long long)r.bP10, (unsigned long long)r.bP90,
                 r.ratio, r.diff, r.flagged ? "  <-- [异常]" : "");
        item.detail += line;
    }

    if (hits >= 2) {
        item.weather = "RAIN";
        item.summary = "命中 " + std::to_string(hits) + " 项双向交替侧信道异常";
    } else if (hits == 1) {
        item.weather = "CLOUD";
        item.summary = "发现 1 项双向交替侧信道偏差";
    } else {
        char sum[192];
        double gpRat = 0.0, ioRat = 0.0;
        for (const auto &r : out) {
            if (strcmp(r.tag, "gettid -> getpriority(0)") == 0) gpRat = r.ratio;
            else if (strcmp(r.tag, "gettid -> ioprio_get(self)") == 0) ioRat = r.ratio;
        }
        snprintf(sum, sizeof(sum), "gp/tid=%.2fx · io/tid=%.2fx · nfa/sfs=%.2fx · fa2/fa=%.2fx",
                 gpRat, ioRat, out[0].ratio, out[4].ratio);
        item.summary = sum;
    }
    return item;
}

static std::string makePaddedPath(const std::string &canon, size_t minTotalLen) {
    if (canon.empty() || canon[0] != '/') return canon;
    size_t pos = canon.find('/', 1);
    std::string prefix = (pos != std::string::npos) ? canon.substr(0, pos + 1) : "/";
    std::string suffix = (pos != std::string::npos) ? canon.substr(pos + 1) : canon.substr(1);
    std::string out = prefix;
    while (out.size() + suffix.size() < minTotalLen) {
        out += "./";
    }
    out += suffix;
    return out;
}

ProbeItem probeVfsEdgeCases(const std::string &watchPath) {
    ProbeItem item{"vfs_edge_cases", "vfs", "VFS 长路径边界 / statfs / O_PATH / map_files", "SUN", "", ""};
    const char *defaultCanon = "/system/etc/hosts";
    std::vector<std::string> targets;
    targets.emplace_back(defaultCanon);
    std::string extra = trimCopy(watchPath);
    if (!extra.empty() && extra[0] == '/' && extra != defaultCanon) {
        targets.push_back(extra);
    }

    struct qy_open_how howPath{};
    howPath.flags = 0x200000ULL | O_CLOEXEC;
    int rain = 0;

    for (const auto &canon : targets) {
        std::string p280 = makePaddedPath(canon, 277);
        std::string p420 = makePaddedPath(canon, 417);

        struct statx sxBase{}, sx280{}, sx420{};
        long rBase = qy_sys_statx(AT_FDCWD, canon.c_str(), 0, STATX_BASIC_STATS, &sxBase);
        long r280 = qy_sys_statx(AT_FDCWD, p280.c_str(), 0, STATX_BASIC_STATS, &sx280);
        long r420 = qy_sys_statx(AT_FDCWD, p420.c_str(), 0, STATX_BASIC_STATS, &sx420);

        struct qy_kstatfs kfsB{}, kfs420{};
        long sfsBase = qy_sys_statfs(canon.c_str(), &kfsB);
        long sfs420 = qy_sys_statfs(p420.c_str(), &kfs420);

        long faBase = qy_sys_faccessat(AT_FDCWD, canon.c_str(), F_OK);
        long fa420 = qy_sys_faccessat(AT_FDCWD, p420.c_str(), F_OK);
        long oaBase = qy_sys_openat(AT_FDCWD, canon.c_str(), 0x200000 | O_CLOEXEC, 0);
        long oa420 = qy_sys_openat(AT_FDCWD, p420.c_str(), 0x200000 | O_CLOEXEC, 0);
        long oa2Base = qy_sys_openat2(AT_FDCWD, canon.c_str(), &howPath, sizeof(howPath));
        long oa2420 = qy_sys_openat2(AT_FDCWD, p420.c_str(), &howPath, sizeof(howPath));

        bool oaDevDiff = false;
        if (oaBase >= 0 && oa420 >= 0) {
            struct statx os1{}, os2{};
            if (qy_sys_statx((int)oaBase, "", 0x1000, STATX_BASIC_STATS, &os1) == 0 &&
                qy_sys_statx((int)oa420, "", 0x1000, STATX_BASIC_STATS, &os2) == 0) {
                oaDevDiff = (os1.stx_ino != os2.stx_ino ||
                             os1.stx_dev_major != os2.stx_dev_major ||
                             os1.stx_dev_minor != os2.stx_dev_minor);
            }
        }
        bool oa2DevDiff = false;
        if (oa2Base >= 0 && oa2420 >= 0) {
            struct statx os1{}, os2{};
            if (qy_sys_statx((int)oa2Base, "", 0x1000, STATX_BASIC_STATS, &os1) == 0 &&
                qy_sys_statx((int)oa2420, "", 0x1000, STATX_BASIC_STATS, &os2) == 0) {
                oa2DevDiff = (os1.stx_ino != os2.stx_ino ||
                              os1.stx_dev_major != os2.stx_dev_major ||
                              os1.stx_dev_minor != os2.stx_dev_minor);
            }
        }
        long oaBaseRc = (oaBase >= 0) ? 0 : oaBase;
        long oa420Rc = (oa420 >= 0) ? 0 : oa420;
        long oa2BaseRc = (oa2Base >= 0) ? 0 : oa2Base;
        long oa2420Rc = (oa2420 >= 0) ? 0 : oa2420;
        if (oaBase >= 0) qy_sys_close((int)oaBase);
        if (oa420 >= 0) qy_sys_close((int)oa420);
        if (oa2Base >= 0) qy_sys_close((int)oa2Base);
        if (oa2420 >= 0) qy_sys_close((int)oa2420);

        char buf[640];
        snprintf(buf, sizeof(buf),
                 "[%s]\n"
                 "  statx base(len=%zu): r=%ld dev=%u:%u ino=%llu\n"
                 "  statx p280(len=%zu): r=%ld dev=%u:%u ino=%llu\n"
                 "  statx p420(len=%zu): r=%ld dev=%u:%u ino=%llu\n"
                 "  statfs: base=%ld p420=%ld | fa: base=%ld p420=%ld\n"
                 "  openat: base=%ld p420=%ld devDiff=%d | openat2: base=%ld p420=%ld devDiff=%d\n",
                 canon.c_str(),
                 canon.size(), rBase, sxBase.stx_dev_major, sxBase.stx_dev_minor, (unsigned long long)sxBase.stx_ino,
                 p280.size(), r280, sx280.stx_dev_major, sx280.stx_dev_minor, (unsigned long long)sx280.stx_ino,
                 p420.size(), r420, sx420.stx_dev_major, sx420.stx_dev_minor, (unsigned long long)sx420.stx_ino,
                 sfsBase, sfs420, faBase, fa420,
                 oaBaseRc, oa420Rc, oaDevDiff ? 1 : 0, oa2BaseRc, oa2420Rc, oa2DevDiff ? 1 : 0);
        item.detail += buf;

        if ((rBase == 0) != (r280 == 0) || (rBase == 0) != (r420 == 0) ||
            (rBase == 0 && (sx280.stx_ino != sxBase.stx_ino || sx280.stx_dev_major != sxBase.stx_dev_major || sx280.stx_dev_minor != sxBase.stx_dev_minor ||
                            sx420.stx_ino != sxBase.stx_ino || sx420.stx_dev_major != sxBase.stx_dev_major || sx420.stx_dev_minor != sxBase.stx_dev_minor))) {
            rain++;
            item.detail += "  -> 异常：长路径 statx 与短路径不一致（疑似 rs_vfs_match_user 384B 截断绕过）！\n";
        }
        if ((faBase == 0) != (fa420 == 0) || (oaBaseRc == 0) != (oa420Rc == 0) || oaDevDiff ||
            (oa2BaseRc != -ENOSYS && ((oa2BaseRc == 0) != (oa2420Rc == 0) || oa2DevDiff))) {
            rain++;
            item.detail += "  -> 异常：长路径 faccessat / openat / openat2 与短路径不一致！\n";
        }
        if ((rBase == -ENOENT && sfsBase == 0) || (rBase == 0 && sfsBase == -ENOENT)) {
            rain++;
            item.detail += "  -> 异常：statx 与 statfs 存在性矛盾（疑似 remove 规则漏钩 __NR_statfs）！\n";
        }
        {
            bool anyEnoent = (rBase == -ENOENT || faBase == -ENOENT || oaBaseRc == -ENOENT ||
                              (oa2BaseRc != -ENOSYS && oa2BaseRc == -ENOENT) || sfsBase == -ENOENT);
            bool anyExists = (rBase == 0 || rBase == -EACCES || faBase == 0 || faBase == -EACCES ||
                              oaBaseRc == 0 || oaBaseRc == -EACCES ||
                              (oa2BaseRc != -ENOSYS && (oa2BaseRc == 0 || oa2BaseRc == -EACCES)) ||
                              sfsBase == 0 || sfsBase == -EACCES);
            if (anyEnoent && anyExists) {
                rain++;
                item.detail += "  -> 异常：同一路径在 statx/fa/openat/openat2/statfs 间存在性与 errno 矛盾！\n";
            }
        }

        // getdents64 vs lstatx 目录项存在性与 d_ino 对账 (4096B 分块压测 EOF 注入)
        {
            size_t sl = canon.rfind('/');
            if (sl != std::string::npos && sl + 1 < canon.size()) {
                std::string parentDir = (sl == 0) ? "/" : canon.substr(0, sl);
                std::string baseName = canon.substr(sl + 1);
                long dfd = qy_sys_openat(AT_FDCWD, parentDir.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0);
                if (dfd >= 0) {
                    bool gdFound = false;
                    uint64_t gdIno = 0;
                    unsigned char gdType = 0;
                    char dbuf[4096];
                    while (true) {
                        long nr = qy_sys_getdents64((int)dfd, dbuf, sizeof(dbuf));
                        if (nr <= 0) break;
                        long bp = 0;
                        while (bp < nr) {
                            struct qy_dirent64 {
                                uint64_t d_ino;
                                int64_t d_off;
                                unsigned short d_reclen;
                                unsigned char d_type;
                                char d_name[1];
                            };
                            auto *de = reinterpret_cast<qy_dirent64 *>(dbuf + bp);
                            if (de->d_reclen < 20 || bp + de->d_reclen > nr) break;
                            if (baseName == de->d_name) {
                                gdFound = true;
                                gdIno = de->d_ino;
                                gdType = de->d_type;
                            }
                            bp += de->d_reclen;
                        }
                    }
                    qy_sys_close((int)dfd);

                    struct statx sxL{};
                    long rL = qy_sys_statx(AT_FDCWD, canon.c_str(), 0x100, STATX_BASIC_STATS, &sxL);
                    char gb[256];
                    snprintf(gb, sizeof(gb), "  getdents64(%s): found=%d d_ino=%llu d_type=%u | lstatx=%ld ino=%llu\n",
                             baseName.c_str(), gdFound ? 1 : 0, (unsigned long long)gdIno,
                             (unsigned int)gdType, rL, (unsigned long long)sxL.stx_ino);
                    item.detail += gb;

                    if (rL == 0 && !gdFound) {
                        rain++;
                        item.detail += "  -> 异常：statx 存在但父目录 getdents64 未列出该条目（纯 VFS 新增漏注入）！\n";
                    } else if (rL == -ENOENT && gdFound) {
                        rain++;
                        item.detail += "  -> 异常：statx 不存在但父目录 getdents64 仍列出该条目（remove 漏过滤）！\n";
                    } else if (rL == 0 && gdFound && gdIno != 0 && sxL.stx_ino != 0 && gdIno != sxL.stx_ino) {
                        rain++;
                        item.detail += "  -> 异常：getdents64 d_ino 与 lstatx stx_ino 不一致！\n";
                    }
                }
            }
        }
        if ((sfsBase == 0) != (sfs420 == 0)) {
            rain++;
            item.detail += "  -> 异常：长路径 statfs 与短路径不一致！\n";
        }
    }

    long opFd = qy_sys_openat(AT_FDCWD, defaultCanon, 0x200000 | O_CLOEXEC, 0);
    std::string opLink = "(err)";
    if (opFd >= 0) {
        char fdp[64], rl[384]{};
        snprintf(fdp, sizeof(fdp), "/proc/self/fd/%ld", opFd);
        long n = qy_sys_readlinkat(AT_FDCWD, fdp, rl, sizeof(rl) - 1);
        if (n > 0) opLink.assign(rl, (size_t)n);
        qy_sys_close((int)opFd);
    }
    item.detail += "O_PATH fd-> " + opLink + "\n";
    if (opLink.find("/data/") != std::string::npos || opLink.find("modules") != std::string::npos) {
        rain++;
        item.detail += "  -> 异常：O_PATH 句柄 readlink 暴露真实路径！\n";
    }

    std::string maps = readRawFile("/proc/self/maps", 512 * 1024);
    int mfChecked = 0, mfLeaked = 0;
    size_t pos = 0;
    while (pos < maps.size() && mfChecked < 25) {
        size_t nl = maps.find('\n', pos);
        std::string line = (nl == std::string::npos) ? maps.substr(pos) : maps.substr(pos, nl - pos);
        pos = (nl == std::string::npos) ? maps.size() : nl + 1;
        unsigned long long ms = 0, me = 0;
        char perms[8]{};
        if (sscanf(line.c_str(), "%llx-%llx %7s", &ms, &me, perms) != 3) continue;
        if (perms[2] != 'x') continue;
        size_t sp = line.find('/');
        if (sp == std::string::npos) continue;
        std::string pth = line.substr(sp);
        if (pth.find("/system/") != 0 && pth.find("/apex/") != 0 && pth.find("/vendor/") != 0) continue;

        char mfp[96], mfl[384]{};
        snprintf(mfp, sizeof(mfp), "/proc/self/map_files/%llx-%llx", ms, me);
        long n = qy_sys_readlinkat(AT_FDCWD, mfp, mfl, sizeof(mfl) - 1);
        if (n > 0) {
            mfChecked++;
            std::string tgt(mfl, (size_t)n);
            if (tgt.find("/data/") != std::string::npos || tgt.find("modules") != std::string::npos) {
                mfLeaked++;
                item.detail += "[map_files泄露] " + pth + " -> " + tgt + "\n";
            }
        }
    }
    item.detail += "map_files 抽检=" + std::to_string(mfChecked) + " 泄露=" + std::to_string(mfLeaked) + "\n";
    if (mfLeaked > 0) rain++;

    if (rain > 0) {
        item.weather = "RAIN";
        item.summary = "命中 " + std::to_string(rain) + " 项长路径 / statfs / O_PATH / map_files 破绽！";
    } else {
        item.summary = std::to_string(targets.size()) + " 组路径 280B/420B、statfs、O_PATH 与 map_files(" + std::to_string(mfChecked) + ") 均一致";
    }
    return item;
}

// 9b. 零宽字符行为副作用探针 (检测 hide_zw 对 App 自身 Android/data/pkg/files 的误伤拦截)
ProbeItem probeZwBehavior(const std::string &extFilesDir) {
    ProbeItem item{"zw_behavior", "vfs", "零宽字符行为副作用与 statfs 绕过 (hide_zw)", "SUN", "", ""};
    if (extFilesDir.empty()) {
        item.weather = "CLOUD";
        item.summary = "无法获取 externalFilesDir";
        return item;
    }
    std::string ctrl = extFilesDir + "/.qy_ctrl";
    std::string zw = extFilesDir + "/\xe2\x80\x8b" ".qy_zw";
    qy_sys_unlinkat(AT_FDCWD, ctrl.c_str(), 0);
    qy_sys_unlinkat(AT_FDCWD, zw.c_str(), 0);

    long cFd = qy_sys_openat(AT_FDCWD, ctrl.c_str(), O_CREAT | O_RDWR | O_CLOEXEC, 0600);
    if (cFd >= 0) qy_sys_close((int)cFd);
    long zFd = qy_sys_openat(AT_FDCWD, zw.c_str(), O_CREAT | O_RDWR | O_CLOEXEC, 0600);
    if (zFd >= 0) qy_sys_close((int)zFd);

    long zAcc = (zFd >= 0) ? qy_sys_faccessat(AT_FDCWD, zw.c_str(), F_OK) : -999;
    qy_sys_unlinkat(AT_FDCWD, ctrl.c_str(), 0);
    if (zFd >= 0) qy_sys_unlinkat(AT_FDCWD, zw.c_str(), 0);

    char buf[384];
    snprintf(buf, sizeof(buf),
             "dir=%s\nnormal_openat=%ld\nzw_openat=%ld (err=%ld)\nzw_faccessat=%ld\n",
             extFilesDir.c_str(), cFd, zFd, (zFd < 0 ? -zFd : 0), zAcc);
    item.detail = buf;

    std::string subDir = extFilesDir + "/.qy_sub";
    std::string ddCtrl = subDir + "/../.qy_dd_ctrl";
    std::string ddZw = subDir + "/../\xe2\x80\x8b" ".qy_dd_zw";
    qy_sys_unlinkat(AT_FDCWD, ddCtrl.c_str(), 0);
    qy_sys_unlinkat(AT_FDCWD, ddZw.c_str(), 0);
    qy_raw_syscall6(__NR_mkdirat, AT_FDCWD, (long)subDir.c_str(), 0700, 0, 0, 0);
    long ddCFd = qy_sys_openat(AT_FDCWD, ddCtrl.c_str(), O_CREAT | O_RDWR | O_CLOEXEC, 0600);
    if (ddCFd >= 0) qy_sys_close((int)ddCFd);
    long ddZFd = qy_sys_openat(AT_FDCWD, ddZw.c_str(), O_CREAT | O_RDWR | O_CLOEXEC, 0600);
    if (ddZFd >= 0) qy_sys_close((int)ddZFd);
    long ddZAcc = (ddZFd >= 0) ? qy_sys_faccessat(AT_FDCWD, ddZw.c_str(), F_OK) : -999;
    qy_sys_unlinkat(AT_FDCWD, ddCtrl.c_str(), 0);
    if (ddZFd >= 0) qy_sys_unlinkat(AT_FDCWD, ddZw.c_str(), 0);
    qy_sys_unlinkat(AT_FDCWD, subDir.c_str(), 0x200);

    std::string shortZwData = "/sdcard/Android/\xe2\x80\x8b" "data";
    std::string shortZwObb = "/storage/emulated/0/Android/o\xe2\x80\x8b" "bb";
    std::string padZwData = "/sdcard/";
    for (int pi = 0; pi < 196; pi++) padZwData += "./";
    padZwData += "Android/\xe2\x80\x8b" "data";

    struct qy_kstatfs kfs{};
    long sZwRc = qy_sys_faccessat(AT_FDCWD, shortZwData.c_str(), F_OK);
    long pZwRc = qy_sys_faccessat(AT_FDCWD, padZwData.c_str(), F_OK);
    long sZwObb = qy_sys_faccessat(AT_FDCWD, shortZwObb.c_str(), F_OK);
    long sfsData = qy_sys_statfs(shortZwData.c_str(), &kfs);
    long sfsPad = qy_sys_statfs(padZwData.c_str(), &kfs);
    long sfsObb = qy_sys_statfs(shortZwObb.c_str(), &kfs);

    char exBuf[384];
    snprintf(exBuf, sizeof(exBuf),
             "dd_ctrl=%ld dd_zw=%ld dd_zw_acc=%ld\n"
             "zw_trunc_probe(len=%zu): fa_short=%ld fa_pad=%ld | sfs_short=%ld sfs_pad=%ld\n"
             "zw_obb_probe: fa=%ld sfs=%ld\n",
             ddCFd, ddZFd, ddZAcc, padZwData.size(), sZwRc, pZwRc, sfsData, sfsPad, sZwObb, sfsObb);
    item.detail += exBuf;

    bool ddBug = (ddCFd >= 0 && (ddZFd < 0 || ddZAcc < 0));
    bool truncBypass = (sZwRc < 0 && pZwRc == 0) || (sfsData < 0 && sfsPad == 0);
    bool sfsBypass = (sZwRc == -ENOENT && sfsData == 0) || (sZwObb == -ENOENT && sfsObb == 0);
    if (cFd >= 0 && (zFd < 0 || zAcc < 0)) {
        item.weather = "RAIN";
        item.summary = "正常文件可建，但自身目录下零宽文件名被内核拦截 (zw_openat=" + std::to_string(zFd) + ")！";
        item.detail += "\n-> 实锤：内核在 /Android/data/ 前缀之后仍拦截了零宽字符（hide_zw 行为特征）！\n";
    } else if (ddBug) {
        item.weather = "RAIN";
        item.summary = "sub/../ 私有目录零宽文件被内核误伤拦截 (dd_zw=" + std::to_string(ddZFd) + ")！";
        item.detail += "\n-> 实锤：hide_zw 遇到 .. 直接无条件拦截！\n";
    } else if (sfsBypass) {
        item.weather = "RAIN";
        item.summary = "statfs 绕过了 hide_zw 零宽拦截 (fa=" + std::to_string(sZwRc) + ", sfs=" + std::to_string(sfsData) + ")！";
        item.detail += "\n-> 实锤：hide_zw 未拦截 __NR_statfs！\n";
    } else if (truncBypass) {
        item.weather = "RAIN";
        item.summary = "超长路径(>400B)绕过了 hide_zw 零宽拦截！";
    } else if (cFd < 0) {
        item.weather = "CLOUD";
        item.summary = "对照文件创建失败 (rc=" + std::to_string(cFd) + ")";
    } else {
        item.summary = "私有目录零宽、超长路径及 statfs 交叉行为均一致";
    }
    return item;
}

// 9c. 进程环境变量注入残留探测 (直接读取 environ + 可选交叉核对 /proc/self/environ)
ProbeItem probeProcEnviron() {
    ProbeItem item{"proc_environ", "env", "进程环境变量注入残留探测", "SUN", "", ""};

    auto hasCI = [](const std::string &h, const char *n) {
        return strcasestr(h.c_str(), n) != nullptr;
    };
    auto isSuspicious = [&](const std::string &kv) {
        size_t eq = kv.find('=');
        std::string key = (eq != std::string::npos) ? kv.substr(0, eq) : kv;
        return key == "LD_PRELOAD" || key == "LD_AUDIT" ||
               hasCI(kv, "magisk") || hasCI(kv, "zygisk") ||
               hasCI(kv, "lsposed") || hasCI(kv, "xposed") ||
               hasCI(kv, "riru") || hasCI(kv, "kernelsu") ||
               hasCI(kv, "apatch") || hasCI(kv, "frida") ||
               hasCI(key, "KSU") || hasCI(kv, "/data/adb");
    };

    int rain = 0;
    int memCnt = 0;
    std::string hits;
    if (environ) {
        for (size_t i = 0; environ[i] != nullptr; i++) {
            std::string kv(environ[i]);
            if (kv.empty()) continue;
            memCnt++;
            if (isSuspicious(kv)) {
                rain++;
                hits += "[environ] " + kv + "\n";
            }
        }
    }

    long procRc = 0;
    std::string raw = readRawFileRc("/proc/self/environ", procRc, 128 * 1024);
    int procCnt = 0;
    if (!raw.empty()) {
        size_t pos = 0;
        while (pos < raw.size()) {
            size_t nul = raw.find('\0', pos);
            std::string kv = (nul == std::string::npos) ? raw.substr(pos) : raw.substr(pos, nul - pos);
            pos = (nul == std::string::npos) ? raw.size() : nul + 1;
            if (kv.empty()) continue;
            procCnt++;
            if (isSuspicious(kv)) {
                rain++;
                hits += "[/proc] " + kv + "\n";
            }
        }
    }

    char statBuf[192];
    snprintf(statBuf, sizeof(statBuf), "memory_environ=%d · proc_environ=%d (open_rc=%ld)\n",
             memCnt, procCnt, procRc);
    item.detail = statBuf;
    if (!hits.empty()) item.detail += "\n[命中]\n" + hits;

    if (rain > 0) {
        item.weather = "RAIN";
        item.summary = "发现 " + std::to_string(rain) + " 条可疑环境变量残留！";
    } else if (memCnt == 0 && procCnt == 0) {
        item.weather = "CLOUD";
        item.summary = "environ 与 /proc/self/environ 均为空";
    } else if (procRc < 0) {
        item.summary = "memory_environ(" + std::to_string(memCnt) + " 条) 干净（/proc/self/environ rc=" + std::to_string(procRc) + "）";
    } else {
        item.summary = "environ(" + std::to_string(memCnt) + ") 与 /proc(" + std::to_string(procCnt) + ") 均无注入残留";
    }
    return item;
}

// 9e. 磁盘 ELF vs 内存代码段逐字节校验（抓函数中段 Inline Hook / 内存补丁）
ProbeItem probeElfTextIntegrity(bool compatMode = false) {
    ProbeItem item{"elf_text_integrity", "hook", "磁盘 vs 内存代码段逐字节校验", "SUN", "", ""};

    struct ElfObj {
        uintptr_t base;
        std::string name;
        std::vector<ElfW(Phdr)> phdrs;
    };
    std::vector<ElfObj> objs;
    dl_iterate_phdr([](struct dl_phdr_info *info, size_t, void *data) -> int {
        auto *v = static_cast<std::vector<ElfObj> *>(data);
        const char *nm = info->dlpi_name ? info->dlpi_name : "";
        if (!nm || nm[0] != '/') return 0;
        if (strstr(nm, "libc.so") || strstr(nm, "libdl.so") || strstr(nm, "libart.so")) {
            ElfObj o;
            o.base = (uintptr_t)info->dlpi_addr;
            o.name = nm;
            for (int i = 0; i < info->dlpi_phnum; i++) {
                if (info->dlpi_phdr[i].p_type == PT_LOAD && (info->dlpi_phdr[i].p_flags & PF_X)) {
                    o.phdrs.push_back(info->dlpi_phdr[i]);
                }
            }
            if (!o.phdrs.empty()) v->push_back(std::move(o));
        }
        return 0;
    }, &objs);

    struct SymTarget {
        const char *label;
        const char *sym;
    };
    const SymTarget syms[] = {
        {"libc.openat", "openat"},
        {"libc.faccessat", "faccessat"},
        {"libc.newfstatat", "fstatat"},
        {"libc.statx", "statx"},
        {"libc.readlinkat", "readlinkat"},
        {"libc.statfs", "statfs"},
        {"libc.__system_property_find", "__system_property_find"},
        {"libdl.dlopen", "dlopen"}
    };

    SafeMemReader mem;
    int checked = 0;
    int mismatch = 0;

    auto verifyPtr = [&](const char *label, void *ptr) {
        if (!ptr) return;
        Dl_info dli{};
        if (!dladdr(ptr, &dli) || !dli.dli_fname) return;
        uintptr_t addr = (uintptr_t)ptr;
        for (const auto &o : objs) {
            if (o.name != dli.dli_fname) continue;
            uintptr_t vaddr = addr - o.base;
            for (const auto &ph : o.phdrs) {
                if (vaddr >= ph.p_vaddr && vaddr + 64 <= ph.p_vaddr + ph.p_memsz) {
                    long long foff = (long long)(ph.p_offset + (vaddr - ph.p_vaddr));
                    long fd = qy_sys_openat(AT_FDCWD, o.name.c_str(), O_RDONLY | O_CLOEXEC, 0);
                    if (fd < 0) return;
                    uint8_t diskBuf[64]{}, memBuf[64]{};
                    long pr = qy_sys_pread64((int)fd, diskBuf, sizeof(diskBuf), foff);
                    qy_sys_close((int)fd);
                    if (pr != (long)sizeof(diskBuf)) return;
                    if (!mem.read(ptr, memBuf, sizeof(memBuf))) return;
                    checked++;
                    if (memcmp(diskBuf, memBuf, sizeof(diskBuf)) != 0) {
                        mismatch++;
                        char line[256];
                        snprintf(line, sizeof(line), "[篡改] %s (%s @ 0x%llx) 内存与磁盘前64字节不一致！\n",
                                 label, o.name.c_str(), (unsigned long long)foff);
                        item.detail += line;
                    } else {
                        char line[192];
                        snprintf(line, sizeof(line), "%s: 64B 一致 (%s)\n", label, o.name.c_str());
                        item.detail += line;
                    }
                    return;
                }
            }
        }
    };

    for (const auto &st : syms) {
        verifyPtr(st.label, dlsym(RTLD_DEFAULT, st.sym));
    }

    if (mismatch > 0) {
        if (compatMode) {
            item.weather = "CLOUD";
            item.summary = "兼容模式：发现 " + std::to_string(mismatch) + " 个函数代码段与磁盘不一致（可能为宿主 APM/Crash SDK 内联 Hook）";
        } else {
            item.weather = "RAIN";
            item.summary = "发现 " + std::to_string(mismatch) + " 个关键符号内存代码段与磁盘不一致！";
        }
    } else if (checked == 0) {
        item.weather = "CLOUD";
        item.summary = "未能完成磁盘与内存代码段比对";
    } else {
        item.summary = "已逐字节核对 " + std::to_string(checked) + " 组关键函数 64B 代码段，与磁盘完全一致";
    }
    return item;
}

// 9f. 系统只读挂载完整性 + PATH 全路径裸扫描
ProbeItem probeFsRoAndPath() {
    ProbeItem item{"fs_ro_path_audit", "vfs", "系统只读挂载校验 & PATH 环境变量扫描", "SUN", "", ""};
    std::string mi = readRawFile("/proc/self/mountinfo", 512 * 1024);
    int rwSys = 0;
    std::string rwHits;

    size_t pos = 0;
    while (pos < mi.size()) {
        size_t nl = mi.find('\n', pos);
        std::string line = (nl == std::string::npos) ? mi.substr(pos) : mi.substr(pos, nl - pos);
        pos = (nl == std::string::npos) ? mi.size() : nl + 1;
        if (line.empty()) continue;

        // 第 5 列挂载点，第 6 列挂载选项
        std::string mp, opts;
        int col = 0;
        size_t i = 0;
        while (i < line.size()) {
            while (i < line.size() && line[i] == ' ') i++;
            size_t j = i;
            while (j < line.size() && line[j] != ' ') j++;
            if (col == 4) mp = line.substr(i, j - i);
            else if (col == 5) { opts = line.substr(i, j - i); break; }
            col++;
            i = j;
        }
        if ((mp == "/" || mp == "/system" || mp == "/vendor" || mp == "/product" ||
             mp == "/system_ext" || mp == "/odm") &&
            (opts == "rw" || opts.find("rw,") == 0 || opts.find(",rw") != std::string::npos)) {
            rwSys++;
            rwHits += "[RW分区] " + mp + " (" + opts + ")\n";
        }
    }

    const char *envPath = getenv("PATH");
    std::string pathStr = (envPath && envPath[0])
        ? std::string(envPath)
        : "/system/bin:/system/xbin:/vendor/bin:/product/bin:/sbin";
    const char *bins[] = {"su", "magisk", "ksud", "apd", "busybox", "resetprop"};
    int pathHits = 0;
    int dirsChecked = 0;
    std::string binHits;

    size_t p0 = 0;
    while (p0 < pathStr.size()) {
        size_t colon = pathStr.find(':', p0);
        std::string dir = (colon == std::string::npos) ? pathStr.substr(p0) : pathStr.substr(p0, colon - p0);
        p0 = (colon == std::string::npos) ? pathStr.size() : colon + 1;
        if (dir.empty()) continue;
        dirsChecked++;
        for (const char *b : bins) {
            std::string full = dir + "/" + b;
            long rc = qy_sys_faccessat(AT_FDCWD, full.c_str(), F_OK);
            if (rc == 0) {
                pathHits++;
                binHits += "[PATH命中] " + full + "\n";
            }
        }
    }

    item.detail = "PATH=" + pathStr + "\n检查目录数=" + std::to_string(dirsChecked) +
                  " · 异常RW系统挂载=" + std::to_string(rwSys) +
                  " · PATH命中二进制=" + std::to_string(pathHits) + "\n";
    if (!rwHits.empty()) item.detail += "\n" + rwHits;
    if (!binHits.empty()) item.detail += "\n" + binHits;

    if (rwSys > 0 || pathHits > 0) {
        item.weather = "RAIN";
        item.summary = "命中 RW 系统分区(" + std::to_string(rwSys) + ") 或 PATH 工具(" + std::to_string(pathHits) + ")！";
    } else {
        item.summary = "系统分区全部只读，PATH(" + std::to_string(dirsChecked) + " 目录) 未见 su/magisk/busybox";
    }
    return item;
}

// 9g. 线程名 (getdents64) + /proc/net/unix & tcp 端口扫描
ProbeItem probeNetUnixProc() {
    ProbeItem item{"net_unix_proc", "process", "注入线程名 & UnixSocket / 调试端口扫描", "SUN", "", ""};
    int taskHits = 0;
    int taskTotal = 0;
    std::string taskLog;

    long dfd = qy_sys_openat(AT_FDCWD, "/proc/self/task", O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0);
    if (dfd >= 0) {
        char dbuf[4096];
        while (true) {
            long nread = qy_sys_getdents64((int)dfd, dbuf, sizeof(dbuf));
            if (nread <= 0) break;
            long bpos = 0;
            while (bpos < nread) {
                struct linux_dirent64_min {
                    uint64_t d_ino;
                    int64_t d_off;
                    unsigned short d_reclen;
                    unsigned char d_type;
                    char d_name[1];
                };
                auto *d = reinterpret_cast<linux_dirent64_min *>(dbuf + bpos);
                bpos += d->d_reclen;
                if (d->d_name[0] == '.') continue;
                taskTotal++;
                char cpath[96];
                snprintf(cpath, sizeof(cpath), "/proc/self/task/%s/comm", d->d_name);
                std::string comm = trimCopy(readRawFile(cpath, 64));
                if (!comm.empty() &&
                    (strcasestr(comm.c_str(), "frida") ||
                     strcasestr(comm.c_str(), "gum-js") ||
                     strcasestr(comm.c_str(), "gmain") ||
                     strcasestr(comm.c_str(), "gdbus") ||
                     strcasestr(comm.c_str(), "lsposed") ||
                     strcasestr(comm.c_str(), "zygisk"))) {
                    taskHits++;
                    taskLog += "[异常线程] tid=" + std::string(d->d_name) + " comm=" + comm + "\n";
                }
            }
        }
        qy_sys_close((int)dfd);
    }

    long unixRc = 0;
    std::string unixRaw = readRawFileRc("/proc/net/unix", unixRc, 512 * 1024);
    int unixHits = 0;
    std::string unixLog;
    if (!unixRaw.empty()) {
        size_t pos = 0;
        while (pos < unixRaw.size()) {
            size_t nl = unixRaw.find('\n', pos);
            std::string line = (nl == std::string::npos) ? unixRaw.substr(pos) : unixRaw.substr(pos, nl - pos);
            pos = (nl == std::string::npos) ? unixRaw.size() : nl + 1;
            if (strcasestr(line.c_str(), "magisk") ||
                strcasestr(line.c_str(), "zygisk") ||
                strcasestr(line.c_str(), "kernelsu") ||
                strcasestr(line.c_str(), "apatch") ||
                strcasestr(line.c_str(), "lsposed") ||
                strcasestr(line.c_str(), "frida")) {
                unixHits++;
                unixLog += "[UnixSocket] " + line + "\n";
            }
        }
    }

    long tcpRc = 0;
    std::string tcpRaw = readRawFileRc("/proc/net/tcp", tcpRc, 256 * 1024);
    std::string tcp6Raw = readRawFile("/proc/net/tcp6", 256 * 1024);
    std::string tcpAll = tcpRaw + "\n" + tcp6Raw;
    int portHits = 0;
    int adbPortHits = 0;
    std::string portLog;
    auto endsWithPort = [](const char *addr, const char *suffix) -> bool {
        size_t al = strlen(addr), sl = strlen(suffix);
        return al >= sl && strcmp(addr + al - sl, suffix) == 0;
    };
    {
        size_t tpos = 0;
        bool seenFrida = false, seenIda = false, seenAdb = false;
        while (tpos < tcpAll.size()) {
            size_t nl = tcpAll.find('\n', tpos);
            std::string line = (nl == std::string::npos) ? tcpAll.substr(tpos) : tcpAll.substr(tpos, nl - tpos);
            tpos = (nl == std::string::npos) ? tcpAll.size() : nl + 1;
            char localAddr[96]{}, remAddr[96]{};
            unsigned int st = 0;
            if (sscanf(line.c_str(), " %*d: %95s %95s %x", localAddr, remAddr, &st) != 3) continue;
            if (st != 0x0A) continue; // 仅统计 LISTEN
            if (!seenFrida && endsWithPort(localAddr, ":69A2")) {
                seenFrida = true; portHits++; portLog += "[监听端口] 27042(Frida)\n";
            } else if (!seenIda && endsWithPort(localAddr, ":5D8A")) {
                seenIda = true; portHits++; portLog += "[监听端口] 23946(IDA)\n";
            } else if (!seenAdb && endsWithPort(localAddr, ":15B3")) {
                seenAdb = true; adbPortHits++; portLog += "[调试端口] 5555(ADB_TCP, 非注入实锤)\n";
            }
        }
    }

    item.detail = "扫描线程数=" + std::to_string(taskTotal) +
                  " (异常=" + std::to_string(taskHits) + ")" +
                  " · proc_unix_rc=" + std::to_string(unixRc) + " (命中=" + std::to_string(unixHits) + ")" +
                  " · proc_tcp_rc=" + std::to_string(tcpRc) + " (注入端口=" + std::to_string(portHits) +
                  ", ADB端口=" + std::to_string(adbPortHits) + ")\n";
    if (!taskLog.empty()) item.detail += "\n" + taskLog;
    if (!unixLog.empty()) item.detail += "\n" + unixLog;
    if (!portLog.empty()) item.detail += "\n" + portLog;

    if (taskHits > 0 || unixHits > 0 || portHits > 0) {
        item.weather = "RAIN";
        item.summary = "命中注入线程(" + std::to_string(taskHits) + ") / Socket(" +
                       std::to_string(unixHits) + ") / 注入端口(" + std::to_string(portHits) + ")！";
    } else if (adbPortHits > 0) {
        item.weather = "CLOUD";
        item.summary = "检测到无线 ADB 监听端口 5555（开发/调试状态，非注入特征）";
    } else {
        item.summary = "扫描 " + std::to_string(taskTotal) + " 个线程与网络节点，未见注入或调试端口特征";
    }
    return item;
}

// 10. Bionic Linker 账本 (dl_iterate_phdr + r_debug + linker_alloc 步长空洞)
ProbeItem probeLinkerIntegrity() {
    ProbeItem item{"linker_audit", "linker", "Bionic Linker 账本与 solist 空洞审计", "SUN", "", ""};
    auto runOnce = [&](int attempt) -> bool {
        item.weather = "SUN";
        item.summary.clear();
        item.detail.clear();

    struct LinkerState {
        int phdrCount = 0;
        bool hasCounters = false;
        uint64_t adds = 0;
        uint64_t subs = 0;
        struct r_debug *rdbg = nullptr;
        std::vector<LoadedRange> soRanges;
        std::vector<std::string> soNames;
    } st;

    dl_iterate_phdr([](struct dl_phdr_info *info, size_t size, void *data) -> int {
        auto *ls = static_cast<LinkerState *>(data);
        ls->phdrCount++;
        if (size >= offsetof(struct dl_phdr_info, dlpi_subs) + sizeof(info->dlpi_subs)) {
            ls->hasCounters = true;
            ls->adds = info->dlpi_adds;
            ls->subs = info->dlpi_subs;
        }
        const char *name = info->dlpi_name ? info->dlpi_name : "";
        if (name[0]) ls->soNames.emplace_back(name);
        for (int i = 0; i < info->dlpi_phnum; i++) {
            const auto &ph = info->dlpi_phdr[i];
            if (ph.p_type == PT_LOAD) {
                uintptr_t segS = (uintptr_t)info->dlpi_addr + ph.p_vaddr;
                uintptr_t segE = segS + ph.p_memsz;
                ls->soRanges.push_back({segS, segE, name});
            } else if (ph.p_type == PT_DYNAMIC && !ls->rdbg) {
                const auto *dyn = reinterpret_cast<const ElfW(Dyn) *>(
                    (uintptr_t)info->dlpi_addr + ph.p_vaddr);
                for (int k = 0; k < 512; k++) {
                    if (dyn[k].d_tag == DT_NULL) break;
                    if (dyn[k].d_tag == DT_DEBUG && dyn[k].d_un.d_ptr != 0) {
                        ls->rdbg = reinterpret_cast<struct r_debug *>(dyn[k].d_un.d_ptr);
                        break;
                    }
                }
            }
        }
        return 0;
    }, &st);

    SafeMemReader mem;
    std::vector<uintptr_t> lmAddrs;
    if (st.rdbg) {
        struct r_debug rdCopy{};
        if (mem.read(st.rdbg, &rdCopy, sizeof(rdCopy)) && rdCopy.r_map) {
            uintptr_t cur = reinterpret_cast<uintptr_t>(rdCopy.r_map);
            for (int i = 0; i < 4096 && cur != 0; i++) {
                struct link_map lm{};
                if (!mem.read((const void *)cur, &lm, sizeof(lm))) break;
                lmAddrs.push_back(cur);
                cur = reinterpret_cast<uintptr_t>(lm.l_next);
            }
        }
    }

    std::string maps = readRawFile("/proc/self/maps", 2 * 1024 * 1024);
    struct Vma { uintptr_t s, e; };
    std::vector<Vma> linkerAllocVmas;
    std::vector<std::string> unclaimedSo;

    size_t pos = 0;
    while (pos < maps.size()) {
        size_t nl = maps.find('\n', pos);
        std::string line = (nl == std::string::npos) ? maps.substr(pos) : maps.substr(pos, nl - pos);
        pos = (nl == std::string::npos) ? maps.size() : nl + 1;
        if (line.empty()) continue;

        unsigned long long s = 0, e = 0;
        char perms[8]{};
        if (sscanf(line.c_str(), "%llx-%llx %7s", &s, &e, perms) != 3) continue;

        if (line.find("[anon:linker_alloc]") != std::string::npos) {
            linkerAllocVmas.push_back({(uintptr_t)s, (uintptr_t)e});
        }

        if (perms[2] == 'x') {
            size_t slash = line.find('/');
            if (slash != std::string::npos) {
                std::string pth = line.substr(slash);
                bool isSo = (pth.find(".so") != std::string::npos &&
                             pth.find(".odex") == std::string::npos &&
                             pth.find(".oat") == std::string::npos &&
                             pth.find(".apk") == std::string::npos);
                if (isSo && pth.find("/linker") == std::string::npos &&
                    !rangeOverlapsAny(st.soRanges, (uintptr_t)s, (uintptr_t)e)) {
                    unclaimedSo.push_back(line);
                }
            }
        }
    }

    long long totalHoles = 0;
    int stridePages = 0;
    for (const auto &vma : linkerAllocVmas) {
        std::vector<uintptr_t> inPage;
        for (uintptr_t a : lmAddrs) {
            if (a >= vma.s && a < vma.e) inPage.push_back(a);
        }
        if (inPage.size() < 3) continue;
        std::sort(inPage.begin(), inPage.end());

        uintptr_t minDiff = ~uintptr_t(0);
        for (size_t i = 1; i < inPage.size(); i++) {
            uintptr_t d = inPage[i] - inPage[i - 1];
            if (d > 0 && d < minDiff) minDiff = d;
        }
        if (minDiff < 64 || minDiff > 4096) continue;

        bool aligned = true;
        long long pageHoles = 0;
        for (size_t i = 1; i < inPage.size(); i++) {
            uintptr_t d = inPage[i] - inPage[i - 1];
            if (d % minDiff != 0) {
                aligned = false;
                break;
            }
            pageHoles += (long long)(d / minDiff) - 1;
        }
        if (aligned) {
            stridePages++;
            totalHoles += pageHoles;
        }
    }

    int rain = 0;
    int cloud = 0;
    char summaryBuf[320];
    snprintf(summaryBuf, sizeof(summaryBuf),
             "retries=%d · dl_iterate_phdr=%d · r_map=%zu · adds=%llu subs=%llu (adds-subs=%lld) · linker_alloc页=%zu (步长校验页=%d 空洞=%lld) · 未认领SO=%zu\n",
             attempt,
             st.phdrCount, lmAddrs.size(),
             (unsigned long long)st.adds, (unsigned long long)st.subs,
             (long long)(st.adds - st.subs),
             linkerAllocVmas.size(), stridePages, totalHoles, unclaimedSo.size());
    item.detail = summaryBuf;

    if (st.hasCounters && st.adds >= st.subs &&
        (st.adds - st.subs) > (uint64_t)st.phdrCount) {
        rain++;
        item.detail += "  -> 异常：(dlpi_adds - dlpi_subs) > 存活对象数，疑有 solist 手动摘链！\n";
    }
    if (st.rdbg && !lmAddrs.empty() && (int)lmAddrs.size() != st.phdrCount) {
        rain++;
        item.detail += "  -> 异常：r_debug->r_map 数量与 dl_iterate_phdr 不一致！\n";
    }
    if (st.hasCounters && stridePages > 0 && totalHoles > (long long)st.subs) {
        cloud++;
        item.detail += "  -> 可疑：linker_alloc 空洞数超过历史卸载总数 dlpi_subs！\n";
    }
    if (!unclaimedSo.empty()) {
        rain++;
        item.detail += "  -> 异常：以下可执行 .so 未登记在 dl_iterate_phdr:\n";
        for (const auto &u : unclaimedSo) item.detail += "    " + u + "\n";
    }

    if (rain > 0) {
        item.weather = "RAIN";
        item.summary = "Linker 账本或 SO 认领异常 (" + std::to_string(rain) + " 项)，疑有隐藏模块/摘链";
    } else if (cloud > 0) {
        item.weather = "CLOUD";
        item.summary = "linker_alloc 步长空洞数超过 dlpi_subs (holes=" + std::to_string(totalHoles) + ")";
    } else {
        item.summary = "phdr=" + std::to_string(st.phdrCount) +
                       " · r_map=" + std::to_string(lmAddrs.size()) +
                       " · holes=" + std::to_string(totalHoles) +
                       " (adds=" + std::to_string(st.adds) + ", subs=" + std::to_string(st.subs) + ")";
    }
    return (rain == 0 && cloud == 0);
    };
    for (int attempt = 0; attempt < 3; attempt++) {
        if (runOnce(attempt)) break;
        if (attempt < 2) usleep(5000);
    }
    return item;
}


int readSelinuxClassIdx(const char *cls) {
    char p[128];
    snprintf(p, sizeof(p), "/sys/fs/selinux/class/%s/index", cls);
    std::string v = trimCopy(readRawFile(p, 32));
    return v.empty() ? -1 : atoi(v.c_str());
}

uint32_t readSelinuxPermBit(const char *cls, const char *perm) {
    char p[160];
    snprintf(p, sizeof(p), "/sys/fs/selinux/class/%s/perms/%s", cls, perm);
    std::string v = trimCopy(readRawFile(p, 32));
    int idx = v.empty() ? 0 : atoi(v.c_str());
    if (idx <= 0 || idx > 32) return 0;
    return 1U << (idx - 1);
}

std::string collectSystemMountsText() {
    std::string mi = readRawFile("/proc/self/mountinfo", 512 * 1024);
    std::string out;
    size_t pos = 0;
    while (pos < mi.size()) {
        size_t nl = mi.find('\n', pos);
        std::string line = (nl == std::string::npos) ? mi.substr(pos) : mi.substr(pos, nl - pos);
        pos = (nl == std::string::npos) ? mi.size() : nl + 1;
        if (line.empty()) continue;

        // 提取第 5 列挂载点
        std::string mp;
        int col = 0;
        size_t i = 0;
        while (i < line.size()) {
            while (i < line.size() && line[i] == ' ') i++;
            size_t j = i;
            while (j < line.size() && line[j] != ' ') j++;
            if (col == 4) { mp = line.substr(i, j - i); break; }
            col++;
            i = j;
        }
        bool isSys = (mp.find("/system") == 0 || mp.find("/vendor") == 0 ||
                      mp.find("/product") == 0 || mp.find("/system_ext") == 0 ||
                      mp.find("/odm") == 0 || mp.find("/apex") == 0);
        bool isSus = (line.find("/data/adb") != std::string::npos ||
                      line.find("magisk") != std::string::npos ||
                      line.find("kernelsu") != std::string::npos ||
                      line.find("apatch") != std::string::npos ||
                      line.find("lowerdir=/data/") != std::string::npos);
        if (isSys || isSus) {
            size_t dash = line.find(" - ");
            std::string tail = (dash != std::string::npos) ? line.substr(dash + 3) : "";
            out += mp + " | " + tail + "\n";
        }
    }
    return out;
}

} // namespace


// 9k. SUSFS LH_MOUNT_ID_RECORDER 跨线程共享 FD & 连续 mnt_id 审计
static std::string readFdFromStart(int fd) {
    if (lseek(fd, 0, SEEK_SET) < 0) return "";
    std::string out;
    char buf[4096];
    while (out.size() < 1024 * 1024) {
        long n = qy_sys_read(fd, buf, sizeof(buf));
        if (n <= 0) break;
        out.append(buf, (size_t)n);
    }
    return out;
}

static bool parseMountInfoIds(const std::string &mi,
                              std::map<std::string, uint64_t> &mpIds,
                              bool &allContiguous,
                              size_t &rowCount) {
    mpIds.clear();
    allContiguous = false;
    rowCount = 0;
    uint64_t firstId = 0;
    size_t contig = 0;
    size_t pos = 0;
    while (pos < mi.size()) {
        size_t nl = mi.find('\n', pos);
        std::string line = (nl == std::string::npos) ? mi.substr(pos) : mi.substr(pos, nl - pos);
        pos = (nl == std::string::npos) ? mi.size() : nl + 1;
        if (line.empty()) continue;

        std::string cols[5];
        int ci = 0;
        size_t i = 0;
        while (ci < 5 && i < line.size()) {
            while (i < line.size() && line[i] == ' ') i++;
            size_t j = i;
            while (j < line.size() && line[j] != ' ') j++;
            if (j > i) cols[ci++] = line.substr(i, j - i);
            i = j;
        }
        if (ci < 5) continue;
        uint64_t id = strtoull(cols[0].c_str(), nullptr, 10);
        if (rowCount == 0) firstId = id;
        if (id == firstId + rowCount) contig++;
        rowCount++;
        mpIds[cols[4]] = id;
    }
    allContiguous = (rowCount >= 50 && contig == rowCount);
    return rowCount > 0;
}

static std::map<std::string, uint64_t> queryKeyMountIdsStatx(const char *const *paths, size_t cnt) {
    std::map<std::string, uint64_t> out;
    for (size_t i = 0; i < cnt; i++) {
        struct statx sx{};
        long r = qy_sys_statx(AT_FDCWD, paths[i], 0, STATX_BASIC_STATS | STATX_MNT_ID, &sx);
        if (r == 0 && (sx.stx_mask & STATX_MNT_ID)) {
            out[paths[i]] = qy_statx_mnt_id(sx);
        }
    }
    return out;
}

ProbeItem probeSusfsMntThread() {
    ProbeItem item{"susfs_mnt_thread", "mount", "SUSFS 跨线程 MountInfo / 连续 mnt_id 审计", "SUN", "", ""};
    static const char *const kPaths[] = {"/", "/system", "/vendor", "/product", "/system_ext", "/odm", "/apex"};
    static constexpr size_t kPathCnt = sizeof(kPaths) / sizeof(kPaths[0]);

    auto beforeStx = queryKeyMountIdsStatx(kPaths, kPathCnt);
    long fd = qy_sys_openat(AT_FDCWD, "/proc/self/mountinfo", O_RDONLY | O_CLOEXEC, 0);
    if (fd < 0) {
        item.weather = "CLOUD";
        item.summary = "无法打开 /proc/self/mountinfo (rc=" + std::to_string(fd) + ")";
        return item;
    }

    std::string bufA = readFdFromStart((int)fd);
    auto duringA = queryKeyMountIdsStatx(kPaths, kPathCnt);

    struct ThrCtx {
        int fd;
        std::string bufB;
        std::map<std::string, uint64_t> duringB;
    } ctx{(int)fd, "", {}};

    auto thrFn = [](void *arg) -> void * {
        auto *c = static_cast<ThrCtx *>(arg);
        c->bufB = readFdFromStart(c->fd);
        c->duringB = queryKeyMountIdsStatx(kPaths, kPathCnt);
        return nullptr;
    };

    pthread_t th{};
    bool joined = false;
    if (pthread_create(&th, nullptr, thrFn, &ctx) == 0) {
        pthread_join(th, nullptr);
        joined = true;
    }
    qy_sys_close((int)fd);
    auto afterStx = queryKeyMountIdsStatx(kPaths, kPathCnt);

    std::map<std::string, uint64_t> mpA, mpB;
    bool contigA = false, contigB = false;
    size_t rowsA = 0, rowsB = 0;
    parseMountInfoIds(bufA, mpA, contigA, rowsA);
    if (joined) parseMountInfoIds(ctx.bufB, mpB, contigB, rowsB);

    int sharedFdDiff = 0;
    int stxFlip = 0;
    std::string diffs;
    for (const char *kp : kPaths) {
        if (joined && mpA.count(kp) && mpB.count(kp) && mpA[kp] != mpB[kp]) {
            sharedFdDiff++;
            char b[160];
            snprintf(b, sizeof(b), "  [跨线程fd差异] %s: thrA=%llu vs thrB=%llu\n",
                     kp, (unsigned long long)mpA[kp], (unsigned long long)mpB[kp]);
            diffs += b;
        }
        if (beforeStx.count(kp) && duringA.count(kp) && beforeStx[kp] != duringA[kp]) {
            stxFlip++;
            char b[160];
            snprintf(b, sizeof(b), "  [statx开前/开中跳变] %s: before=%llu vs duringA=%llu\n",
                     kp, (unsigned long long)beforeStx[kp], (unsigned long long)duringA[kp]);
            diffs += b;
        }
        if (joined && duringA.count(kp) && ctx.duringB.count(kp) && duringA[kp] != ctx.duringB[kp]) {
            stxFlip++;
            char b[160];
            snprintf(b, sizeof(b), "  [statx跨线程跳变] %s: duringA=%llu vs duringB=%llu\n",
                     kp, (unsigned long long)duringA[kp], (unsigned long long)ctx.duringB[kp]);
            diffs += b;
        }
        if (duringA.count(kp) && afterStx.count(kp) && duringA[kp] != afterStx[kp]) {
            stxFlip++;
            char b[160];
            snprintf(b, sizeof(b), "  [statx开中/关后跳变] %s: duringA=%llu vs after=%llu\n",
                     kp, (unsigned long long)duringA[kp], (unsigned long long)afterStx[kp]);
            diffs += b;
        }
    }

    char hdr[256];
    snprintf(hdr, sizeof(hdr),
             "rows(A=%zu, B=%zu) · joined=%d · contiguous=%d · sharedFdDiff=%d · statxFlip=%d\n",
             rowsA, rowsB, joined ? 1 : 0, (contigA || contigB) ? 1 : 0, sharedFdDiff, stxFlip);
    item.detail = std::string(hdr) + diffs;

    if (sharedFdDiff > 0 || stxFlip > 0) {
        item.weather = "RAIN";
        item.summary = "命中跨线程 mountinfo 或 statx(MNT_ID) 跳变 (fd=" + std::to_string(sharedFdDiff) +
                       ", flip=" + std::to_string(stxFlip) + ")，疑似 SUSFS mnt_id_recorder！";
    } else {
        item.summary = "跨线程共享 fd 与 statx 开关前后 mnt_id 完全一致 (contiguous=" +
                       std::to_string((contigA || contigB) ? 1 : 0) + ")";
    }
    return item;
}

// 9l. uname vs /proc/version & maps vs statx(map_files) dev:ino 交叉核对
ProbeItem probeUnameAndMapsConsistency() {
    ProbeItem item{"uname_maps_audit", "kernel", "uname 与 /proc/version 一致性审计", "SUN", "", ""};
    struct utsname uts{};
    long uRc = qy_sys_uname(&uts);
    long pvRc = 0;
    std::string pv = trimCopy(readRawFileRc("/proc/version", pvRc, 4096));

    if (uRc == 0 && !pv.empty()) {
        if (pv.find(uts.release) == std::string::npos) {
            item.weather = "RAIN";
            item.summary = "uname.release 与 /proc/version 不一致（疑似 SUSFS uname 伪造）！";
            item.detail = "uts.release='" + std::string(uts.release) + "'\n/proc/version='" + pv + "'\n";
        } else {
            item.summary = "uname 与 /proc/version 一致";
            item.detail = "uts.release='" + std::string(uts.release) + "'\n/proc/version='" + pv + "'\n";
        }
    } else {
        item.summary = "/proc/version 受 SELinux 隔离 (rc=" + std::to_string(pvRc) + ")";
        item.detail = "uts.release='" + std::string(uts.release) + "'\n/proc/version rc=" + std::to_string(pvRc) + "\n";
    }
    return item;
}

// 9m. CPU 硬件特征与 BogoMIPS 自洽性审计 (专打 SukiSU cpu_spoof.c: elf_hwcap / loops_per_jiffy)
ProbeItem probeCpuSpoofAudit() {
    ProbeItem item{"cpu_spoof_audit", "cpu", "CPU 硬件特征 (HWCAP vs ID_AA64) & BogoMIPS 审计", "SUN", "", ""};
    int rain = 0;

    unsigned long hwcap = getauxval(AT_HWCAP);
    bool hasCpuid = (hwcap & HWCAP_CPUID) != 0;
    uint64_t cntfrq = 0, isar0 = 0, pfr0 = 0;
    asm volatile("mrs %0, cntfrq_el0" : "=r"(cntfrq));
    if (hasCpuid) {
        asm volatile("mrs %0, id_aa64isar0_el1" : "=r"(isar0));
        asm volatile("mrs %0, id_aa64pfr0_el1" : "=r"(pfr0));
    }
    auto sfield = [](uint64_t reg, int shift) -> int {
        int v = (int)((reg >> shift) & 0xfULL);
        return (v >= 8) ? (v - 16) : v;
    };

    struct CapCheck {
        const char *name;
        bool idHas;
        unsigned long bit;
    };
    const CapCheck checks[] = {
        {"FP",      sfield(pfr0, 16) >= 0,  1UL << 0},
        {"ASIMD",   sfield(pfr0, 20) >= 0,  1UL << 1},
        {"AES",     sfield(isar0, 4) >= 1,  1UL << 3},
        {"PMULL",   sfield(isar0, 4) >= 2,  1UL << 4},
        {"SHA1",    sfield(isar0, 8) >= 1,  1UL << 5},
        {"SHA2",    sfield(isar0, 12) >= 1, 1UL << 6},
        {"CRC32",   sfield(isar0, 16) >= 1, 1UL << 7},
        {"ATOMICS", sfield(isar0, 20) >= 2, 1UL << 8},
        {"FPHP",    sfield(pfr0, 16) >= 1,  1UL << 9},
        {"ASIMDHP", sfield(pfr0, 20) >= 1,  1UL << 10},
        {"SHA3",    sfield(isar0, 32) >= 1, 1UL << 17},
        {"SM3",     sfield(isar0, 36) >= 1, 1UL << 18},
        {"SM4",     sfield(isar0, 40) >= 1, 1UL << 19},
        {"ASIMDDP", sfield(isar0, 44) >= 1, 1UL << 20},
        {"SHA512",  sfield(isar0, 12) >= 2, 1UL << 21},
        {"SVE",     sfield(pfr0, 32) >= 1,  1UL << 22},
    };

    int capDiff = 0;
    std::string capLog;
    if (hasCpuid) {
        for (const auto &c : checks) {
            bool hwHas = (hwcap & c.bit) != 0;
            if (hwHas != c.idHas) {
                capDiff++;
                rain++;
                char b[128];
                snprintf(b, sizeof(b), "  [HWCAP不一致] %-8s auxval=%d vs ID_AA64=%d\n",
                         c.name, hwHas ? 1 : 0, c.idHas ? 1 : 0);
                capLog += b;
            }
        }
    } else {
        capLog = "  (HWCAP_CPUID=0，内核不支持 EL0 读取 ID_AA64 寄存器，已跳过以避免 SIGILL)\n";
    }

    std::string cpuinfo = readRawFile("/proc/cpuinfo", 64 * 1024);
    double bogoVal = -1.0;
    size_t bp = cpuinfo.find("BogoMIPS");
    if (bp != std::string::npos) {
        size_t col = cpuinfo.find(':', bp);
        if (col != std::string::npos) bogoVal = strtod(cpuinfo.c_str() + col + 1, nullptr);
    }
    double expectedBogo = (cntfrq > 0) ? (2.0 * (double)cntfrq / 1000000.0) : -1.0;
    bool bogoMismatch = (bogoVal > 0.0 && expectedBogo > 0.0 && fabs(bogoVal - expectedBogo) > 1.5);
    if (bogoMismatch) rain++;

    char hdr[320];
    snprintf(hdr, sizeof(hdr),
             "cntfrq_el0=%llu Hz (预期BogoMIPS=%.2f, 实测=%.2f, diff=%d)\n"
             "cpuid=%d · AT_HWCAP=0x%lx · ID_AA64ISAR0=0x%llx · ID_AA64PFR0=0x%llx\n"
             "16项指令集交叉核对不一致=%d\n",
             (unsigned long long)cntfrq, expectedBogo, bogoVal, bogoMismatch ? 1 : 0,
             hasCpuid ? 1 : 0, hwcap, (unsigned long long)isar0, (unsigned long long)pfr0, capDiff);
    item.detail = std::string(hdr) + capLog;

    if (rain > 0) {
        item.weather = "RAIN";
        item.summary = "检测到 CPU 特征/BogoMIPS 篡改 (hwcapDiff=" + std::to_string(capDiff) +
                       ", bogoDiff=" + std::to_string(bogoMismatch ? 1 : 0) + ")！";
    } else {
        char sum[160];
        if (hasCpuid) {
            snprintf(sum, sizeof(sum), "16 项 HWCAP/ID_AA64 一致 · BogoMIPS=%.2f (预期 %.2f)",
                     bogoVal, expectedBogo);
        } else {
            snprintf(sum, sizeof(sum), "无 HWCAP_CPUID（已安全跳过 ID 寄存器）· BogoMIPS=%.2f (预期 %.2f)",
                     bogoVal, expectedBogo);
        }
        item.summary = sum;
    }
    return item;
}



// 9n. /proc/self/fdinfo/<fd> 交叉对账 (mnt_id / ino / 分块读 / O_PATH)
static ProbeItem probeFdinfoAudit(const std::string &watchPath) {
    ProbeItem item{"fdinfo_audit", "vfs", "/proc/self/fdinfo 交叉对账 (mnt_id / ino)", "SUN", "", ""};
    std::string mi = readRawFile("/proc/self/mountinfo", 1024 * 1024);
    std::set<uint64_t> miIds;
    {
        size_t pos = 0;
        while (pos < mi.size()) {
            size_t nl = mi.find('\n', pos);
            std::string line = (nl == std::string::npos) ? mi.substr(pos) : mi.substr(pos, nl - pos);
            pos = (nl == std::string::npos) ? mi.size() : nl + 1;
            if (line.empty()) continue;
            uint64_t id = strtoull(line.c_str(), nullptr, 10);
            if (id > 0) miIds.insert(id);
        }
    }

    std::vector<std::string> targets = {
        "/system/etc/hosts",
        "/system/build.prop",
        "/system/fonts/NotoColorEmoji.ttf",
        "/vendor/build.prop"
    };
    std::string extra = trimCopy(watchPath);
    if (!extra.empty() && extra[0] == '/') {
        bool dup = false;
        for (const auto &t : targets) if (t == extra) dup = true;
        if (!dup) targets.push_back(extra);
    }

    auto readFdinfo = [](int fd, int chunkBytes, uint64_t &outIno, uint64_t &outMntId, std::string &rawOut) -> bool {
        char p[64];
        snprintf(p, sizeof(p), "/proc/self/fdinfo/%d", fd);
        long fdi = qy_sys_openat(AT_FDCWD, p, O_RDONLY | O_CLOEXEC, 0);
        if (fdi < 0) return false;
        rawOut.clear();
        char buf[512];
        size_t step = (chunkBytes > 0 && chunkBytes < (int)sizeof(buf)) ? (size_t)chunkBytes : sizeof(buf);
        while (rawOut.size() < 16384) {
            long n = qy_sys_read((int)fdi, buf, step);
            if (n <= 0) break;
            rawOut.append(buf, (size_t)n);
        }
        qy_sys_close((int)fdi);

        outIno = 0;
        outMntId = 0;
        bool gotIno = false, gotMnt = false;
        size_t pos = 0;
        while (pos < rawOut.size()) {
            size_t nl = rawOut.find('\n', pos);
            std::string line = (nl == std::string::npos) ? rawOut.substr(pos) : rawOut.substr(pos, nl - pos);
            pos = (nl == std::string::npos) ? rawOut.size() : nl + 1;
            if (line.compare(0, 4, "ino:") == 0) {
                outIno = strtoull(line.c_str() + 4, nullptr, 10);
                gotIno = true;
            } else if (line.compare(0, 7, "mnt_id:") == 0) {
                outMntId = strtoull(line.c_str() + 7, nullptr, 10);
                gotMnt = true;
            }
        }
        return gotIno && gotMnt;
    };

    int checked = 0, rain = 0, cloud = 0;
    for (const auto &path : targets) {
        struct statx sxPath{};
        long rPath = qy_sys_statx(AT_FDCWD, path.c_str(), 0, STATX_BASIC_STATS | STATX_MNT_ID, &sxPath);
        if (rPath != 0) {
            item.detail += "[" + path + "] skip (statx rc=" + std::to_string(rPath) + ")\n";
            continue;
        }
        long fdNorm = qy_sys_openat(AT_FDCWD, path.c_str(), O_RDONLY | O_CLOEXEC, 0);
        long fdOpath = qy_sys_openat(AT_FDCWD, path.c_str(), QY_O_PATH | O_CLOEXEC, 0);
        if (fdNorm < 0 && fdOpath < 0) {
            item.detail += "[" + path + "] skip (open rc=" + std::to_string(fdNorm) + ")\n";
            continue;
        }
        checked++;

        auto checkOneFd = [&](const char *tag, long fd, bool isNorm) {
            if (fd < 0) return;
            struct statx sxFd{};
            long rsx = qy_sys_statx((int)fd, "", QY_AT_EMPTY_PATH, STATX_BASIC_STATS | STATX_MNT_ID, &sxFd);
            struct stat stFd{};
            long rst = isNorm ? qy_sys_fstat((int)fd, &stFd) : -EBADF;

            uint64_t fdiIno = 0, fdiMnt = 0, fdiIno16 = 0, fdiMnt16 = 0;
            std::string raw1, raw16;
            bool ok1 = readFdinfo((int)fd, 512, fdiIno, fdiMnt, raw1);
            bool ok16 = readFdinfo((int)fd, 16, fdiIno16, fdiMnt16, raw16);

            char fdp[64], rl[384]{};
            snprintf(fdp, sizeof(fdp), "/proc/self/fd/%ld", fd);
            long rln = qy_sys_readlinkat(AT_FDCWD, fdp, rl, sizeof(rl) - 1);
            std::string linkStr = (rln > 0) ? std::string(rl, (size_t)rln) : "(err)";

            bool inoMismatch = false, mntMismatch = false, chunkMismatch = false, miMissing = false;
            if (ok1) {
                if (fdiIno != sxPath.stx_ino ||
                    (rsx == 0 && fdiIno != sxFd.stx_ino) ||
                    (isNorm && rst == 0 && fdiIno != (uint64_t)stFd.st_ino)) {
                    inoMismatch = true;
                }
                if ((sxPath.stx_mask & STATX_MNT_ID) && fdiMnt != qy_statx_mnt_id(sxPath)) {
                    mntMismatch = true;
                }
                if (rsx == 0 && (sxFd.stx_mask & STATX_MNT_ID) && fdiMnt != qy_statx_mnt_id(sxFd)) {
                    mntMismatch = true;
                }
                if (!miIds.empty() && miIds.find(fdiMnt) == miIds.end()) {
                    miMissing = true;
                }
                if (ok16 && (fdiIno16 != fdiIno || fdiMnt16 != fdiMnt || raw16 != raw1)) {
                    chunkMismatch = true;
                }
            } else {
                cloud++;
            }

            if (inoMismatch || mntMismatch || miMissing || chunkMismatch) rain++;

            char line[448];
            snprintf(line, sizeof(line),
                     "  %-6s path_ino=%llu fdi_ino=%llu | path_mnt=%llu fd_mnt=%llu fdi_mnt=%llu | inMi=%d link=%s\n",
                     tag, (unsigned long long)sxPath.stx_ino, (unsigned long long)fdiIno,
                     (unsigned long long)((sxPath.stx_mask & STATX_MNT_ID) ? qy_statx_mnt_id(sxPath) : 0ULL),
                     (unsigned long long)((rsx == 0 && (sxFd.stx_mask & STATX_MNT_ID)) ? qy_statx_mnt_id(sxFd) : 0ULL),
                     (unsigned long long)fdiMnt, miIds.empty() ? -1 : (miMissing ? 0 : 1), linkStr.c_str());
            item.detail += line;
            if (inoMismatch) item.detail += "    -> 异常：fdinfo ino 与 statx/fstat 不一致（暴露真实 inode）！\n";
            if (mntMismatch) item.detail += "    -> 异常：fdinfo mnt_id 与 statx(STATX_MNT_ID) 不一致！\n";
            if (miMissing)   item.detail += "    -> 异常：fdinfo mnt_id 不在 /proc/self/mountinfo 中（暴露隐藏挂载）！\n";
            if (chunkMismatch) item.detail += "    -> 异常：16B 分块读 fdinfo 与整块读结果不一致！\n";
        };

        item.detail += "[" + path + "]\n";
        checkOneFd("RDONLY", fdNorm, true);
        checkOneFd("O_PATH", fdOpath, false);
        if (fdNorm >= 0) qy_sys_close((int)fdNorm);
        if (fdOpath >= 0) qy_sys_close((int)fdOpath);
    }

    if (rain > 0) {
        item.weather = "RAIN";
        item.summary = "fdinfo 与 statx/mountinfo 对账命中 " + std::to_string(rain) + " 项露馅（暴露真实 ino/mnt_id）！";
    } else if (cloud > 0) {
        item.weather = "CLOUD";
        item.summary = "部分 fdinfo 无法解析";
    } else {
        item.summary = std::to_string(checked) + " 组路径（RDONLY + O_PATH + 16B分块）fdinfo ino/mnt_id 对账完全一致";
    }
    return item;
}

// 9o. VFS 其余数据流出口 (read / preadv2 / mmap / sendfile / copy_file_range) & O_PATH fstat
static ProbeItem probeVfsDataflow(const std::string &dataDir, const std::string &watchPath) {
    ProbeItem item{"vfs_dataflow_audit", "vfs", "VFS 多路数据流 (sendfile/mmap/cfr) & O_PATH fstat", "SUN", "", ""};
    std::vector<std::string> targets = {"/system/etc/hosts", "/system/build.prop"};
    std::string extra = trimCopy(watchPath);
    if (!extra.empty() && extra[0] == '/' && extra != targets[0] && extra != targets[1]) {
        targets.push_back(extra);
    }

    auto fnv1aUpdate = [](uint64_t h, const uint8_t *buf, size_t n) -> uint64_t {
        for (size_t i = 0; i < n; i++) {
            h ^= buf[i];
            h *= 0x100000001b3ULL;
        }
        return h;
    };

    int checked = 0, rain = 0;
    for (const auto &path : targets) {
        long fd = qy_sys_openat(AT_FDCWD, path.c_str(), O_RDONLY | O_CLOEXEC, 0);
        if (fd < 0) {
            item.detail += "[" + path + "] skip (open rc=" + std::to_string(fd) + ")\n";
            continue;
        }
        checked++;

        struct stat stNorm{};
        long rFstat = qy_sys_fstat((int)fd, &stNorm);
        struct statx sxPath{};
        long rSx = qy_sys_statx(AT_FDCWD, path.c_str(), 0, STATX_BASIC_STATS, &sxPath);

        struct qy_kstatfs normKfs{};
        long rNormSfs = qy_sys_fstatfs((int)fd, &normKfs);
        long fdOpath = qy_sys_openat(AT_FDCWD, path.c_str(), QY_O_PATH | O_CLOEXEC, 0);
        long rOpathFstat = -999, rOpathSx = -999, rOpathRead = -999, rOpathSfs = -999, rOpathFg = -999;
        struct stat stOpath{};
        struct statx sxOpath{};
        struct qy_kstatfs okfs{};
        if (fdOpath >= 0) {
            char tmpC = 0, oxb[64]{};
            rOpathFstat = qy_sys_fstat((int)fdOpath, &stOpath);
            rOpathSx = qy_sys_statx((int)fdOpath, "", QY_AT_EMPTY_PATH, STATX_BASIC_STATS, &sxOpath);
            rOpathRead = qy_sys_read((int)fdOpath, &tmpC, 1);
            rOpathSfs = qy_sys_fstatfs((int)fdOpath, &okfs);
            rOpathFg = qy_sys_fgetxattr((int)fdOpath, "security.selinux", oxb, sizeof(oxb));
            qy_sys_close((int)fdOpath);
        }

        // 1. read() 基准
        uint64_t hRead = 0xcbf29ce484222325ULL;
        size_t szRead = 0;
        {
            uint8_t buf[4096];
            while (szRead < 4 * 1024 * 1024) {
                long n = qy_sys_read((int)fd, buf, sizeof(buf));
                if (n <= 0) break;
                hRead = fnv1aUpdate(hRead, buf, (size_t)n);
                szRead += (size_t)n;
            }
        }

        // 2. preadv2() 离散 iovec (offset 0)
        uint64_t hPreadv2 = 0xcbf29ce484222325ULL;
        size_t szPreadv2 = 0;
        bool preadv2Avail = true;
        {
            uint8_t b1[777], b2[1337];
            while (szPreadv2 < 4 * 1024 * 1024) {
                struct iovec iov[2] = {{b1, sizeof(b1)}, {b2, sizeof(b2)}};
                long n = qy_sys_preadv2((int)fd, iov, 2, (unsigned long)szPreadv2, 0UL, 0);
                if (n == -ENOSYS) { preadv2Avail = false; break; }
                if (n <= 0) break;
                size_t got = (size_t)n;
                size_t n1 = got < sizeof(b1) ? got : sizeof(b1);
                hPreadv2 = fnv1aUpdate(hPreadv2, b1, n1);
                if (got > n1) hPreadv2 = fnv1aUpdate(hPreadv2, b2, got - n1);
                szPreadv2 += got;
            }
        }

        // 3. mmap(MAP_SHARED)
        uint64_t hMmap = 0xcbf29ce484222325ULL;
        bool mmapAvail = false;
        if (szRead > 0 && szRead <= 4 * 1024 * 1024) {
            long mp = qy_sys_mmap(nullptr, szRead, PROT_READ, MAP_SHARED, (int)fd, 0);
            if (mp > 0 || (unsigned long)mp > (unsigned long)-4096L) {
                mmapAvail = true;
                hMmap = fnv1aUpdate(hMmap, reinterpret_cast<const uint8_t *>(mp), szRead);
                qy_sys_munmap(reinterpret_cast<void *>(mp), szRead);
            }
        }

        // 4. sendfile() -> pipe2
        uint64_t hSendfile = 0xcbf29ce484222325ULL;
        size_t szSendfile = 0;
        bool sfAvail = false;
        int pfds[2]{-1, -1};
        if (szRead <= 512 * 1024 && qy_sys_pipe2(pfds, O_CLOEXEC) == 0) {
            long long off = 0;
            sfAvail = true;
            while (szSendfile < szRead) {
                size_t chunk = (szRead - szSendfile) < 4096 ? (szRead - szSendfile) : 4096;
                long sent = qy_sys_sendfile(pfds[1], (int)fd, &off, chunk);
                if (sent < 0) { sfAvail = false; break; }
                if (sent == 0) break;
                uint8_t pbuf[4096];
                long got = 0;
                while (got < sent) {
                    long r = qy_sys_read(pfds[0], pbuf, (size_t)(sent - got));
                    if (r <= 0) break;
                    hSendfile = fnv1aUpdate(hSendfile, pbuf, (size_t)r);
                    got += r;
                    szSendfile += (size_t)r;
                }
            }
            qy_sys_close(pfds[0]);
            qy_sys_close(pfds[1]);
        }

        // 5. copy_file_range() -> dataDir tmp
        uint64_t hCfr = 0xcbf29ce484222325ULL;
        size_t szCfr = 0;
        bool cfrAvail = false;
        long cfrErr = 0;
        if (!dataDir.empty() && szRead > 0 && szRead <= 512 * 1024) {
            std::string tmpCfr = dataDir + "/.qy_cfr_tmp";
            qy_sys_unlinkat(AT_FDCWD, tmpCfr.c_str(), 0);
            long tfd = qy_sys_openat(AT_FDCWD, tmpCfr.c_str(), O_CREAT | O_RDWR | O_TRUNC | O_CLOEXEC, 0600);
            if (tfd >= 0) {
                long long offIn = 0, offOut = 0;
                cfrAvail = true;
                while (szCfr < szRead) {
                    long copied = qy_sys_copy_file_range((int)fd, &offIn, (int)tfd, &offOut, szRead - szCfr, 0);
                    if (copied < 0) { cfrErr = copied; cfrAvail = false; break; }
                    if (copied == 0) break;
                    szCfr += (size_t)copied;
                }
                if (cfrAvail) {
                    qy_sys_lseek((int)tfd, 0, SEEK_SET);
                    uint8_t cbuf[4096];
                    while (true) {
                        long r = qy_sys_read((int)tfd, cbuf, sizeof(cbuf));
                        if (r <= 0) break;
                        hCfr = fnv1aUpdate(hCfr, cbuf, (size_t)r);
                    }
                }
                qy_sys_close((int)tfd);
                qy_sys_unlinkat(AT_FDCWD, tmpCfr.c_str(), 0);
            }
        }

        // xattr 交叉
        char xb1[128]{}, xb2[128]{}, xb3[128]{};
        long gx = qy_sys_getxattr(path.c_str(), "security.selinux", xb1, sizeof(xb1) - 1);
        long lgx = qy_sys_lgetxattr(path.c_str(), "security.selinux", xb2, sizeof(xb2) - 1);
        long fgx = qy_sys_fgetxattr((int)fd, "security.selinux", xb3, sizeof(xb3) - 1);

        qy_sys_close((int)fd);

        bool statMismatch = (rFstat == 0 && rSx == 0 &&
                             ((uint64_t)stNorm.st_ino != sxPath.stx_ino ||
                              (uint64_t)stNorm.st_size != sxPath.stx_size ||
                              stNorm.st_uid != sxPath.stx_uid ||
                              stNorm.st_gid != sxPath.stx_gid));
        bool opathBad = (fdOpath >= 0 && (rOpathFstat != 0 || rOpathSfs != 0 ||
                         rOpathRead != -EBADF || rOpathFg != -EBADF ||
                         (rNormSfs == 0 && okfs.f_type != normKfs.f_type) ||
                         (rSx == 0 && (uint64_t)stOpath.st_ino != sxPath.stx_ino) ||
                         (rOpathSx == 0 && rSx == 0 &&
                          (sxOpath.stx_ino != sxPath.stx_ino ||
                           sxOpath.stx_dev_major != sxPath.stx_dev_major ||
                           sxOpath.stx_dev_minor != sxPath.stx_dev_minor))));
        bool dataMismatch = (preadv2Avail && (szPreadv2 != szRead || hPreadv2 != hRead)) ||
                            (mmapAvail && hMmap != hRead) ||
                            (sfAvail && (szSendfile != szRead || hSendfile != hRead)) ||
                            (cfrAvail && (szCfr != szRead || hCfr != hRead));
        bool xattrMismatch = (gx >= 0 && fgx >= 0 && (gx != fgx || memcmp(xb1, xb3, (size_t)gx) != 0));

        if (statMismatch || opathBad || dataMismatch || xattrMismatch) rain++;

        char line[448];
        snprintf(line, sizeof(line),
                 "[%s] sz=%zu read=%llx preadv2(%d)=%llx mmap(%d)=%llx sendfile(%d)=%llx cfr(%d,rc=%ld)=%llx\n"
                 "  opath(fstat=%ld sx=%ld rd=%ld sfs=%ld fg=%ld) | fstat_vs_sx=%d | xattr(g=%ld lg=%ld fg=%ld)\n",
                 path.c_str(), szRead, (unsigned long long)hRead,
                 preadv2Avail ? 1 : 0, (unsigned long long)hPreadv2,
                 mmapAvail ? 1 : 0, (unsigned long long)hMmap,
                 sfAvail ? 1 : 0, (unsigned long long)hSendfile,
                 cfrAvail ? 1 : 0, cfrErr, (unsigned long long)hCfr,
                 rOpathFstat, rOpathSx, rOpathRead, rOpathSfs, rOpathFg,
                 statMismatch ? 1 : 0, gx, lgx, fgx);
        item.detail += line;
        if (statMismatch)  item.detail += "  -> 异常：fstat(fd) 与 statx(path) 元数据不一致！\n";
        if (opathBad)      item.detail += "  -> 异常：O_PATH fd 权限边界(read/fgetxattr应为-EBADF)、fstatfs分区或元数据不一致！\n";
        if (dataMismatch)  item.detail += "  -> 异常：五路数据流哈希/字节数不一致！\n";
        if (xattrMismatch) item.detail += "  -> 异常：getxattr vs fgetxattr 上下文不一致！\n";
    }

    if (rain > 0) {
        item.weather = "RAIN";
        item.summary = "VFS 数据流或 O_PATH fstat 命中 " + std::to_string(rain) + " 项不一致！";
    } else {
        item.summary = std::to_string(checked) + " 组路径五路数据流、O_PATH fstat(-EBADF) 与 xattr 全一致";
    }
    return item;
}

// 9p. 其余路径 Syscall + 4 字节 UTF-8 + 变体选择符 + Casefold 审计
static ProbeItem probeZwSyscallAndCasefold(const std::string &extFilesDir) {
    ProbeItem item{"zw_syscall_matrix", "vfs", "全路径 Syscall / 4字节UTF-8 / Casefold 矩阵", "SUN", "", ""};
    ScopedSeccompGuard seccompGuard;
    int rain = 0;

    struct ZwVar {
        const char *tag;
        const char *dataPath;
        const char *obbPath;
    };
    const ZwVar vars[] = {
        {"U+200B(3B_ZWSP)",  "/sdcard/Android/\xe2\x80\x8b" "data",       "/storage/emulated/0/Android/o\xe2\x80\x8b" "bb"},
        {"U+FE00(3B_VS1)",   "/sdcard/Android/\xef\xb8\x80" "data",       "/storage/emulated/0/Android/o\xef\xb8\x80" "bb"},
        {"U+E0020(4B_Tag)",  "/sdcard/Android/\xf3\xa0\x80\xa0" "data",   "/storage/emulated/0/Android/o\xf3\xa0\x80\xa0" "bb"},
        {"U+E0100(4B_VS17)", "/sdcard/Android/\xf3\xa0\x84\x80" "data",   "/storage/emulated/0/Android/o\xf3\xa0\x84\x80" "bb"}
    };

    long normDataAcc = qy_sys_faccessat(AT_FDCWD, "/sdcard/Android/data", F_OK);
    long normObbAcc  = qy_sys_faccessat(AT_FDCWD, "/storage/emulated/0/Android/obb", F_OK);

    struct timespec omitTimes[2] = {{0, QY_UTIME_OMIT}, {0, QY_UTIME_OMIT}};
    auto probePathAll = [&](const char *p, bool dirAlreadyExists, long &openRc, int &mismatchCnt, std::string &logLine) {
        long fa = qy_sys_faccessat(AT_FDCWD, p, F_OK);
        struct statx sx{};
        long stx = qy_sys_statx(AT_FDCWD, p, 0, STATX_BASIC_STATS, &sx);
        long oa = qy_sys_openat(AT_FDCWD, p, QY_O_PATH | O_CLOEXEC, 0);
        if (oa >= 0) qy_sys_close((int)oa);
        openRc = (oa >= 0) ? 0 : oa;
        struct qy_kstatfs kfs{};
        long sfs = qy_sys_statfs(p, &kfs);
        char xb[64]{};
        long gx = qy_sys_getxattr(p, "user.qy_probe", xb, sizeof(xb));
        long lgx = qy_sys_lgetxattr(p, "user.qy_probe", xb, sizeof(xb));
        long lx = qy_sys_listxattr(p, xb, sizeof(xb));
        long llx = qy_sys_llistxattr(p, xb, sizeof(xb));
        long ut = qy_sys_utimensat(AT_FDCWD, p, omitTimes, 0);
        long mk = dirAlreadyExists ? qy_sys_mkdirat(AT_FDCWD, p, 0755) : -999;

        auto isBlockedEnoent = [](long r) { return r == -ENOENT; };
        bool oaBlocked = isBlockedEnoent(openRc);
        bool anyEnoent = isBlockedEnoent(fa) || isBlockedEnoent(stx) || oaBlocked || isBlockedEnoent(sfs) ||
                         isBlockedEnoent(gx) || isBlockedEnoent(lgx) || isBlockedEnoent(lx) ||
                         isBlockedEnoent(llx) || isBlockedEnoent(ut) || (dirAlreadyExists && isBlockedEnoent(mk));
        bool anyFound = (!isBlockedEnoent(fa)) || (!isBlockedEnoent(stx)) || (!oaBlocked) || (!isBlockedEnoent(sfs)) ||
                        (!isBlockedEnoent(gx)) || (!isBlockedEnoent(lgx)) || (!isBlockedEnoent(lx)) ||
                        (!isBlockedEnoent(llx)) || (!isBlockedEnoent(ut)) || (dirAlreadyExists && !isBlockedEnoent(mk));
        mismatchCnt = (anyEnoent && anyFound) ? 1 : 0;

        char buf[384];
        snprintf(buf, sizeof(buf),
                 "fa=%ld stx=%ld oa=%ld sfs=%ld gx=%ld lgx=%ld lx=%ld llx=%ld ut=%ld mk=%ld%s\n",
                 fa, stx, openRc, sfs, gx, lgx, lx, llx, ut, mk,
                 mismatchCnt ? " <-- [跨syscall漏钩!]" : "");
        logLine = buf;
    };

    bool zwspBlockedData = false, zwspBlockedObb = false;
    item.detail = "normal: data_fa=" + std::to_string(normDataAcc) + " obb_fa=" + std::to_string(normObbAcc) + "\n";

    for (size_t i = 0; i < sizeof(vars) / sizeof(vars[0]); i++) {
        long oaD = 0, oaO = 0;
        int misD = 0, misO = 0;
        std::string lD, lO;
        probePathAll(vars[i].dataPath, normDataAcc == 0, oaD, misD, lD);
        probePathAll(vars[i].obbPath,  normObbAcc == 0,  oaO, misO, lO);
        if (i == 0) {
            zwspBlockedData = (oaD == -ENOENT);
            zwspBlockedObb  = (oaO == -ENOENT);
        } else {
            if (zwspBlockedData && oaD != -ENOENT) {
                rain++;
                lD += "    -> 异常：U+200B 被拦截，但该 3B/4B 码点绕过拦截！\n";
            }
            if (zwspBlockedObb && oaO != -ENOENT) {
                rain++;
                lO += "    -> 异常：U+200B 被拦截，但该 3B/4B 码点绕过拦截！\n";
            }
        }
        if (misD || misO) rain++;
        item.detail += std::string("  [") + vars[i].tag + " data] " + lD;
        item.detail += std::string("  [") + vars[i].tag + " obb ] " + lO;
    }

    // 私有目录内测：4B Tag / 变体误伤 + unlinkat / renameat2 / fchmodat / fchmodat2 + casefold (ſ / K)
    if (!extFilesDir.empty()) {
        std::string ctrl = extFilesDir + "/.qy_case_sk";
        std::string tag4 = extFilesDir + "/\xf3\xa0\x80\xa0" ".qy_tag4";
        std::string renDst = extFilesDir + "/.qy_ren_dst";
        qy_sys_unlinkat(AT_FDCWD, ctrl.c_str(), 0);
        qy_sys_unlinkat(AT_FDCWD, tag4.c_str(), 0);
        qy_sys_unlinkat(AT_FDCWD, renDst.c_str(), 0);

        long cfd = qy_sys_openat(AT_FDCWD, ctrl.c_str(), O_CREAT | O_RDWR | O_CLOEXEC, 0600);
        if (cfd >= 0) qy_sys_close((int)cfd);
        long tfd = qy_sys_openat(AT_FDCWD, tag4.c_str(), O_CREAT | O_RDWR | O_CLOEXEC, 0600);
        if (tfd >= 0) qy_sys_close((int)tfd);

        bool privSideEffect = (cfd >= 0 && tfd < 0);
        if (tfd >= 0) {
            long ch1 = qy_sys_fchmodat(AT_FDCWD, tag4.c_str(), 0640, 0);
            long ch2 = qy_sys_fchmodat2(AT_FDCWD, tag4.c_str(), 0600, 0);
            long ut1 = qy_sys_utimensat(AT_FDCWD, tag4.c_str(), omitTimes, 0);
            long rn2 = qy_sys_renameat2(AT_FDCWD, tag4.c_str(), AT_FDCWD, renDst.c_str(), 0);
            long ul1 = (rn2 == 0) ? qy_sys_unlinkat(AT_FDCWD, renDst.c_str(), 0)
                                  : qy_sys_unlinkat(AT_FDCWD, tag4.c_str(), 0);
            char pb[224];
            snprintf(pb, sizeof(pb),
                     "  [priv_4B_tag] open=%ld chmod=%ld chmod2=%ld utim=%ld ren2=%ld unl=%ld\n",
                     tfd, ch1, ch2, ut1, rn2, ul1);
            item.detail += pb;
            if (rn2 < 0 || ul1 < 0) privSideEffect = true;
        } else {
            item.detail += "  [priv_4B_tag] open=" + std::to_string(tfd) + "\n";
        }
        if (privSideEffect) rain++;

        // Casefold 跨调用一致性: ASCII 大写 + Unicode ſ(U+017F) + K(U+212A)
        if (cfd >= 0) {
            const char *cfNames[3] = {"/.QY_CASE_SK", ("/.qy_ca\xc5\xbf" "e_sk"), "/.qy_case_s\xe2\x84\xaa"};
            for (const char *cn : cfNames) {
                std::string cp = extFilesDir + cn;
                long cFa = qy_sys_faccessat(AT_FDCWD, cp.c_str(), F_OK);
                struct statx csx{};
                long cStx = qy_sys_statx(AT_FDCWD, cp.c_str(), 0, STATX_BASIC_STATS, &csx);
                long cOa = qy_sys_openat(AT_FDCWD, cp.c_str(), QY_O_PATH | O_CLOEXEC, 0);
                if (cOa >= 0) qy_sys_close((int)cOa);
                long cOaRc = (cOa >= 0) ? 0 : cOa;
                bool cfMis = ((cFa == 0) != (cStx == 0)) || ((cFa == 0) != (cOaRc == 0));
                if (cfMis) rain++;
                char cb[192];
                snprintf(cb, sizeof(cb), "  [casefold %s] fa=%ld stx=%ld oa=%ld%s\n",
                         cn + 1, cFa, cStx, cOaRc, cfMis ? " <-- [不一致!]" : "");
                item.detail += cb;
            }
            qy_sys_unlinkat(AT_FDCWD, ctrl.c_str(), 0);
        }
    }

    if (rain > 0) {
        item.weather = "RAIN";
        item.summary = "零宽 / 4B-UTF8 / Casefold 跨调用矩阵命中 " + std::to_string(rain) + " 项绕过或不一致！";
    } else {
        item.summary = "10 类路径 syscall、3B/4B 不可忽略码点及 Casefold 跨调用表现全部一致";
    }
    return item;
}

// 9q. Linux 6.8+ 二进制挂载接口 statmount() / listmount() 审计
struct qy_mnt_id_req {
    uint32_t size;
    uint32_t spare;
    uint64_t mnt_id;
    uint64_t param;
};

struct qy_statmount_buf {
    uint32_t size;
    uint32_t mnt_opts;
    uint64_t mask;
    uint32_t sb_dev_major;
    uint32_t sb_dev_minor;
    uint64_t sb_magic;
    uint32_t sb_flags;
    uint32_t fs_type;
    uint64_t mnt_id;
    uint64_t mnt_parent_id;
    uint32_t mnt_id_old;
    uint32_t mnt_parent_id_old;
    uint64_t mnt_attr;
    uint64_t mnt_propagation;
    uint64_t mnt_peer_group;
    uint64_t mnt_master;
    uint64_t propagate_from;
    uint32_t mnt_root;
    uint32_t mnt_point;
    uint64_t mnt_ns_id;
    uint32_t fs_subtype;
    uint32_t sb_source;
    uint32_t opt_num;
    uint32_t opt_array;
    uint32_t opt_sec_num;
    uint32_t opt_sec_array;
    uint32_t supported_mask;
    uint32_t mnt_uidmap_num;
    uint32_t mnt_uidmap;
    uint32_t mnt_gidmap_num;
    uint32_t mnt_gidmap;
    uint64_t spare2[43];
    char str[2048];
};

static ProbeItem probeStatmountAudit() {
    ProbeItem item{"statmount_audit", "mount", "Linux 6.8+ statmount / listmount 二进制挂载审计", "SUN", "", ""};
    ScopedSeccompGuard seccompGuard;
    constexpr uint64_t kLsmtRoot = ~0ULL;
    constexpr uint64_t kMask = 0x000000BFULL; // SB_BASIC|MNT_BASIC|MNT_ROOT|MNT_POINT|FS_TYPE|MNT_OPTS

    qy_mnt_id_req req{};
    req.size = 24;
    req.mnt_id = kLsmtRoot;
    req.param = 0;

    std::vector<uint64_t> ids(1024);
    long lmCnt = qy_sys_listmount(&req, ids.data(), ids.size(), 0);
    if (seccompGuard.trapped() || lmCnt == -ENOSYS) {
        item.summary = seccompGuard.trapped()
            ? "listmount 被 Android Seccomp (SIGSYS) 拦截（沙盒正常限制）"
            : "当前内核不支持 statmount/listmount (-ENOSYS，Linux < 6.8)";
        item.detail = seccompGuard.trapped()
            ? "listmount trapped by Android seccomp SIGSYS (nr=" + std::to_string(seccompGuard.trappedNr()) + ")"
            : "listmount returned -ENOSYS";
        return item;
    }
    if (lmCnt < 0) {
        item.summary = "listmount 被 seccomp/LSM 限制 (rc=" + std::to_string(lmCnt) + ")";
        item.detail = "listmount rc=" + std::to_string(lmCnt);
        return item;
    }

    std::string mi = readRawFile("/proc/self/mountinfo", 1024 * 1024);
    std::set<uint32_t> miOldIds;
    std::set<std::string> miPoints;
    size_t miRows = 0;
    {
        size_t pos = 0;
        while (pos < mi.size()) {
            size_t nl = mi.find('\n', pos);
            std::string line = (nl == std::string::npos) ? mi.substr(pos) : mi.substr(pos, nl - pos);
            pos = (nl == std::string::npos) ? mi.size() : nl + 1;
            if (line.empty()) continue;
            miRows++;
            std::string cols[5];
            int ci = 0;
            size_t i = 0;
            while (ci < 5 && i < line.size()) {
                while (i < line.size() && line[i] == ' ') i++;
                size_t j = i;
                while (j < line.size() && line[j] != ' ') j++;
                if (j > i) cols[ci++] = line.substr(i, j - i);
                i = j;
            }
            if (ci >= 5) {
                miOldIds.insert((uint32_t)strtoul(cols[0].c_str(), nullptr, 10));
                miPoints.insert(cols[4]);
            }
        }
    }

    int rain = 0, smOk = 0, missingInMi = 0, susHits = 0;
    std::string hits;
    for (long i = 0; i < lmCnt; i++) {
        qy_mnt_id_req sreq{};
        sreq.size = 24;
        sreq.mnt_id = ids[(size_t)i];
        sreq.param = kMask;
        qy_statmount_buf sm{};
        long r = qy_sys_statmount(&sreq, &sm, sizeof(sm), 0);
        if (r != 0) continue;
        smOk++;

        auto getStr = [&](uint32_t off) -> std::string {
            if (off >= sizeof(sm.str)) return "";
            return std::string(sm.str + off, strnlen(sm.str + off, sizeof(sm.str) - off));
        };
        std::string fs = (sm.mask & 0x20U) ? getStr(sm.fs_type) : "";
        std::string mp = (sm.mask & 0x10U) ? getStr(sm.mnt_point) : "";
        std::string opts = (sm.mask & 0x80U) ? getStr(sm.mnt_opts) : "";

        if (!miOldIds.empty() && sm.mnt_id_old > 0 && miOldIds.find(sm.mnt_id_old) == miOldIds.end()) {
            missingInMi++;
            rain++;
            hits += "[mountinfo缺失] id_old=" + std::to_string(sm.mnt_id_old) + " fs=" + fs + " mp=" + mp + "\n";
        }
        if (mp.find("/data/adb") != std::string::npos ||
            opts.find("/data/adb") != std::string::npos ||
            opts.find("lowerdir=/data/") != std::string::npos ||
            opts.find("magisk") != std::string::npos ||
            opts.find("kernelsu") != std::string::npos ||
            opts.find("apatch") != std::string::npos) {
            susHits++;
            rain++;
            hits += "[可疑statmount] fs=" + fs + " mp=" + mp + " opts=" + opts + "\n";
        }
    }

    char hdr[256];
    snprintf(hdr, sizeof(hdr), "listmount=%ld statmount_ok=%d mountinfo_rows=%zu missing_in_mi=%d sus=%d\n",
             lmCnt, smOk, miRows, missingInMi, susHits);
    item.detail = std::string(hdr) + hits;

    if (rain > 0) {
        item.weather = "RAIN";
        item.summary = "statmount/listmount 暴露 " + std::to_string(rain) + " 项隐藏或可疑挂载！";
    } else {
        item.summary = "listmount(" + std::to_string(lmCnt) + ") 与 mountinfo(" + std::to_string(miRows) + ") 对账一致";
    }
    return item;
}

// 9r. LSM 凭证交叉 + smaps_rollup 对账 + 硬件时钟 (clock_gettime vs cntvct_el0)
static ProbeItem probeLsmClockRollupAudit() {
    ProbeItem item{"lsm_clock_rollup_audit", "kernel", "LSM Socket凭证 / smaps_rollup / 时钟不变量", "SUN", "", ""};
    int rain = 0, cloud = 0;

    // 1. LSM 凭证一致性: attr/{current,prev,exec} + SO_PEERSEC + SCM_SECURITY
    std::string attrCur = trimCopy(readRawFile("/proc/self/attr/current", 256));
    std::string attrThr = trimCopy(readRawFile("/proc/thread-self/attr/current", 256));
    long prevRc = 0, execRc = 0;
    std::string attrPrev = trimCopy(readRawFileRc("/proc/self/attr/prev", prevRc, 256));
    std::string attrExec = trimCopy(readRawFileRc("/proc/self/attr/exec", execRc, 256));

    std::string peerSec, scmSec;
    long peerRc = -1, scmRc = -1;
    int sv[2]{-1, -1};
    if (qy_sys_socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv) == 0) {
        char pbuf[256]{};
        int plen = (int)sizeof(pbuf) - 1;
        peerRc = qy_sys_getsockopt(sv[0], SOL_SOCKET, SO_PEERSEC, pbuf, &plen);
        if (peerRc == 0 && plen > 0) peerSec = trimCopy(std::string(pbuf, (size_t)plen));
        qy_sys_close(sv[0]);
        qy_sys_close(sv[1]);
    }
    int dv[2]{-1, -1};
    if (qy_sys_socketpair(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0, dv) == 0) {
        int one = 1;
        qy_sys_setsockopt(dv[1], SOL_SOCKET, SO_PASSSEC, &one, sizeof(one));
        char ch = 'Q';
        struct iovec siov{&ch, 1};
        struct msghdr smsg{};
        smsg.msg_iov = &siov;
        smsg.msg_iovlen = 1;
        if (qy_sys_sendmsg(dv[0], &smsg, 0) == 1) {
            char rch = 0;
            char cbuf[256]{};
            struct iovec riov{&rch, 1};
            struct msghdr rmsg{};
            rmsg.msg_iov = &riov;
            rmsg.msg_iovlen = 1;
            rmsg.msg_control = cbuf;
            rmsg.msg_controllen = sizeof(cbuf);
            scmRc = qy_sys_recvmsg(dv[1], &rmsg, 0);
            if (scmRc >= 0) {
                for (struct cmsghdr *cm = CMSG_FIRSTHDR(&rmsg); cm; cm = CMSG_NXTHDR(&rmsg, cm)) {
                    if (cm->cmsg_level == SOL_SOCKET && cm->cmsg_type == SCM_SECURITY) {
                        size_t dlen = cm->cmsg_len > sizeof(struct cmsghdr)
                            ? (size_t)(cm->cmsg_len - sizeof(struct cmsghdr)) : 0;
                        scmSec = trimCopy(std::string(reinterpret_cast<const char *>(CMSG_DATA(cm)), dlen));
                    }
                }
            }
        }
        qy_sys_close(dv[0]);
        qy_sys_close(dv[1]);
    }

    bool lsmDiff = (!attrCur.empty() && !attrThr.empty() && attrCur != attrThr) ||
                   (!attrCur.empty() && !peerSec.empty() && attrCur != peerSec) ||
                   (!attrCur.empty() && !scmSec.empty() && attrCur != scmSec);
    if (lsmDiff) rain++;

    // 2. smaps_rollup vs smaps/maps 对账（防只删 maps/smaps 行不改 rollup）
    long rollupRc = 0, smapsRc = 0;
    uint64_t rollRssKb = 0, rollPssKb = 0, sumRssKb = 0, sumPssKb = 0;
    int mapLines = 0, smapHeaders = 0;
    bool smapsValid = false;
    for (int att = 0; att < 2; att++) {
        std::string maps = readRawFile("/proc/self/maps", 2 * 1024 * 1024);
        std::string rollup = readRawFileRc("/proc/self/smaps_rollup", rollupRc, 64 * 1024);
        std::string smaps = readRawFileRc("/proc/self/smaps", smapsRc, 8 * 1024 * 1024);
        mapLines = 0; smapHeaders = 0;
        rollRssKb = rollPssKb = sumRssKb = sumPssKb = 0;

        auto parseKb = [](const std::string &line, const char *key, uint64_t &acc) {
            size_t kl = strlen(key);
            if (line.compare(0, kl, key) == 0) {
                acc += strtoull(line.c_str() + kl, nullptr, 10);
                return true;
            }
            return false;
        };
        size_t p = 0;
        while (p < maps.size()) {
            size_t nl = maps.find('\n', p);
            if (nl == std::string::npos) { if (p < maps.size()) mapLines++; break; }
            if (nl > p) mapLines++;
            p = nl + 1;
        }
        p = 0;
        while (p < rollup.size()) {
            size_t nl = rollup.find('\n', p);
            std::string ln = (nl == std::string::npos) ? rollup.substr(p) : rollup.substr(p, nl - p);
            p = (nl == std::string::npos) ? rollup.size() : nl + 1;
            parseKb(ln, "Rss:", rollRssKb);
            parseKb(ln, "Pss:", rollPssKb);
        }
        p = 0;
        while (p < smaps.size()) {
            size_t nl = smaps.find('\n', p);
            std::string ln = (nl == std::string::npos) ? smaps.substr(p) : smaps.substr(p, nl - p);
            p = (nl == std::string::npos) ? smaps.size() : nl + 1;
            if (ln.empty()) continue;
            if (ln.find('-') != std::string::npos && ln.find(':') < 40 && ln.find(' ') < 25) {
                unsigned long long a = 0, b = 0;
                if (sscanf(ln.c_str(), "%llx-%llx", &a, &b) == 2) smapHeaders++;
            }
            parseKb(ln, "Rss:", sumRssKb);
            parseKb(ln, "Pss:", sumPssKb);
        }
        smapsValid = (rollupRc >= 0 && smapsRc >= 0 && smapHeaders > 0);
        if (!smapsValid) break;
        long long rssDiff = (long long)rollRssKb - (long long)sumRssKb;
        if (abs(mapLines - smapHeaders) <= 4 && llabs(rssDiff) < 16384LL) break;
        if (att == 0) usleep(5000);
    }
    bool rollupMismatch = false;
    if (smapsValid) {
        long long rssDiff = (long long)rollRssKb - (long long)sumRssKb;
        if (abs(mapLines - smapHeaders) > 8 || llabs(rssDiff) > 32768LL) {
            rollupMismatch = true;
            cloud++;
        }
    }

    // 3. clock_gettime vs 硬件计数器 cntvct_el0 自洽性
    uint64_t cntfrq = 0;
    asm volatile("mrs %0, cntfrq_el0" : "=r"(cntfrq));
    double minRatioErr = 999.0, lastMonoRatio = 1.0, lastRawRatio = 1.0;
    uint64_t lastHwNs = 0, lastMonoNs = 0, lastRawNs = 0;
    if (cntfrq > 0) {
        for (int tr = 0; tr < 2; tr++) {
            uint64_t c0 = 0, c1 = 0;
            struct timespec m0{}, m1{}, r0{}, r1{};
            asm volatile("isb; mrs %0, cntvct_el0" : "=r"(c0));
            qy_sys_clock_gettime(CLOCK_MONOTONIC, &m0);
            qy_sys_clock_gettime(CLOCK_MONOTONIC_RAW, &r0);
            usleep(25000);
            asm volatile("isb; mrs %0, cntvct_el0" : "=r"(c1));
            qy_sys_clock_gettime(CLOCK_MONOTONIC, &m1);
            qy_sys_clock_gettime(CLOCK_MONOTONIC_RAW, &r1);

            uint64_t dHw = (uint64_t)(((double)(c1 - c0) * 1000000000.0) / (double)cntfrq);
            uint64_t dMono = (uint64_t)((m1.tv_sec - m0.tv_sec) * 1000000000LL + (m1.tv_nsec - m0.tv_nsec));
            uint64_t dRaw  = (uint64_t)((r1.tv_sec - r0.tv_sec) * 1000000000LL + (r1.tv_nsec - r0.tv_nsec));
            if (dHw > 1000000ULL) {
                double rm = (double)dMono / (double)dHw;
                double rr = (double)dRaw / (double)dHw;
                double err = fabs(rm - 1.0) > fabs(rr - 1.0) ? fabs(rm - 1.0) : fabs(rr - 1.0);
                if (err < minRatioErr) {
                    minRatioErr = err;
                    lastMonoRatio = rm;
                    lastRawRatio = rr;
                    lastHwNs = dHw; lastMonoNs = dMono; lastRawNs = dRaw;
                }
            }
        }
        if (minRatioErr < 900.0 && minRatioErr > 0.50) {
            rain++;
        }
    }

    char det[768];
    snprintf(det, sizeof(det),
             "[LSM]\n  attr_cur='%s'\n  attr_thr='%s'\n  peersec='%s' (rc=%ld)\n  scm_sec='%s' (rc=%ld)\n  prev='%s'(%ld) exec='%s'(%ld) diff=%d\n"
             "[smaps_rollup]\n  valid=%d maps=%d smaps=%d rollup_rss=%lluKB sum_rss=%lluKB rollup_pss=%lluKB sum_pss=%lluKB mis=%d\n"
             "[HardwareClock (25ms)]\n  cntfrq=%llu hw=%lluns mono=%lluns(%.3fx) raw=%lluns(%.3fx)\n",
             attrCur.c_str(), attrThr.c_str(), peerSec.c_str(), peerRc, scmSec.c_str(), scmRc,
             attrPrev.c_str(), prevRc, attrExec.c_str(), execRc, lsmDiff ? 1 : 0,
             smapsValid ? 1 : 0, mapLines, smapHeaders,
             (unsigned long long)rollRssKb, (unsigned long long)sumRssKb,
             (unsigned long long)rollPssKb, (unsigned long long)sumPssKb, rollupMismatch ? 1 : 0,
             (unsigned long long)cntfrq, (unsigned long long)lastHwNs,
             (unsigned long long)lastMonoNs, lastMonoRatio,
             (unsigned long long)lastRawNs, lastRawRatio);
    item.detail = det;

    if (rain > 0) {
        item.weather = "RAIN";
        item.summary = "LSM 凭证不一致或 clock_gettime 与 cntvct_el0 硬件时钟明显背离！";
    } else if (cloud > 0) {
        item.weather = "CLOUD";
        item.summary = "smaps_rollup 与 maps/smaps 统计存在异常偏差";
    } else {
        char sum[192];
        snprintf(sum, sizeof(sum), "LSM(attr/peersec/scm)一致 · 时钟 mono=%.3fx raw=%.3fx · smaps对账通过",
                 lastMonoRatio, lastRawRatio);
        item.summary = sum;
    }
    return item;
}

// 9s. 高并发 kretprobe.maxactive 悬崖 + 70-FD getdents64 LRU 淘汰压测
static ProbeItem probeConcurrencyCliff(const std::string &watchPath) {
    ProbeItem item{"concurrency_cliff", "concurrency", "高并发 maxactive 悬崖 & 70-FD getdents64 压测", "SUN", "", ""};
    int rain = 0;

    std::string target = trimCopy(watchPath);
    if (target.empty() || target[0] != '/') target = "/system/etc/hosts";
    struct statx baseSx{};
    long rBase = qy_sys_statx(AT_FDCWD, target.c_str(), 0, STATX_BASIC_STATS, &baseSx);
    long hostsFd = qy_sys_openat(AT_FDCWD, target.c_str(), QY_O_PATH | O_CLOEXEC, 0);

    // 1. 64 线程屏障并发轰炸 statx / faccessat(su) / readlinkat
    struct BurstCtx {
        std::string target;
        int hostsFd;
        uint64_t baseIno;
        uint32_t baseMaj;
        uint32_t baseMin;
        bool checkStatx;
        std::atomic<int> ready{0};
        std::atomic<int> go{0};
        std::atomic<int> suLeaks{0};
        std::atomic<int> statLeaks{0};
        std::atomic<int> fdLeaks{0};
    } bctx{target, (int)hostsFd, baseSx.stx_ino, baseSx.stx_dev_major, baseSx.stx_dev_minor, (rBase == 0), 0, 0, 0, 0, 0};

    auto worker = [](void *arg) -> void * {
        auto *c = static_cast<BurstCtx *>(arg);
        c->ready.fetch_add(1, std::memory_order_release);
        while (!c->go.load(std::memory_order_acquire)) { sched_yield(); }
        char fdp[64], rl[256];
        if (c->hostsFd >= 0) snprintf(fdp, sizeof(fdp), "/proc/self/fd/%d", c->hostsFd);
        for (int it = 0; it < 40; it++) {
            if (qy_sys_faccessat(AT_FDCWD, "/system/bin/su", F_OK) == 0) {
                c->suLeaks.fetch_add(1, std::memory_order_relaxed);
            }
            if (c->checkStatx) {
                struct statx sx{};
                if (qy_sys_statx(AT_FDCWD, c->target.c_str(), 0, STATX_BASIC_STATS, &sx) == 0) {
                    if (sx.stx_ino != c->baseIno || sx.stx_dev_major != c->baseMaj || sx.stx_dev_minor != c->baseMin) {
                        c->statLeaks.fetch_add(1, std::memory_order_relaxed);
                    }
                } else {
                    c->statLeaks.fetch_add(1, std::memory_order_relaxed);
                }
            }
            if (c->hostsFd >= 0) {
                long n = qy_sys_readlinkat(AT_FDCWD, fdp, rl, sizeof(rl) - 1);
                if (n > 0) {
                    rl[n] = '\0';
                    if (strstr(rl, "/data/") || strstr(rl, "modules")) {
                        c->fdLeaks.fetch_add(1, std::memory_order_relaxed);
                    }
                }
            }
        }
        return nullptr;
    };

    constexpr int kBurstThreads = 64;
    pthread_t ths[kBurstThreads]{};
    int started = 0;
    for (int i = 0; i < kBurstThreads; i++) {
        if (pthread_create(&ths[i], nullptr, worker, &bctx) == 0) started++;
    }
    while (bctx.ready.load(std::memory_order_acquire) < started) { sched_yield(); }
    bctx.go.store(1, std::memory_order_release);
    for (int i = 0; i < started; i++) pthread_join(ths[i], nullptr);
    __android_log_print(ANDROID_LOG_INFO, "QY", "concurrency_cliff part1 done (su=%d st=%d fd=%d)",
                        bctx.suLeaks.load(), bctx.statLeaks.load(), bctx.fdLeaks.load());
    if (hostsFd >= 0) qy_sys_close((int)hostsFd);

    int suL = bctx.suLeaks.load(), stL = bctx.statLeaks.load(), fdL = bctx.fdLeaks.load();
    if (suL > 0 || stL > 0 || fdL > 0) rain++;

    // 2. 70-FD 并发 getdents64 交错压测 (专抓 RS_GD_STATE_SLOTS=64 LRU 挤出)
    std::string dirTarget = "/system/etc";
    {
        size_t sl = target.rfind('/');
        if (sl != std::string::npos && sl > 0) dirTarget = target.substr(0, sl);
    }
    constexpr int kDirFds = 70;
    int dfds[kDirFds];
    for (int i = 0; i < kDirFds; i++) {
        dfds[i] = (int)qy_sys_openat(AT_FDCWD, dirTarget.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0);
    }

    int gdMismatch = 0;
    int gdLoopActive = 0;
    size_t baseCnt = 0;
    if (dfds[0] >= 0) {
        std::vector<std::map<std::string, int>> perFdNames(kDirFds);
        bool done[kDirFds]{};
        int active = 0;
        for (int i = 0; i < kDirFds; i++) {
            if (dfds[i] >= 0) active++;
            else done[i] = true;
        }
        char dbuf[1024];
        for (int round = 0; active > 0 && round < 4096; round++) {
            for (int i = 0; i < kDirFds; i++) {
                if (done[i]) continue;
                long nr = qy_sys_getdents64(dfds[i], dbuf, sizeof(dbuf));
                if (nr <= 0) {
                    done[i] = true;
                    active--;
                    continue;
                }
                long bp = 0;
                while (bp < nr) {
                    struct qy_de64 { uint64_t d_ino; int64_t d_off; unsigned short d_reclen; unsigned char d_type; char d_name[1]; };
                    auto *de = reinterpret_cast<qy_de64 *>(dbuf + bp);
                    if (de->d_reclen < 20 || bp + de->d_reclen > nr) break;
                    perFdNames[i][std::string(de->d_name)]++;
                    bp += de->d_reclen;
                }
            }
        }
        if (active > 0) {
            gdLoopActive = active;
            gdMismatch++;
        }
        baseCnt = perFdNames[0].size();
        for (int i = 0; i < kDirFds; i++) {
            if (dfds[i] < 0) continue;
            if (perFdNames[i] != perFdNames[0]) {
                gdMismatch++;
                break;
            }
            for (const auto &kv : perFdNames[i]) {
                if (kv.second != 1) {
                    gdMismatch++;
                    break;
                }
            }
            if (gdMismatch > 0) break;
        }
    }
    for (int i = 0; i < kDirFds; i++) {
        if (dfds[i] >= 0) qy_sys_close(dfds[i]);
    }
    if (gdMismatch > 0) rain++;

    char det[384];
    snprintf(det, sizeof(det),
             "64线程x40轮 (%s): su_leak=%d statx_leak=%d fd_leak=%d\n"
             "70-FD 交错 getdents64 (%s): base_entries=%zu mismatch=%d stuck_fds=%d\n",
             target.c_str(), suL, stL, fdL, dirTarget.c_str(), baseCnt, gdMismatch, gdLoopActive);
    item.detail = det;

    if (rain > 0) {
        item.weather = "RAIN";
        item.summary = "并发压测暴露漏勾或状态槽溢出 (su=" + std::to_string(suL) +
                       ", statx=" + std::to_string(stL) +
                       ", fd=" + std::to_string(fdL) +
                       ", gd70=" + std::to_string(gdMismatch) + ")！";
    } else {
        item.summary = "64线程并发轰炸与 70-FD 交错 getdents64 (" + std::to_string(baseCnt) + " 项) 零漏检";
    }
    return item;
}


static void qyReportStep(JNIEnv *env, jclass cls, const char *name) {
    __android_log_print(ANDROID_LOG_INFO, "QY", "START %s", name);
    if (!cls) return;
    jmethodID mid = env->GetStaticMethodID(cls, "reportStep", "(Ljava/lang/String;)V");
    if (!mid) {
        if (env->ExceptionCheck()) env->ExceptionClear();
        return;
    }
    jstring js = env->NewStringUTF(name);
    if (js) {
        env->CallStaticVoidMethod(cls, mid, js);
        if (env->ExceptionCheck()) env->ExceptionClear();
        env->DeleteLocalRef(js);
    }
}

static jstring runNativeAuditImpl(JNIEnv *env, jclass cls, jintArray watchUidsArr, jstring dataDirStr, jstring extDirStr, jstring watchPathStr, jboolean compatModeJ) {
    bool compatMode = (compatModeJ == JNI_TRUE);
    std::string watchPath;
    if (watchPathStr) {
        const char *utf = env->GetStringUTFChars(watchPathStr, nullptr);
        if (utf) { watchPath = utf; env->ReleaseStringUTFChars(watchPathStr, utf); }
    }
    std::string extDir;
    if (extDirStr) {
        const char *utf = env->GetStringUTFChars(extDirStr, nullptr);
        if (utf) {
            extDir = utf;
            env->ReleaseStringUTFChars(extDirStr, utf);
        }
    }
    std::string dataDir;
    if (dataDirStr) {
        const char *utf = env->GetStringUTFChars(dataDirStr, nullptr);
        if (utf) {
            dataDir = utf;
            env->ReleaseStringUTFChars(dataDirStr, utf);
        }
    }
    std::vector<int> watchUids;
    if (watchUidsArr) {
        jsize len = env->GetArrayLength(watchUidsArr);
        if (len > 0) {
            std::vector<jint> tmp((size_t)len);
            env->GetIntArrayRegion(watchUidsArr, 0, len, tmp.data());
            for (jint v : tmp) watchUids.push_back((int)v);
        }
    }

    std::vector<ProbeItem> items;
    auto runOne = [&](const char *name, ProbeItem &&res) {
        __android_log_print(ANDROID_LOG_INFO, "QY", "DONE  %s (%s)", name, res.weather.c_str());
        items.push_back(std::move(res));
    };
    qyReportStep(env, cls, "svc_vs_libc");          runOne("svc_vs_libc", probeSvcVsLibc());
    qyReportStep(env, cls, "vfs_canon_fd");         runOne("vfs_canon_fd", probeVfsIntegrity());
    qyReportStep(env, cls, "mount_scan");           runOne("mount_scan", probeMounts());
    qyReportStep(env, cls, "selinux_audit");        runOne("selinux_audit", probeSelinux());
    qyReportStep(env, cls, "su_uid_zw");            runOne("su_uid_zw", probeSuUidAndZw(watchUids));
    qyReportStep(env, cls, "prop_integrity");       runOne("prop_integrity", probePropIntegrity());
    qyReportStep(env, cls, "mem_maps_elf");         runOne("mem_maps_elf", probeMapsAndHiddenElf(dataDir));
    qyReportStep(env, cls, "native_inline_hook");   runOne("native_inline_hook", probeNativeHooks(env, compatMode));
    qyReportStep(env, cls, "syscall_matrix");       runOne("syscall_matrix", probeSyscallTiming());
    qyReportStep(env, cls, "stat_sidechannel");     runOne("stat_sidechannel", probeStatSideChannel());
    qyReportStep(env, cls, "vfs_edge_cases");       runOne("vfs_edge_cases", probeVfsEdgeCases(watchPath));
    qyReportStep(env, cls, "zw_behavior");          runOne("zw_behavior", probeZwBehavior(extDir));
    qyReportStep(env, cls, "proc_environ");         runOne("proc_environ", probeProcEnviron());
    qyReportStep(env, cls, "linker_audit");         runOne("linker_audit", probeLinkerIntegrity());
    qyReportStep(env, cls, "elf_text_integrity");   runOne("elf_text_integrity", probeElfTextIntegrity(compatMode));
    qyReportStep(env, cls, "fs_ro_path_audit");     runOne("fs_ro_path_audit", probeFsRoAndPath());
    qyReportStep(env, cls, "net_unix_proc");        runOne("net_unix_proc", probeNetUnixProc());
    qyReportStep(env, cls, "selinux_xattr");        runOne("selinux_xattr", probeSelinuxXattr(dataDir));
    qyReportStep(env, cls, "mnt_id_audit");         runOne("mnt_id_audit", probeMntIdAudit());
    qyReportStep(env, cls, "openat2_audit");        runOne("openat2_audit", probeOpenat2Audit());
    qyReportStep(env, cls, "susfs_mnt_thread");     runOne("susfs_mnt_thread", probeSusfsMntThread());
    qyReportStep(env, cls, "uname_maps_audit");     runOne("uname_maps_audit", probeUnameAndMapsConsistency());
    qyReportStep(env, cls, "cpu_spoof_audit");      runOne("cpu_spoof_audit", probeCpuSpoofAudit());
    qyReportStep(env, cls, "fdinfo_audit");         runOne("fdinfo_audit", probeFdinfoAudit(watchPath));
    qyReportStep(env, cls, "vfs_dataflow_audit");   runOne("vfs_dataflow_audit", probeVfsDataflow(dataDir, watchPath));
    qyReportStep(env, cls, "zw_syscall_matrix");    runOne("zw_syscall_matrix", probeZwSyscallAndCasefold(extDir));
    qyReportStep(env, cls, "statmount_audit");      runOne("statmount_audit", probeStatmountAudit());
    qyReportStep(env, cls, "lsm_clock_rollup");     runOne("lsm_clock_rollup", probeLsmClockRollupAudit());
    qyReportStep(env, cls, "concurrency_cliff");    runOne("concurrency_cliff", probeConcurrencyCliff(watchPath));

    std::string json = "[";
    for (size_t i = 0; i < items.size(); i++) {
        if (i > 0) json += ",";
        const auto &it = items[i];
        json += "{\"id\":\"" + jsonEscape(it.id) + "\","
                "\"category\":\"" + jsonEscape(it.category) + "\","
                "\"title\":\"" + jsonEscape(it.title) + "\","
                "\"weather\":\"" + jsonEscape(it.weather) + "\","
                "\"summary\":\"" + jsonEscape(it.summary) + "\","
                "\"detail\":\"" + jsonEscape(it.detail) + "\"}";
    }
    json += "]";
    return env->NewStringUTF(json.c_str());
}

extern "C" JNIEXPORT jstring JNICALL
Java_qy_android_test_NativeProbe_runNativeAudit(JNIEnv *env, jclass cls, jintArray watchUidsArr, jstring dataDirStr, jstring extDirStr, jstring watchPathStr) {
    return runNativeAuditImpl(env, cls, watchUidsArr, dataDirStr, extDirStr, watchPathStr, JNI_FALSE);
}

extern "C" JNIEXPORT jstring JNICALL
Java_qy_android_test_NativeProbe_runNativeAuditEx(JNIEnv *env, jclass cls, jintArray watchUidsArr, jstring dataDirStr, jstring extDirStr, jstring watchPathStr, jboolean compatMode) {
    return runNativeAuditImpl(env, cls, watchUidsArr, dataDirStr, extDirStr, watchPathStr, compatMode);
}

extern "C" JNIEXPORT jstring JNICALL
Java_qy_android_test_NativeProbe_runSelinuxOracle(JNIEnv *env, jclass) {
    std::string attrCur = trimCopy(readRawFile("/proc/self/attr/current", 256));
    std::string enf = trimCopy(readRawFile("/sys/fs/selinux/enforce", 32));

    uint32_t seVer = 0, seEnf = 0, seSeq = 0, sePload = 0;
    bool haveStatus = false;
    {
        long fd = qy_sys_openat(AT_FDCWD, "/sys/fs/selinux/status", O_RDONLY | O_CLOEXEC, 0);
        if (fd >= 0) {
            uint32_t vals[4]{};
            if (qy_sys_read((int)fd, vals, sizeof(vals)) >= 16) {
                haveStatus = true;
                seVer = vals[0];
                seSeq = vals[1];
                seEnf = vals[2];
                sePload = vals[3];
            }
            qy_sys_close((int)fd);
        }
    }

    auto testCtx = [](const char *ctx, long &outRc, int &outErr) {
        long fd = qy_sys_openat(AT_FDCWD, "/sys/fs/selinux/context", O_WRONLY | O_CLOEXEC, 0);
        if (fd < 0) { outRc = fd; outErr = (int)(-fd); return; }
        long w = qy_sys_write((int)fd, ctx, strlen(ctx));
        qy_sys_close((int)fd);
        outRc = w;
        outErr = (w < 0) ? (int)(-w) : 0;
    };

    // 提取自身不带 MLS 类别的基准上下文作正对照
    std::string selfBaseCtx = attrCur;
    {
        size_t c1 = selfBaseCtx.find(':');
        size_t c2 = (c1 != std::string::npos) ? selfBaseCtx.find(':', c1 + 1) : std::string::npos;
        size_t c3 = (c2 != std::string::npos) ? selfBaseCtx.find(':', c2 + 1) : std::string::npos;
        size_t c4 = (c3 != std::string::npos) ? selfBaseCtx.find(':', c3 + 1) : std::string::npos;
        if (c4 != std::string::npos) selfBaseCtx = selfBaseCtx.substr(0, c4);
    }

    long pos1Rc = -1, pos2Rc = -1, negRc = -1;
    int pos1Err = 0, pos2Err = 0, negErr = 0;
    testCtx(selfBaseCtx.c_str(), pos1Rc, pos1Err);
    testCtx("u:object_r:system_file:s0", pos2Rc, pos2Err);
    testCtx("u:object_r:qy_nonexist_probe_9x:s0", negRc, negErr);
    bool ctxOracleValid = (pos1Rc > 0 && pos2Rc > 0 && negRc < 0 && negErr == EINVAL);

    const char *watchTypes[] = {
        "u:r:ksu:s0",
        "u:r:magisk:s0",
        "u:r:apatch:s0",
        "u:r:rs_core:s0",
        "u:object_r:zygisk_file:s0",
        "u:object_r:xposed_file:s0",
        "u:object_r:xposed_data:s0",
        "u:object_r:ksu_file:s0",
        "u:object_r:magisk_file:s0",
        "u:object_r:apatch_file:s0",
        "u:r:zygisk:s0",
        "u:r:lsposed:s0",
        "u:r:riru:s0"
    };
    int ctxHits = 0;
    std::string ctxLog;
    for (const char *wt : watchTypes) {
        long rc = 0; int err = 0;
        testCtx(wt, rc, err);
        char line[160];
        snprintf(line, sizeof(line), "%s -> rc=%ld err=%d\n", wt, rc, err);
        ctxLog += line;
        if (ctxOracleValid && rc > 0) ctxHits++;
    }

    // compute_av (/sys/fs/selinux/access) 探测
    auto queryAccess = [](const char *scon, const char *tcon, int cls,
                          uint32_t &allow, uint32_t &decided, uint32_t &aa,
                          uint32_t &ad, uint32_t &seqno, long &outRc) {
        allow = decided = aa = ad = seqno = 0;
        if (cls <= 0) { outRc = -EINVAL; return false; }
        long fd = qy_sys_openat(AT_FDCWD, "/sys/fs/selinux/access", O_RDWR | O_CLOEXEC, 0);
        if (fd < 0) { outRc = fd; return false; }
        char req[256];
        int rlen = snprintf(req, sizeof(req), "%s %s %d", scon, tcon, cls);
        long w = qy_sys_write((int)fd, req, (size_t)rlen);
        if (w <= 0) { outRc = w; qy_sys_close((int)fd); return false; }
        char resp[256]{};
        long r = qy_sys_read((int)fd, resp, sizeof(resp) - 1);
        qy_sys_close((int)fd);
        if (r <= 0) { outRc = r; return false; }
        uint32_t flg = 0;
        outRc = r;
        return sscanf(resp, "%x %x %x %x %u %x", &allow, &decided, &aa, &ad, &seqno, &flg) == 6;
    };

    int clsProc = readSelinuxClassIdx("process");
    int clsProc2 = readSelinuxClassIdx("process2");
    int clsFile = readSelinuxClassIdx("file");
    int clsCap = readSelinuxClassIdx("capability");
    int clsSvc = readSelinuxClassIdx("service_manager");
    int clsFs = readSelinuxClassIdx("filesystem");

    uint32_t bitExecmem = readSelinuxPermBit("process", "execmem");
    uint32_t bitProcTrans = readSelinuxPermBit("process", "transition");
    uint32_t bitSetCur = readSelinuxPermBit("process", "setcurrent");
    uint32_t bitNosuid = readSelinuxPermBit("process2", "nosuid_transition");
    uint32_t bitFileRead = readSelinuxPermBit("file", "read");
    uint32_t bitFileOpen = readSelinuxPermBit("file", "open");
    uint32_t bitFileGetattr = readSelinuxPermBit("file", "getattr");
    uint32_t bitFileMap = readSelinuxPermBit("file", "map");
    uint32_t bitSysChroot = readSelinuxPermBit("capability", "sys_chroot");
    uint32_t bitFsAssoc = readSelinuxPermBit("filesystem", "associate");
    (void)clsSvc;

    struct AvProbe {
        const char *label;
        const char *scon;
        const char *tcon;
        int cls;
        uint32_t checkBit;
    };
    AvProbe avList[] = {
        {"shell->su:transition", "u:r:shell:s0", "u:r:su:s0", clsProc, bitProcTrans},
        {"shell->self:setcurrent", "u:r:shell:s0", "u:r:shell:s0", clsProc, bitSetCur},
        {"su->adb_data_file:read", "u:r:su:s0", "u:object_r:adb_data_file:s0", clsFile, bitFileRead},
        {"rootfs->tmpfs:associate", "u:object_r:rootfs:s0", "u:object_r:tmpfs:s0", clsFs, bitFsAssoc},
        {"system_server->self:execmem", "u:r:system_server:s0", "u:r:system_server:s0", clsProc, bitExecmem},
        {"zygote->self:sys_chroot", "u:r:zygote:s0", "u:r:zygote:s0", clsCap, bitSysChroot},
        {"zygote->adb_data_file:read", "u:r:zygote:s0", "u:object_r:adb_data_file:s0", clsFile, bitFileRead},
        {"artd->dex2oat:nosuid_trans", "u:r:artd:s0", "u:r:dex2oat:s0", clsProc2, bitNosuid}
    };

    bool accessReadable = false;
    int avHits = 0;
    uint32_t avMaxSeq = 0;
    std::string avLog;
    for (const auto &av : avList) {
        uint32_t al = 0, dec = 0, aa = 0, ad = 0, seqno = 0;
        long rc = 0;
        bool ok = queryAccess(av.scon, av.tcon, av.cls, al, dec, aa, ad, seqno, rc);
        if (ok) {
            accessReadable = true;
            if (seqno > avMaxSeq) avMaxSeq = seqno;
            bool hit = (av.checkBit != 0) && ((al & av.checkBit) != 0);
            if (hit) avHits++;
            char line[224];
            snprintf(line, sizeof(line), "%s: allow=0x%x bit=0x%x hit=%d seq=%u\n",
                     av.label, al, av.checkBit, hit ? 1 : 0, seqno);
            avLog += line;
        } else {
            char line[160];
            snprintf(line, sizeof(line), "%s: unavail(rc=%ld cls=%d)\n", av.label, rc, av.cls);
            avLog += line;
        }
    }

    // 反向检查：原厂必有的基础权限若被抹成 0，抓出“过度掩码”破绽
    int stripHits = 0;
    std::string stripLog;
    {
        uint32_t al = 0, dec = 0, aa = 0, ad = 0, seqno = 0;
        long rc = 0;
        if (queryAccess("u:r:init:s0", "u:object_r:system_lib_file:s0", clsFile, al, dec, aa, ad, seqno, rc)) {
            uint32_t mustBits = bitFileRead | bitFileOpen | bitFileGetattr | bitFileMap;
            bool missing = (mustBits != 0) && ((al & mustBits) != mustBits);
            if (missing) stripHits++;
            char l[224];
            snprintf(l, sizeof(l), "init->system_lib_file:base(r/o/g/m): allow=0x%x must=0x%x strip=%d\n",
                     al, mustBits, missing ? 1 : 0);
            stripLog += l;
        }
        if (queryAccess("u:r:zygote:s0", "u:object_r:system_lib_file:s0", clsFile, al, dec, aa, ad, seqno, rc)) {
            uint32_t mustBits = bitFileRead | bitFileOpen | bitFileGetattr;
            bool missing = (mustBits != 0) && ((al & mustBits) != mustBits);
            if (missing) stripHits++;
            char l[224];
            snprintf(l, sizeof(l), "zygote->system_lib_file:base(r/o/g): allow=0x%x must=0x%x strip=%d\n",
                     al, mustBits, missing ? 1 : 0);
            stripLog += l;
        }
    }

    char hdr[320];
    snprintf(hdr, sizeof(hdr),
             "attr='%s' enf='%s' status=(ok=%d enf=%u seq=%u pload=%u)\n"
             "ctxOracleValid=%d (pos1=%ld pos2=%ld neg=%ld/%d)\n"
             "accessReadable=%d avMaxSeq=%u\n",
             attrCur.c_str(), enf.c_str(), haveStatus ? 1 : 0, seEnf, seSeq, sePload,
             ctxOracleValid ? 1 : 0, pos1Rc, pos2Rc, negRc, negErr,
             accessReadable ? 1 : 0, avMaxSeq);

    std::string weather = "SUN";
    std::string summary;
    bool seqSplit = (haveStatus && accessReadable && avMaxSeq > 0 && ((sePload == 0 && avMaxSeq > 1) || (sePload > 0 && sePload != avMaxSeq)));
    if ((!enf.empty() && enf[0] == '0') || (haveStatus && seEnf == 0)) {
        weather = "RAIN";
        summary = "SELinux 处于 Permissive！";
    } else if (ctxHits > 0 || avHits > 0 || stripHits > 0 || seqSplit) {
        weather = "RAIN";
        summary = "Oracle 捕获异常: ctxHits=" + std::to_string(ctxHits) +
                  " avHits=" + std::to_string(avHits) +
                  " stripHits=" + std::to_string(stripHits) +
                  (seqSplit ? " seqSplit=1" : "");
    } else if (haveStatus && sePload > 0) {
        weather = "CLOUD";
        summary = "SELinux Enforcing，但 policyload=" + std::to_string(sePload) + " (存在运行时重载策略)";
    } else if (!ctxOracleValid && !accessReadable) {
        weather = "CLOUD";
        summary = "当前进程对 selinuxfs 对照实验未通过 (pos1=" + std::to_string(pos1Rc) + ")";
    } else {
        summary = "Oracle 双对照有效 (ctx=" + std::to_string(ctxOracleValid) +
                  " av=" + std::to_string(accessReadable) + ")，未见新增域或权限泄露";
    }

    ScopedCpuPin sePin;

    // 4a. /sys/fs/selinux/status mmap vs read 交叉核对
    bool statusMmapDiff = false;
    std::string statusMmapLog;
    {
        long sfd = qy_sys_openat(AT_FDCWD, "/sys/fs/selinux/status", O_RDONLY | O_CLOEXEC, 0);
        if (sfd >= 0 && haveStatus) {
            void *mp = mmap(nullptr, 4096, PROT_READ, MAP_SHARED, (int)sfd, 0);
            if (mp != MAP_FAILED) {
                volatile uint32_t *mv = reinterpret_cast<volatile uint32_t *>(mp);
                uint32_t mVer = mv[0], mSeq = mv[1], mEnf = mv[2], mPload = mv[3];
                munmap(mp, 4096);
                statusMmapDiff = (mVer != seVer || mEnf != seEnf || mPload != sePload || (mSeq != seSeq && (mSeq & 1) == 0));
                char mb[192];
                snprintf(mb, sizeof(mb), "mmap=(ver=%u seq=%u enf=%u pload=%u) read=(ver=%u seq=%u enf=%u pload=%u) diff=%d\n",
                         mVer, mSeq, mEnf, mPload, seVer, seSeq, seEnf, sePload, statusMmapDiff ? 1 : 0);
                statusMmapLog = mb;
            } else {
                statusMmapLog = "mmap failed\n";
            }
            qy_sys_close((int)sfd);
        } else {
            statusMmapLog = "unavailable\n";
        }
    }

    // 4b. /sys/fs/selinux/context 变体边界矩阵 (\n / NUL / 空格 / MLS)
    auto testCtxLen = [](const char *ctx, size_t len, long &outRc, int &outErr) {
        long fd = qy_sys_openat(AT_FDCWD, "/sys/fs/selinux/context", O_WRONLY | O_CLOEXEC, 0);
        if (fd < 0) { outRc = fd; outErr = (int)(-fd); return; }
        long w = qy_sys_write((int)fd, ctx, len);
        qy_sys_close((int)fd);
        outRc = w;
        outErr = (w < 0) ? (int)(-w) : 0;
    };
    int variantHits = 0;
    std::string variantLog;
    if (ctxOracleValid) {
        struct CtxVar {
            const char *label;
            const char *base;
            size_t baseLen;
            const char *target;
            size_t targetLen;
        };
        const CtxVar vars[] = {
            {"rs_core+LF",      "u:object_r:qy_nonexist_probe_9x:s0\n",    35, "u:r:rs_core:s0\n",              15},
            {"rs_core+NUL",     "u:object_r:qy_nonexist_probe_9x:s0\0",    35, "u:r:rs_core:s0\0",              15},
            {"rs_core+MLS",     "u:object_r:qy_nonexist_probe_9x:s0:c512",  39, "u:r:rs_core:s0:c512",            19},
            {"rs_core+trailSP", "u:object_r:qy_nonexist_probe_9x:s0 ",      35, "u:r:rs_core:s0 ",                15},
            {"rs_core+leadSP",  " u:object_r:qy_nonexist_probe_9x:s0",      35, " u:r:rs_core:s0",                15},
            {"zygisk_f+LF",     "u:object_r:qy_nonexist_probe_9x:s0\n",    35, "u:object_r:zygisk_file:s0\n",   26},
            {"zygisk_f+NUL",    "u:object_r:qy_nonexist_probe_9x:s0\0",    35, "u:object_r:zygisk_file:s0\0",   26},
            {"zygisk_f+MLS",    "u:object_r:qy_nonexist_probe_9x:s0:c512",  39, "u:object_r:zygisk_file:s0:c512", 30},
            {"rs_core(no_s0)",  "u:object_r:qy_nonexist_probe_9x",          31, "u:r:rs_core",                    11}
        };
        for (const auto &v : vars) {
            long brc = 0, trc = 0; int berr = 0, terr = 0;
            testCtxLen(v.base, v.baseLen, brc, berr);
            testCtxLen(v.target, v.targetLen, trc, terr);
            bool bad = (trc > 0) || (berr != 0 && terr != berr && terr != EACCES);
            if (bad) variantHits++;
            char l[192];
            snprintf(l, sizeof(l), "%-16s base=(%ld/%d) tgt=(%ld/%d)%s\n",
                     v.label, brc, berr, trc, terr, bad ? "  <-- [异常]" : "");
            variantLog += l;
        }
    } else {
        variantLog = "skip (ctxOracleValid=0)\n";
    }

    // 4c. selinuxfs 多接口隐藏类型穿透测试 (access / create / relabel / member / user)
    auto txNode = [](const char *node, const char *req, long &outRc, int &outErr) {
        long fd = qy_sys_openat(AT_FDCWD, node, O_RDWR | O_CLOEXEC, 0);
        if (fd < 0) { outRc = fd; outErr = (int)(-fd); return; }
        long w = qy_sys_write((int)fd, req, strlen(req));
        qy_sys_close((int)fd);
        outRc = w;
        outErr = (w < 0) ? (int)(-w) : 0;
    };
    int txHits = 0;
    std::string txLog;
    bool createOracleValid = false;
    std::string reqCreateBase, reqCreateRs, reqCreateZf;
    std::string reqAvBase, reqAvRs, reqAvZf;
    {
        char buf1[256], buf2[256], buf3[256], bufP[256];
        // access (直接传入隐藏类型!)
        snprintf(bufP, sizeof(bufP), "%s u:object_r:system_file:s0 %d", selfBaseCtx.c_str(), clsFile);
        snprintf(buf1, sizeof(buf1), "%s u:object_r:qy_nonexist_probe_9x:s0 %d", selfBaseCtx.c_str(), clsFile);
        snprintf(buf2, sizeof(buf2), "%s u:r:rs_core:s0 %d", selfBaseCtx.c_str(), clsProc);
        snprintf(buf3, sizeof(buf3), "%s u:object_r:zygisk_file:s0 %d", selfBaseCtx.c_str(), clsFile);
        reqAvBase = buf1; reqAvRs = buf2; reqAvZf = buf3;
        if (accessReadable) {
            long prc = 0, brc = 0, r1 = 0, r2 = 0; int pe = 0, be = 0, e1 = 0, e2 = 0;
            txNode("/sys/fs/selinux/access", bufP, prc, pe);
            txNode("/sys/fs/selinux/access", buf1, brc, be);
            txNode("/sys/fs/selinux/access", buf2, r1, e1);
            txNode("/sys/fs/selinux/access", buf3, r2, e2);
            bool b1 = (r1 > 0) || (be != 0 && e1 != be && e1 != EACCES);
            bool b2 = (r2 > 0) || (be != 0 && e2 != be && e2 != EACCES);
            if (b1) txHits++;
            if (b2) txHits++;
            char l[256];
            snprintf(l, sizeof(l), "access  pos=(%ld/%d) base=(%ld/%d) rs_core=(%ld/%d)%s zf=(%ld/%d)%s\n",
                     prc, pe, brc, be, r1, e1, b1 ? "*" : "", r2, e2, b2 ? "*" : "");
            txLog += l;
        }
        // create / relabel / member
        const char *nodes[3] = {"/sys/fs/selinux/create", "/sys/fs/selinux/relabel", "/sys/fs/selinux/member"};
        const char *names[3] = {"create ", "relabel", "member "};
        for (int ni = 0; ni < 3; ni++) {
            snprintf(bufP, sizeof(bufP), "%s u:object_r:system_file:s0 %d", selfBaseCtx.c_str(), clsFile);
            snprintf(buf1, sizeof(buf1), "%s u:object_r:qy_nonexist_probe_9x:s0 %d", selfBaseCtx.c_str(), clsFile);
            snprintf(buf2, sizeof(buf2), "%s u:r:rs_core:s0 %d", selfBaseCtx.c_str(), clsProc);
            snprintf(buf3, sizeof(buf3), "%s u:object_r:zygisk_file:s0 %d", selfBaseCtx.c_str(), clsFile);
            if (ni == 0) { reqCreateBase = buf1; reqCreateRs = buf2; reqCreateZf = buf3; }
            long prc = 0, brc = 0, r1 = 0, r2 = 0; int pe = 0, be = 0, e1 = 0, e2 = 0;
            txNode(nodes[ni], bufP, prc, pe);
            txNode(nodes[ni], buf1, brc, be);
            txNode(nodes[ni], buf2, r1, e1);
            txNode(nodes[ni], buf3, r2, e2);
            bool valid = (prc > 0 && brc < 0 && be == EINVAL);
            if (ni == 0 && valid) createOracleValid = true;
            bool b1 = valid && ((r1 > 0) || (e1 != be && e1 != EACCES));
            bool b2 = valid && ((r2 > 0) || (e2 != be && e2 != EACCES));
            if (b1) txHits++;
            if (b2) txHits++;
            char l[256];
            snprintf(l, sizeof(l), "%s valid=%d pos=(%ld/%d) base=(%ld/%d) rs_core=(%ld/%d)%s zf=(%ld/%d)%s\n",
                     names[ni], valid ? 1 : 0, prc, pe, brc, be, r1, e1, b1 ? "*" : "", r2, e2, b2 ? "*" : "");
            txLog += l;
        }
        // validatetrans (KernelSU / KernelPatch selinux_hide 未钩该节点)
        {
            std::string pReq = selfBaseCtx + " " + selfBaseCtx + " " + std::to_string(clsFile) + " " + selfBaseCtx;
            std::string bReq = selfBaseCtx + " u:object_r:qy_nonexist_probe_9x:s0 " + std::to_string(clsFile) + " " + selfBaseCtx;
            std::string rReq = "u:r:rs_core:s0 u:r:rs_core:s0 " + std::to_string(clsProc) + " u:r:rs_core:s0";
            std::string kReq = "u:r:ksu:s0 u:r:ksu:s0 " + std::to_string(clsProc) + " u:r:ksu:s0";
            long prc = 0, brc = 0, r1 = 0, r2 = 0; int pe = 0, be = 0, e1 = 0, e2 = 0;
            txNode("/sys/fs/selinux/validatetrans", pReq.c_str(), prc, pe);
            txNode("/sys/fs/selinux/validatetrans", bReq.c_str(), brc, be);
            txNode("/sys/fs/selinux/validatetrans", rReq.c_str(), r1, e1);
            txNode("/sys/fs/selinux/validatetrans", kReq.c_str(), r2, e2);
            bool valid = (prc >= 0 && brc < 0 && be == EINVAL);
            bool b1 = valid && ((r1 >= 0) || (e1 != be && e1 != EACCES));
            bool b2 = valid && ((r2 >= 0) || (e2 != be && e2 != EACCES));
            if (b1) txHits++;
            if (b2) txHits++;
            char l[288];
            snprintf(l, sizeof(l), "vtrans  valid=%d pos=(%ld/%d) base=(%ld/%d) rs_core=(%ld/%d)%s ksu=(%ld/%d)%s\n",
                     valid ? 1 : 0, prc, pe, brc, be, r1, e1, b1 ? "*" : "", r2, e2, b2 ? "*" : "");
            txLog += l;
        }
        // user
        {
            snprintf(bufP, sizeof(bufP), "%s u", selfBaseCtx.c_str());
            snprintf(buf1, sizeof(buf1), "u:object_r:qy_nonexist_probe_9x:s0 u");
            snprintf(buf2, sizeof(buf2), "u:r:rs_core:s0 u");
            long prc = 0, brc = 0, r1 = 0; int pe = 0, be = 0, e1 = 0;
            txNode("/sys/fs/selinux/user", bufP, prc, pe);
            txNode("/sys/fs/selinux/user", buf1, brc, be);
            txNode("/sys/fs/selinux/user", buf2, r1, e1);
            bool valid = (prc > 0 && brc < 0 && be == EINVAL);
            bool b1 = valid && ((r1 > 0) || (e1 != be && e1 != EACCES));
            if (b1) txHits++;
            char l[224];
            snprintf(l, sizeof(l), "user    valid=%d pos=(%ld/%d) base=(%ld/%d) rs_core=(%ld/%d)%s\n",
                     valid ? 1 : 0, prc, pe, brc, be, r1, e1, b1 ? "*" : "");
            txLog += l;
        }
        if (accessReadable) {
            std::string sp260(260, ' ');
            std::string sp300(300, ' ');
            std::string pad400(400, 'A');
            auto runBypassCheck = [&](const char *tag, const std::string &posReq,
                                      const std::string &baseReq, const std::string &rsReq,
                                      const std::string &zfReq) {
                long prc = 0, brc = 0, r1 = 0, r2 = 0;
                int pe = 0, be = 0, e1 = 0, e2 = 0;
                txNode("/sys/fs/selinux/access", posReq.c_str(), prc, pe);
                txNode("/sys/fs/selinux/access", baseReq.c_str(), brc, be);
                txNode("/sys/fs/selinux/access", rsReq.c_str(), r1, e1);
                txNode("/sys/fs/selinux/access", zfReq.c_str(), r2, e2);
                bool valid = (prc > 0 && brc < 0 && be == EINVAL);
                bool b1 = valid && ((r1 > 0) || (e1 != be && e1 != EACCES));
                bool b2 = valid && ((r2 > 0) || (e2 != be && e2 != EACCES));
                if (b1) txHits++;
                if (b2) txHits++;
                char l[288];
                snprintf(l, sizeof(l), "%-14s v=%d pos=(%ld/%d) base=(%ld/%d) rs=(%ld/%d)%s zf=(%ld/%d)%s\n",
                         tag, valid ? 1 : 0, prc, pe, brc, be, r1, e1, b1 ? "*" : "", r2, e2, b2 ? "*" : "");
                txLog += l;
            };
            runBypassCheck(
                "av+lead260SP",
                sp260 + selfBaseCtx + " u:object_r:system_file:s0 " + std::to_string(clsFile),
                sp260 + selfBaseCtx + " u:object_r:qy_nonexist_probe_9x:s0 " + std::to_string(clsFile),
                sp260 + selfBaseCtx + " u:r:rs_core:s0 " + std::to_string(clsProc),
                sp260 + selfBaseCtx + " u:object_r:zygisk_file:s0 " + std::to_string(clsFile));
            runBypassCheck(
                "av+mid300SP",
                selfBaseCtx + sp300 + "u:object_r:system_file:s0 " + std::to_string(clsFile),
                selfBaseCtx + sp300 + "u:object_r:qy_nonexist_probe_9x:s0 " + std::to_string(clsFile),
                selfBaseCtx + sp300 + "u:r:rs_core:s0 " + std::to_string(clsProc),
                selfBaseCtx + sp300 + "u:object_r:zygisk_file:s0 " + std::to_string(clsFile));
            runBypassCheck(
                "av+f4_400B",
                selfBaseCtx + " u:object_r:system_file:s0 " + std::to_string(clsFile) + " " + pad400,
                selfBaseCtx + " u:object_r:qy_nonexist_probe_9x:s0 " + std::to_string(clsFile) + " " + pad400,
                selfBaseCtx + " u:r:rs_core:s0 " + std::to_string(clsProc) + " " + pad400,
                selfBaseCtx + " u:object_r:zygisk_file:s0 " + std::to_string(clsFile) + " " + pad400);
            // 260 前导空格绕过 compute_av 权限位掩码探测
            {
                std::string spReq = sp260 + "u:r:zygote:s0 u:object_r:adb_data_file:s0 " + std::to_string(clsFile);
                uint32_t al = 0, dec = 0, aa = 0, ad = 0, sq = 0;
                long fd = qy_sys_openat(AT_FDCWD, "/sys/fs/selinux/access", O_RDWR | O_CLOEXEC, 0);
                if (fd >= 0) {
                    long w = qy_sys_write((int)fd, spReq.c_str(), spReq.size());
                    char resp[256]{};
                    long r = (w > 0) ? qy_sys_read((int)fd, resp, sizeof(resp) - 1) : -1;
                    qy_sys_close((int)fd);
                    uint32_t fl = 0;
                    if (r > 0 && sscanf(resp, "%x %x %x %x %u %x", &al, &dec, &aa, &ad, &sq, &fl) == 6) {
                        bool leak = (bitFileRead != 0) && ((al & bitFileRead) != 0);
                        if (leak) txHits++;
                        char l[224];
                        snprintf(l, sizeof(l), "av+260SP_delta zygote->adb_data: allow=0x%x hit=%d%s\n",
                                 al, leak ? 1 : 0, leak ? "*" : "");
                        txLog += l;
                    }
                }
            }
        }
        {
            std::string pad400(400, 'A');
            const char *nodes[3] = {"/sys/fs/selinux/create", "/sys/fs/selinux/relabel", "/sys/fs/selinux/member"};
            const char *names[3] = {"cr+f4_400B", "rl+f4_400B", "mb+f4_400B"};
            for (int ni = 0; ni < 3; ni++) {
                std::string pReq = selfBaseCtx + " u:object_r:system_file:s0 " + std::to_string(clsFile) + " " + pad400;
                std::string bReq = selfBaseCtx + " u:r:rs_coreX:s0 " + std::to_string(clsProc) + " " + pad400;
                std::string rReq = selfBaseCtx + " u:r:rs_core:s0 " + std::to_string(clsProc) + " " + pad400;
                long prc = 0, brc = 0, r1 = 0; int pe = 0, be = 0, e1 = 0;
                txNode(nodes[ni], pReq.c_str(), prc, pe);
                txNode(nodes[ni], bReq.c_str(), brc, be);
                txNode(nodes[ni], rReq.c_str(), r1, e1);
                bool valid = (prc > 0 && brc < 0 && be == EINVAL);
                bool b1 = valid && ((r1 > 0) || (e1 != be && e1 != EACCES));
                if (b1) txHits++;
                char l[240];
                snprintf(l, sizeof(l), "%-14s v=%d pos=(%ld/%d) base=(%ld/%d) rs=(%ld/%d)%s\n",
                         names[ni], valid ? 1 : 0, prc, pe, brc, be, r1, e1, b1 ? "*" : "");
                txLog += l;
            }
        }
    }

    // 4d. 绑核双向交替 A/B 时序侧信道 (专抓 kp_se_pre len=0 早退 / BRK 陷阱 / rp_swa 缺过滤)
    int seTimeRain = 0, seTimeCloud = 0;
    std::string seTimeAbLog;
    {
        auto nowNs = []() -> uint64_t {
            struct timespec ts{};
            clock_gettime(CLOCK_MONOTONIC, &ts);
            return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
        };
        char hdrAb[128];
        snprintf(hdrAb, sizeof(hdrAb), "cpu=%d pinned=%d (200轮奇偶交替)\n", sePin.cpu, sePin.active ? 1 : 0);
        seTimeAbLog = hdrAb;

        auto runSePair = [&](const char *tag, auto fnA, auto fnB, int checkMode) {
            const int W = 25, N = 200;
            for (int i = 0; i < W; i++) { fnA(); fnB(); }
            std::vector<uint64_t> sa((size_t)N), sb((size_t)N);
            for (int i = 0; i < N; i++) {
                uint64_t t0, t1;
                if ((i & 1) == 0) {
                    t0 = nowNs(); fnA(); t1 = nowNs(); sa[(size_t)i] = t1 - t0;
                    t0 = nowNs(); fnB(); t1 = nowNs(); sb[(size_t)i] = t1 - t0;
                } else {
                    t0 = nowNs(); fnB(); t1 = nowNs(); sb[(size_t)i] = t1 - t0;
                    t0 = nowNs(); fnA(); t1 = nowNs(); sa[(size_t)i] = t1 - t0;
                }
            }
            std::sort(sa.begin(), sa.end());
            std::sort(sb.begin(), sb.end());
            uint64_t am = sa[(size_t)(N / 2)], bm = sb[(size_t)(N / 2)];
            double ratio = (am > 0) ? ((double)bm / (double)am) : 0.0;
            long long diff = (long long)bm - (long long)am;
            const char *flag = "";
            if (checkMode == 1 && am > 0 && bm > 0) {
                double hi = (bm > am) ? ratio : ((double)am / (double)bm);
                uint64_t ad = (diff >= 0) ? (uint64_t)diff : (uint64_t)(-diff);
                if (bm < am && hi > 1.12 && ad > 500) { seTimeRain++; flag = "  <-- [异常:早退变快]"; }
                else if (bm < am && hi > 1.06 && ad > 250) { seTimeCloud++; flag = "  <-- [可疑:早退变快]"; }
                else if (hi > 1.15 && ad > 500) { seTimeRain++; flag = "  <-- [异常:慢路径]"; }
                else if (hi > 1.04 && ad > 180) { seTimeCloud++; flag = "  <-- [可疑:慢路径]"; }
            } else if (checkMode == 2 && am > 0 && bm > am) {
                if (ratio > 1.40 && (uint64_t)diff > 1200) { seTimeRain++; flag = "  <-- [异常:av陷阱过重]"; }
                else if (ratio > 1.22 && (uint64_t)diff > 700) { seTimeCloud++; flag = "  <-- [可疑:av明显偏慢]"; }
            } else if (checkMode == 3 && am > 0 && bm > am) {
                if (ratio > 2.20 && (uint64_t)diff > 3000) { seTimeRain++; flag = "  <-- [异常:av大包分配陷阱]"; }
                else if (ratio > 1.50 && (uint64_t)diff > 1500) { seTimeCloud++; flag = "  <-- [可疑:av大包偏慢]"; }
            }
            char line[256];
            snprintf(line, sizeof(line), "%-28s %5llu[%llu..%llu] vs %5llu[%llu..%llu] | %.2fx (%+lldns)%s\n",
                     tag,
                     (unsigned long long)am, (unsigned long long)sa[(size_t)(N / 10)], (unsigned long long)sa[(size_t)(N * 9 / 10)],
                     (unsigned long long)bm, (unsigned long long)sb[(size_t)(N / 10)], (unsigned long long)sb[(size_t)(N * 9 / 10)],
                     ratio, diff, flag);
            seTimeAbLog += line;
        };

        long tr = 0; int te = 0;
        if (ctxOracleValid) {
            runSePair("gettid -> open_cl(ctx)",
                      []() { qy_sys_gettid(); },
                      []() {
                          long f = qy_sys_openat(AT_FDCWD, "/sys/fs/selinux/context", O_WRONLY | O_CLOEXEC, 0);
                          if (f >= 0) qy_sys_close((int)f);
                      }, 0);
            runSePair("gettid -> ctx(nonexist)",
                      []() { qy_sys_gettid(); },
                      [&]() { testCtx("u:object_r:qy_nonexist_probe_9x:s0", tr, te); }, 0);
            runSePair("ctx(nonexist) -> ctx(rs_c)",
                      [&]() { testCtx("u:object_r:qy_nonexist_probe_9x:s0", tr, te); },
                      [&]() { testCtx("u:r:rs_core:s0", tr, te); }, 1);
            runSePair("ctx(nonexist) -> ctx(zf)",
                      [&]() { testCtx("u:object_r:qy_nonexist_probe_9x:s0", tr, te); },
                      [&]() { testCtx("u:object_r:zygisk_file:s0", tr, te); }, 1);
            runSePair("ctx(nonex+LF) -> ctx(rs+LF)",
                      [&]() { testCtxLen("u:object_r:qy_nonexist_probe_9x:s0\n", 35, tr, te); },
                      [&]() { testCtxLen("u:r:rs_core:s0\n", 15, tr, te); }, 1);
            runSePair("ctx(nonexist) -> ctx(sys_f)",
                      [&]() { testCtx("u:object_r:qy_nonexist_probe_9x:s0", tr, te); },
                      [&]() { testCtx("u:object_r:system_file:s0", tr, te); }, 0);
        }
        if (ctxOracleValid && accessReadable) {
            runSePair("ctx(nonex) -> av(nonex)",
                      [&]() { testCtx("u:object_r:qy_nonexist_probe_9x:s0", tr, te); },
                      [&]() { txNode("/sys/fs/selinux/access", reqAvBase.c_str(), tr, te); }, 2);
        }
        if (accessReadable) {
            runSePair("gettid -> av(nonexist)",
                      []() { qy_sys_gettid(); },
                      [&]() { txNode("/sys/fs/selinux/access", reqAvBase.c_str(), tr, te); }, 0);
            runSePair("av(nonexist) -> av(rs_core)",
                      [&]() { txNode("/sys/fs/selinux/access", reqAvBase.c_str(), tr, te); },
                      [&]() { txNode("/sys/fs/selinux/access", reqAvRs.c_str(), tr, te); }, 1);
            runSePair("av(nonexist) -> av(zf)",
                      [&]() { txNode("/sys/fs/selinux/access", reqAvBase.c_str(), tr, te); },
                      [&]() { txNode("/sys/fs/selinux/access", reqAvZf.c_str(), tr, te); }, 1);
            std::string reqAvPad3500 = reqAvBase + std::string(3500, ' ');
            runSePair("av(nonex) -> av(pad3500SP)",
                      [&]() { txNode("/sys/fs/selinux/access", reqAvBase.c_str(), tr, te); },
                      [&]() { txNode("/sys/fs/selinux/access", reqAvPad3500.c_str(), tr, te); }, 3);
        }
        if (createOracleValid) {
            runSePair("cr(nonexist) -> cr(rs_core)",
                      [&]() { txNode("/sys/fs/selinux/create", reqCreateBase.c_str(), tr, te); },
                      [&]() { txNode("/sys/fs/selinux/create", reqCreateRs.c_str(), tr, te); }, 1);
            runSePair("cr(nonexist) -> cr(zf)",
                      [&]() { txNode("/sys/fs/selinux/create", reqCreateBase.c_str(), tr, te); },
                      [&]() { txNode("/sys/fs/selinux/create", reqCreateZf.c_str(), tr, te); }, 1);
        }
    }

    // 4e. 64 线程并发轰炸 selinuxfs (同抓 KernelPatch -EAGAIN 与 kretprobe.maxactive 静默漏勾)
    int kpEagainCtx = 0, kpEagainAv = 0, kpLeakCtx = 0, kpLeakAv = 0;
    std::string eagainLog;
    if (ctxOracleValid || accessReadable) {
        struct ConcArg {
            bool doCtx;
            bool doAv;
            uint32_t bitRead;
            std::string avReq;
            std::string avLeakReq;
            std::atomic<int> ready{0};
            std::atomic<int> go{0};
            std::atomic<int> egCtx{0};
            std::atomic<int> egAv{0};
            std::atomic<int> leakCtx{0};
            std::atomic<int> leakAv{0};
        } carg{ctxOracleValid, accessReadable, bitFileRead,
               selfBaseCtx + " u:object_r:system_file:s0 " + std::to_string(clsFile),
               "u:r:zygote:s0 u:object_r:adb_data_file:s0 " + std::to_string(clsFile),
               0, 0, 0, 0, 0, 0};

        auto worker = [](void *arg) -> void * {
            auto *c = static_cast<ConcArg *>(arg);
            c->ready.fetch_add(1, std::memory_order_release);
            while (!c->go.load(std::memory_order_acquire)) { sched_yield(); }
            const char *ctxReq = "u:r:rs_core:s0";
            for (int it = 0; it < 25; it++) {
                if (c->doCtx) {
                    long fd = qy_sys_openat(AT_FDCWD, "/sys/fs/selinux/context", O_WRONLY | O_CLOEXEC, 0);
                    if (fd >= 0) {
                        long w = qy_sys_write((int)fd, ctxReq, strlen(ctxReq));
                        qy_sys_close((int)fd);
                        if (w == -EAGAIN) c->egCtx.fetch_add(1, std::memory_order_relaxed);
                        else if (w > 0) c->leakCtx.fetch_add(1, std::memory_order_relaxed);
                    }
                }
                if (c->doAv) {
                    long fd = qy_sys_openat(AT_FDCWD, "/sys/fs/selinux/access", O_RDWR | O_CLOEXEC, 0);
                    if (fd >= 0) {
                        long w = qy_sys_write((int)fd, c->avLeakReq.c_str(), c->avLeakReq.size());
                        if (w == -EAGAIN) {
                            c->egAv.fetch_add(1, std::memory_order_relaxed);
                        } else if (w > 0 && c->bitRead != 0) {
                            char resp[256]{};
                            long r = qy_sys_read((int)fd, resp, sizeof(resp) - 1);
                            uint32_t al = 0, dec = 0, aa = 0, ad = 0, sq = 0, fl = 0;
                            if (r > 0 && sscanf(resp, "%x %x %x %x %u %x", &al, &dec, &aa, &ad, &sq, &fl) == 6) {
                                if ((al & c->bitRead) != 0) c->leakAv.fetch_add(1, std::memory_order_relaxed);
                            }
                        }
                        qy_sys_close((int)fd);
                    }
                }
            }
            return nullptr;
        };

        constexpr int kThreads = 64;
        pthread_t ths[kThreads]{};
        int started = 0;
        for (int i = 0; i < kThreads; i++) {
            if (pthread_create(&ths[i], nullptr, worker, &carg) == 0) started++;
        }
        while (carg.ready.load(std::memory_order_acquire) < started) { sched_yield(); }
        carg.go.store(1, std::memory_order_release);
        for (int i = 0; i < started; i++) pthread_join(ths[i], nullptr);

        kpEagainCtx = carg.egCtx.load();
        kpEagainAv = carg.egAv.load();
        kpLeakCtx = carg.leakCtx.load();
        kpLeakAv = carg.leakAv.load();
        char eb[224];
        snprintf(eb, sizeof(eb), "threads=%d iters=25 ctx_EAGAIN=%d av_EAGAIN=%d ctx_leak=%d av_leak=%d\n",
                 started, kpEagainCtx, kpEagainAv, kpLeakCtx, kpLeakAv);
        eagainLog = eb;
    } else {
        eagainLog = "skip\n";
    }

    // 汇总升级后的政企级判定
    int kpEagain = kpEagainCtx + kpEagainAv;
    int kpConcLeak = kpLeakCtx + kpLeakAv;
    if (weather != "RAIN" && (variantHits > 0 || txHits > 0 || statusMmapDiff || seTimeRain > 0 || kpEagain > 0 || kpConcLeak > 0)) {
        weather = "RAIN";
        summary = "Oracle 深度审计命中: var=" + std::to_string(variantHits) +
                  " tx=" + std::to_string(txHits) +
                  " mmapDiff=" + std::to_string(statusMmapDiff ? 1 : 0) +
                  " seTime=" + std::to_string(seTimeRain) +
                  " eagain=" + std::to_string(kpEagain) +
                  " concLeak=" + std::to_string(kpConcLeak);
    } else if (weather == "SUN" && seTimeCloud > 0) {
        weather = "CLOUD";
        summary = "Oracle 逻辑一致，但捕获 " + std::to_string(seTimeCloud) + " 项 SELinux 差分时序可疑";
    }

    std::string seTimeLog;
    if (ctxOracleValid || accessReadable) {
        uint64_t b1 = 0, p10 = 0, med1 = 0, p90 = 0, b2 = 0, med2 = 0;
        long tr = 0; int te = 0;
        uint32_t tal = 0, tdec = 0, taa = 0, tad = 0, tseq = 0;
        long trc = 0;
        auto bFn = []() { qy_sys_getpid(); };
        if (ctxOracleValid) {
            measureInterleaved(20, 120, bFn, [&]() { testCtx("u:object_r:system_file:s0", tr, te); }, b1, p10, med1, p90);
            measureInterleaved(20, 120, bFn, [&]() { testCtx("u:r:rs_core:s0", tr, te); }, b2, p10, med2, p90);
            char tb[200];
            snprintf(tb, sizeof(tb), "ctx(system_file)=%llu ns (%.2fx) | ctx(rs_core)=%llu ns (%.2fx)\n",
                     (unsigned long long)med1, b1 ? (double)med1 / b1 : 0.0,
                     (unsigned long long)med2, b2 ? (double)med2 / b2 : 0.0);
            seTimeLog += tb;
        }
        if (accessReadable) {
            measureInterleaved(20, 120, bFn, [&]() {
                queryAccess("u:r:app_zygote:s0", "u:r:app_zygote:s0", clsProc, tal, tdec, taa, tad, tseq, trc);
            }, b1, p10, med1, p90);
            measureInterleaved(20, 120, bFn, [&]() {
                queryAccess("u:r:system_server:s0", "u:r:system_server:s0", clsProc, tal, tdec, taa, tad, tseq, trc);
            }, b2, p10, med2, p90);
            char tb[220];
            snprintf(tb, sizeof(tb), "av(app_zygote)=%llu ns (%.2fx) | av(system_server)=%llu ns (%.2fx)\n",
                     (unsigned long long)med1, b1 ? (double)med1 / b1 : 0.0,
                     (unsigned long long)med2, b2 ? (double)med2 / b2 : 0.0);
            seTimeLog += tb;
        }
    }

    std::string detail = std::string(hdr) +
                         "\n[StatusMmap]\n" + statusMmapLog +
                         "\n[Context]\n" + ctxLog +
                         "\n[ContextVariants]\n" + variantLog +
                         "\n[ComputeAV]\n" + avLog +
                         "\n[MultiInterfaceTx]\n" + txLog +
                         "\n[OverStripCheck]\n" + stripLog +
                         "\n[OracleTimingAB]\n" + seTimeAbLog +
                         "\n[ConcurrencyEagain]\n" + eagainLog +
                         "\n[Timing(ns)]\n" + seTimeLog;
    std::string json = "{\"weather\":\"" + jsonEscape(weather) + "\","
                       "\"summary\":\"" + jsonEscape(summary) + "\","
                       "\"detail\":\"" + jsonEscape(detail) + "\"}";
    return env->NewStringUTF(json.c_str());
}

extern "C" JNIEXPORT jstring JNICALL
Java_qy_android_test_NativeProbe_collectSysMounts(JNIEnv *env, jclass) {
    return env->NewStringUTF(collectSystemMountsText().c_str());
}
