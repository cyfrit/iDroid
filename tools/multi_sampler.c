// SPDX-License-Identifier: GPL-3.0-or-later
// Lightweight multi-process 500 Hz sampler for live iDroid guest processes.
// Seizes ONLY actively running ("R") threads of ikernel processes, capturing:
//   - AOT code offset + up to 16 host-stack AOT caller offsets
//   - Guest ARM64 PC + LR + up to 8 FP-chain (x29) callers (for both AOT & JIT!)
#define _GNU_SOURCE
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <sys/user.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define MAX_PROCS 256
#define MAX_JIT_RANGES 8
#define MAX_AOT_CALLERS 16
#define MAX_ARM_CALLERS 8
#define AOT_ST_BIAS 128

enum {
    KIND_AOT = 1,
    KIND_JIT = 2,
    KIND_IKERNEL = 3,
    KIND_OTHER = 4,
};

typedef struct __attribute__((packed)) SampleRec {
    uint64_t ts_ns;
    int32_t  pid;
    int32_t  tid;
    uint8_t  kind;
    uint8_t  n_aot_callers;
    uint8_t  n_arm_callers;
    uint8_t  pad;
    char     comm[16];
    uint64_t rip_off;      // offset from aot_lo if KIND_AOT, else raw rip
    uint64_t guest_pc;
    uint64_t guest_lr;
    uint64_t aot_callers[MAX_AOT_CALLERS];
    uint64_t arm_callers[MAX_ARM_CALLERS];
} SampleRec;

typedef struct Range {
    uint64_t lo, hi;
} Range;

typedef struct ProcInfo {
    int pid;
    char comm[16];
    uint64_t aot_lo, aot_hi;
    uint64_t ik_lo, ik_hi;
    int n_jit;
    Range jit[MAX_JIT_RANGES];
} ProcInfo;

static volatile sig_atomic_t g_stop = 0;
static void on_sig(int sig) { (void)sig; g_stop = 1; }

static uint64_t g_aot_anon_size = 0;
static uint64_t g_regs_offset = 0x4be50;

static uint64_t mono_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static inline uint64_t strip_pac(uint64_t addr) {
    return addr & 0x0000007FFFFFFFFFULL;
}

static int is_ikernel_pid(int pid) {
    char path[64], linkbuf[256];
    snprintf(path, sizeof(path), "/proc/%d/exe", pid);
    ssize_t n = readlink(path, linkbuf, sizeof(linkbuf) - 1);
    if (n <= 0) return 0;
    linkbuf[n] = 0;
    const char *slash = strrchr(linkbuf, '/');
    const char *base = slash ? slash + 1 : linkbuf;
    return strcmp(base, "ikernel") == 0;
}

static int parse_proc(int pid, ProcInfo *pi) {
    memset(pi, 0, sizeof(*pi));
    pi->pid = pid;
    char path[64];
    snprintf(path, sizeof(path), "/proc/%d/comm", pid);
    FILE *fc = fopen(path, "r");
    if (!fc) return 0;
    if (fgets(pi->comm, sizeof(pi->comm), fc)) {
        size_t l = strlen(pi->comm);
        while (l && (pi->comm[l - 1] == '\n' || pi->comm[l - 1] == '\r')) pi->comm[--l] = 0;
    }
    fclose(fc);

    snprintf(path, sizeof(path), "/proc/%d/maps", pid);
    FILE *fm = fopen(path, "r");
    if (!fm) return 0;
    char line[512];
    while (fgets(line, sizeof(line), fm)) {
        uint64_t lo = 0, hi = 0;
        char perms[8] = {0};
        if (sscanf(line, "%lx-%lx %7s", &lo, &hi, perms) != 3) continue;
        if (perms[2] != 'x') continue;
        uint64_t sz = hi - lo;
        if (perms[0] == 'r' && perms[1] == '-' && strchr(line, '/') == NULL && strchr(line, '[') == NULL) {
            if (g_aot_anon_size > 0) {
                if (sz == g_aot_anon_size) { pi->aot_lo = lo; pi->aot_hi = hi; }
            } else if (sz >= (128ULL << 20)) {
                pi->aot_lo = lo; pi->aot_hi = hi;
            }
        } else if (perms[0] == 'r' && perms[1] == 'w' &&
                   (strstr(line, "idroid_global_jit") != NULL ||
                    (strchr(line, '/') == NULL && strchr(line, '[') == NULL))) {
            if (sz >= (16ULL << 20) && pi->n_jit < MAX_JIT_RANGES) {
                pi->jit[pi->n_jit].lo = lo;
                pi->jit[pi->n_jit].hi = hi;
                pi->n_jit++;
            }
        } else if (strstr(line, "/ikernel")) {
            if (!pi->ik_lo || lo < pi->ik_lo) pi->ik_lo = lo;
            if (hi > pi->ik_hi) pi->ik_hi = hi;
        }
    }
    fclose(fm);
    return pi->aot_lo != 0 || pi->n_jit > 0;
}

static int refresh_procs(ProcInfo *procs, int max_n) {
    DIR *d = opendir("/proc");
    if (!d) return 0;
    int n = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL && n < max_n) {
        if (!isdigit((unsigned char)de->d_name[0])) continue;
        int pid = atoi(de->d_name);
        if (pid <= 1) continue;
        if (!is_ikernel_pid(pid)) continue;
        if (parse_proc(pid, &procs[n])) n++;
    }
    closedir(d);
    return n;
}

static int is_thread_running(int pid, int tid) {
    char path[64], buf[256];
    snprintf(path, sizeof(path), "/proc/%d/task/%d/stat", pid, tid);
    int fd = open(path, O_RDONLY);
    if (fd < 0) return 0;
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0) return 0;
    buf[n] = 0;
    char *rp = strrchr(buf, ')');
    if (!rp || rp[1] != ' ') return 0;
    return rp[2] == 'R';
}

static int read_mem(int tid, uint64_t addr, void *dst, size_t len) {
    if (addr < 0x10000ULL) return 0;
    struct iovec loc = {dst, len};
    struct iovec rem = {(void *)(uintptr_t)addr, len};
    return process_vm_readv(tid, &loc, 1, &rem, 1, 0) == (ssize_t)len;
}

static void walk_arm_fp(int tid, uint64_t fp, SampleRec *rec) {
    uint64_t cur = strip_pac(fp);
    for (int i = 0; i < MAX_ARM_CALLERS; i++) {
        if (cur < 0x100000000ULL || cur >= 0x4000000000ULL || (cur & 7)) break;
        uint64_t pair[2] = {0, 0};
        if (!read_mem(tid, cur, pair, sizeof(pair))) break;
        uint64_t lr = strip_pac(pair[1]);
        if (lr >= 0x100000000ULL && lr < 0x1800000000ULL && (lr & 3) == 0) {
            rec->arm_callers[rec->n_arm_callers++] = lr;
        }
        uint64_t next = strip_pac(pair[0]);
        if (next <= cur || next - cur > (1ULL << 20)) break;
        cur = next;
    }
}

static int sample_tid(const ProcInfo *pi, int tid, SampleRec *rec) {
    if (ptrace(PTRACE_SEIZE, tid, 0, 0) != 0) return 0;
    if (ptrace(PTRACE_INTERRUPT, tid, 0, 0) != 0) {
        ptrace(PTRACE_DETACH, tid, 0, 0);
        return 0;
    }
    int status = 0;
    if (waitpid(tid, &status, __WALL) < 0) {
        ptrace(PTRACE_DETACH, tid, 0, 0);
        return 0;
    }
    int ok = 0;
    if (WIFSTOPPED(status)) {
        int sig = WSTOPSIG(status);
        struct user_regs_struct regs;
        if (ptrace(PTRACE_GETREGS, tid, 0, &regs) == 0) {
            ok = 1;
            memset(rec, 0, sizeof(*rec));
            rec->ts_ns = mono_ns();
            rec->pid = pi->pid;
            rec->tid = tid;
            memcpy(rec->comm, pi->comm, sizeof(rec->comm));

            uint64_t rip = regs.rip;
            uint64_t state_ptr = 0;
            if (pi->aot_lo && rip >= pi->aot_lo && rip < pi->aot_hi) {
                rec->kind = KIND_AOT;
                rec->rip_off = rip - pi->aot_lo;
                uint64_t words[128];
                struct iovec loc = {words, sizeof(words)};
                struct iovec rem = {(void *)(uintptr_t)regs.rsp, sizeof(words)};
                ssize_t nr = process_vm_readv(tid, &loc, 1, &rem, 1, 0);
                for (ssize_t i = 0; i < nr / 8 && rec->n_aot_callers < MAX_AOT_CALLERS; i++) {
                    if (words[i] >= pi->aot_lo && words[i] < pi->aot_hi) {
                        rec->aot_callers[rec->n_aot_callers++] = words[i] - pi->aot_lo;
                    }
                }
                if (regs.rdi > AOT_ST_BIAS) state_ptr = regs.rdi - AOT_ST_BIAS;
            } else {
                int in_jit = 0;
                for (int j = 0; j < pi->n_jit; j++) {
                    if (rip >= pi->jit[j].lo && rip < pi->jit[j].hi) { in_jit = 1; break; }
                }
                if (in_jit) {
                    rec->kind = KIND_JIT;
                    rec->rip_off = rip;
                    if (regs.r12 > 0x10000ULL) state_ptr = regs.r12 + g_regs_offset;
                    if (pi->aot_lo) {
                        uint64_t words[128];
                        struct iovec loc = {words, sizeof(words)};
                        struct iovec rem = {(void *)(uintptr_t)regs.rsp, sizeof(words)};
                        ssize_t nr = process_vm_readv(tid, &loc, 1, &rem, 1, 0);
                        for (ssize_t i = 0; i < nr / 8 && rec->n_aot_callers < MAX_AOT_CALLERS; i++) {
                            if (words[i] >= pi->aot_lo && words[i] < pi->aot_hi) {
                                rec->aot_callers[rec->n_aot_callers++] = words[i] - pi->aot_lo;
                            }
                        }
                    }
                } else if (pi->ik_lo && rip >= pi->ik_lo && rip < pi->ik_hi) {
                    rec->kind = KIND_IKERNEL;
                    rec->rip_off = rip - pi->ik_lo;
                } else {
                    rec->kind = KIND_OTHER;
                    rec->rip_off = rip;
                }
            }

            if (state_ptr) {
                uint64_t tail[4] = {0, 0, 0, 0};
                if (read_mem(tid, state_ptr + 0xE8, tail, sizeof(tail))) {
                    uint64_t fp = strip_pac(tail[0]);
                    uint64_t lr = strip_pac(tail[1]);
                    uint64_t pc = strip_pac(tail[3]);
                    if (pc >= 0x100000000ULL && pc < 0x1800000000ULL && (pc & 3) == 0)
                        rec->guest_pc = pc;
                    if (lr >= 0x100000000ULL && lr < 0x1800000000ULL && (lr & 3) == 0)
                        rec->guest_lr = lr;
                    if (rec->kind == KIND_JIT) {
                        walk_arm_fp(tid, fp, rec);
                    }
                }
            }
        }
        int deliver = (sig == SIGTRAP || sig == SIGSTOP) ? 0 : sig;
        ptrace(PTRACE_DETACH, tid, 0, (void *)(uintptr_t)deliver);
    } else {
        ptrace(PTRACE_DETACH, tid, 0, 0);
    }
    return ok;
}

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "usage: %s <out.bin> [aot_file_path] [regs_offset_hex] [interval_us]\n", argv[0]);
        return 1;
    }
    const char *out_path = argv[1];
    if (argc >= 3 && argv[2][0]) {
        struct stat st;
        if (stat(argv[2], &st) == 0) {
            uint64_t huge = 2ULL << 20;
            g_aot_anon_size = ((uint64_t)st.st_size + huge - 1) & ~(huge - 1);
        }
    }
    if (argc >= 4 && argv[3][0]) {
        g_regs_offset = strtoull(argv[3], NULL, 0);
    }
    long interval_us = (argc >= 5) ? atol(argv[4]) : 2000;
    if (interval_us < 500) interval_us = 500;

    signal(SIGINT, on_sig);
    signal(SIGTERM, on_sig);

    FILE *out = fopen(out_path, "ab");
    if (!out) { perror("fopen"); return 1; }

    ProcInfo procs[MAX_PROCS];
    int n_procs = 0;
    uint64_t last_scan_ns = 0, last_flush_ns = 0;
    uint64_t total_samples = 0;

    while (!g_stop) {
        uint64_t now = mono_ns();
        if (now - last_scan_ns > 250000000ULL) {
            n_procs = refresh_procs(procs, MAX_PROCS);
            last_scan_ns = now;
        }
        for (int i = 0; i < n_procs && !g_stop; i++) {
            char tdir[64];
            snprintf(tdir, sizeof(tdir), "/proc/%d/task", procs[i].pid);
            DIR *td = opendir(tdir);
            if (!td) continue;
            struct dirent *te;
            while ((te = readdir(td)) != NULL && !g_stop) {
                if (!isdigit((unsigned char)te->d_name[0])) continue;
                int tid = atoi(te->d_name);
                if (!is_thread_running(procs[i].pid, tid)) continue;
                SampleRec rec;
                if (sample_tid(&procs[i], tid, &rec)) {
                    fwrite(&rec, sizeof(rec), 1, out);
                    total_samples++;
                }
            }
            closedir(td);
        }
        if (now - last_flush_ns > 1000000000ULL) {
            fflush(out);
            last_flush_ns = now;
        }
        usleep((useconds_t)interval_us);
    }
    fflush(out);
    fclose(out);
    fprintf(stderr, "multi_sampler: stopped cleanly (%llu samples)\n", (unsigned long long)total_samples);
    return 0;
}
