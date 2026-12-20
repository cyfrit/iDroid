// SPDX-License-Identifier: GPL-3.0-or-later

// sysctl KERN_PROC lists the processes of a selection as struct kinfo_proc: ps, pgrep,
// killall and top read the process table so. Recorded: the length asked without a
// buffer, whether the caller and a child of its own are listed (and as what, the child
// looking for its parent), the selections by user, real user and process group, what a
// buffer too small for the whole list gets, and an exited child, listed until it is
// reaped. Only processes the test makes are looked at: it runs as well with no launchd
// and no parent (scripts/test-abi.sh under ikernel) as under a shell on a Mac.
#include "abi.h"
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <sys/sysctl.h>
#include <time.h>

static struct kinfo_proc* list(int op, int arg, size_t* count, int* err) {
  int mib[4] = {CTL_KERN, KERN_PROC, op, arg};
  size_t len = 0;
  *err = sysctl(mib, op == KERN_PROC_ALL ? 3 : 4, 0, &len, 0, 0) == 0 ? 0 : errno;
  struct kinfo_proc* kp = malloc(len + sizeof *kp);
  *err = sysctl(mib, op == KERN_PROC_ALL ? 3 : 4, kp, &len, 0, 0) == 0 ? 0 : errno;
  *count = len / sizeof *kp;
  return kp;
}

static const struct kinfo_proc* find(const struct kinfo_proc* kp, size_t n, pid_t pid) {
  for (size_t i = 0; i < n; i++)
    if (kp[i].kp_proc.p_pid == pid) return &kp[i];
  return 0;
}

// A process's p_stat, by KERN_PROC_PID (0: not there).
static int stat_of(pid_t pid) {
  int mib[4] = {CTL_KERN, KERN_PROC, KERN_PROC_PID, pid};
  struct kinfo_proc kp;
  size_t len = sizeof kp;
  if (sysctl(mib, 4, &kp, &len, 0, 0) != 0 || len != sizeof kp) return 0;
  return kp.kp_proc.p_stat;
}

int main(int argc, char** argv) {
  (void)argc;
  const char* self_name = strrchr(argv[0], '/') ? strrchr(argv[0], '/') + 1 : argv[0];
  int mib[3] = {CTL_KERN, KERN_PROC, KERN_PROC_ALL};
  size_t len = 0;
  errno = 0;
  int r = sysctl(mib, 3, 0, &len, 0, 0);
  int e = errno;
  REC("all, length asked", "%d errno %d", r, r ? e : 0);
  REC("all, length is whole kinfo_procs", "%d", len > 0 && len % sizeof(struct kinfo_proc) == 0);
  REC("kinfo_proc size", "%zu", sizeof(struct kinfo_proc));

  // A child that looks for its parent in the list, then waits until the parent has looked.
  int pfd[2], back[2];
  pipe(pfd);
  pipe(back);
  pid_t child = fork();
  if (child == 0) {
    close(pfd[1]);
    close(back[0]);
    size_t n;
    int err;
    struct kinfo_proc* kp = list(KERN_PROC_ALL, 0, &n, &err);
    char found = !err && find(kp, n, getppid()) != 0;
    write(back[1], &found, 1);
    char c;
    read(pfd[0], &c, 1);
    _exit(0);
  }
  close(pfd[0]);
  close(back[1]);
  char parent_found = 0;
  read(back[0], &parent_found, 1);
  REC("child, lists its parent", "%d", parent_found);

  size_t n;
  int err;
  struct kinfo_proc* kp = list(KERN_PROC_ALL, 0, &n, &err);
  REC("all", "errno %d", err);
  REC("all, at least the caller and its child", "%d", n >= 2);
  const struct kinfo_proc* me = find(kp, n, getpid());
  REC("all, lists the caller", "%d", me != 0);
  if (me) {
    REC("caller, p_comm is its name", "%d", strncmp(me->kp_proc.p_comm, self_name, MAXCOMLEN) == 0);
    REC("caller, e_ppid is its parent", "%d", me->kp_eproc.e_ppid == getppid());
    REC("caller, e_pgid", "%d", me->kp_eproc.e_pgid == getpgrp());
    REC("caller, uid", "%d", me->kp_eproc.e_ucred.cr_uid == geteuid());
    REC("caller, ruid", "%d", me->kp_eproc.e_pcred.p_ruid == getuid());
    REC("caller, p_stat", "%d", me->kp_proc.p_stat);
  }
  const struct kinfo_proc* ch = find(kp, n, child);
  REC("all, lists the child", "%d", ch != 0);
  if (ch) REC("child, e_ppid is the caller", "%d", ch->kp_eproc.e_ppid == getpid());
  free(kp);

  kp = list(KERN_PROC_UID, geteuid(), &n, &err);
  int all_mine = 1;
  for (size_t i = 0; i < n; i++) all_mine &= kp[i].kp_eproc.e_ucred.cr_uid == geteuid();
  REC("uid", "errno %d lists the caller %d and the child %d all of the uid %d", err, find(kp, n, getpid()) != 0,
      find(kp, n, child) != 0, all_mine);
  free(kp);
  kp = list(KERN_PROC_RUID, getuid(), &n, &err);
  int all_ruid = 1;
  for (size_t i = 0; i < n; i++) all_ruid &= kp[i].kp_eproc.e_pcred.p_ruid == getuid();
  REC("ruid", "errno %d lists the caller %d and the child %d all of the ruid %d", err, find(kp, n, getpid()) != 0,
      find(kp, n, child) != 0, all_ruid);
  free(kp);
  kp = list(KERN_PROC_PGRP, getpgrp(), &n, &err);
  int all_pgrp = 1;
  for (size_t i = 0; i < n; i++) all_pgrp &= kp[i].kp_eproc.e_pgid == getpgrp();
  REC("pgrp", "errno %d lists the caller %d the child %d all of the group %d", err, find(kp, n, getpid()) != 0,
      find(kp, n, child) != 0, all_pgrp);
  free(kp);
  kp = list(KERN_PROC_UID, 4242, &n, &err);
  REC("uid nobody has", "errno %d count %zu", err, n);
  free(kp);

  // Room for one process only: the caller and its child do not fit.
  struct kinfo_proc one[2];
  len = sizeof one[0];
  errno = 0;
  r = sysctl(mib, 3, one, &len, 0, 0);
  e = errno;
  REC("all into one", "%d errno %d length %zu", r, r ? e : 0, len);

  close(pfd[1]);
  int st;
  waitpid(child, &st, 0);

  // An exited child is listed (SZOMB) until it is reaped, and not after.
  pid_t gone = fork();
  if (gone == 0) _exit(0);
  int stat = 0;
  for (int i = 0; i < 500 && (stat = stat_of(gone)) != SZOMB; i++) {
    struct timespec ts = {0, 10 * 1000 * 1000};
    nanosleep(&ts, 0);
  }
  REC("exited child, p_stat", "%d", stat);
  kp = list(KERN_PROC_ALL, 0, &n, &err);
  const struct kinfo_proc* z = find(kp, n, gone);
  REC("all, lists the exited child", "%d stat %d", z != 0, z ? z->kp_proc.p_stat : 0);
  free(kp);
  waitpid(gone, &st, 0);
  kp = list(KERN_PROC_ALL, 0, &n, &err);
  REC("all, lists it once reaped", "%d", find(kp, n, gone) != 0);
  free(kp);
  ABI_END();
  return 0;
}
