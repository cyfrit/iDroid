// SPDX-License-Identifier: GPL-3.0-or-later
// xcrun -sdk macosx clang -arch arm64 spikes/mac-sysv-sem-probe.c -o sysv-sem-probe
// Run in a standalone Mac guest. Use a private scratch arena for each run.
#include <errno.h>
#include <stdio.h>
#include <signal.h>
#include <pthread.h>
#include <sys/ipc.h>
#include <sys/sem.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(x) do { if (!(x)) { printf("FAIL line=%d errno=%d\n", __LINE__, errno); return 1; } ++checks; } while (0)

static void* sibling(void* arg) {
  struct sembuf take = {0, -1, 0};
  semop(*(int*)arg, &take, 1);
  return NULL;
}

int main(void) {
  int checks = 0;
  key_t key = 0x163700 + getpid();
  int s = semget(key, 2, IPC_CREAT | IPC_EXCL | 0600);
  CHECK(s >= 0);
  CHECK(semget(key, 1, 0) == s);
  CHECK(semget(key, 3, IPC_CREAT | IPC_EXCL | 0600) == -1 && errno == EINVAL);
  CHECK(semget(key, 2, IPC_CREAT | IPC_EXCL | 0600) == -1 && errno == EEXIST);
  CHECK(semctl(s, 0, SETVAL, 2) == 0);
  CHECK(semctl(s, 0, GETPID) == getpid());
  CHECK(semctl(s, 0, GETVAL) == 2);

  // The second operation would block. The first must not change the set.
  struct sembuf batch[] = {{0, -1, 0}, {1, -1, IPC_NOWAIT}};
  CHECK(semop(s, batch, 2) == -1 && errno == EAGAIN);
  CHECK(semctl(s, 0, GETVAL) == 2);
  pid_t p = fork();
  CHECK(p >= 0);
  if (!p) {
    struct sembuf child[] = {{0, -1, SEM_UNDO}, {1, 1, 0}};
    if (semop(s, child, 2)) _exit(3);
    usleep(50000);
    _exit(0);
  }
  struct sembuf wait = {1, -1, 0};
  CHECK(semop(s, &wait, 1) == 0);
  int status = 1;
  CHECK(waitpid(p, &status, 0) == p && status == 0);
  CHECK(semctl(s, 0, GETVAL) == 2);
  CHECK(semctl(s, 1, GETVAL) == 0);
  // A killed lock holder cannot run the normal on_exit cleanup.
  p = fork();
  CHECK(p >= 0);
  if (!p) {
    struct sembuf lock = {0, -1, SEM_UNDO}, block = {1, -1, 0};
    if (semop(s, &lock, 1)) _exit(4);
    semop(s, &block, 1);
    _exit(5);
  }
  int waiting = 0;
  for (int i = 0; i < 200 && !(waiting = semctl(s, 1, GETNCNT)); ++i) usleep(5000);
  CHECK(kill(p, SIGKILL) == 0 && waitpid(p, &status, 0) == p);
  CHECK(waiting == 1 && semctl(s, 1, GETNCNT) == 0 && semctl(s, 0, GETVAL) == 2);
  // Exit with another thread blocked on the value that undo will restore.
  p = fork();
  CHECK(p >= 0);
  if (!p) {
    pthread_t t;
    struct sembuf lock = {0, -2, SEM_UNDO};
    if (semop(s, &lock, 1) || pthread_create(&t, NULL, sibling, &s)) _exit(6);
    for (int i = 0; i < 200; ++i) {
      if (semctl(s, 0, GETNCNT) == 1) _exit(0);
      usleep(5000);
    }
    _exit(7);
  }
  CHECK(waitpid(p, &status, 0) == p && status == 0);
  CHECK(semctl(s, 0, GETNCNT) == 0 && semctl(s, 0, GETVAL) == 2);
  unsigned short a[2] = {5, 4}, b[2] = {0};
  CHECK(semctl(s, 0, SETALL, a) == 0);
  CHECK(semctl(s, 0, GETPID) == getpid() && semctl(s, 1, GETPID) == getpid());
  CHECK(semctl(s, 0, GETALL, b) == 0 && b[0] == 5 && b[1] == 4);
  CHECK(semctl(s, 0, IPC_RMID) == 0);
  CHECK(semctl(s, 0, GETVAL) == -1 && errno == EINVAL);
  CHECK(semget(key, 1, 0) == -1 && errno == ENOENT);
  printf("OK checks=%d\n", checks);
  return 0;
}
