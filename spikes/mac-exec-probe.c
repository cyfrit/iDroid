// SPDX-License-Identifier: GPL-3.0-or-later
// xcrun -sdk macosx clang -arch arm64 spikes/mac-exec-probe.c -o exec-probe
// Run with an absolute executable path. Repeat with "worker" as the only
// argument to replace the image from a secondary thread.
#include <dispatch/dispatch.h>
#include <fcntl.h>
#include <mach/mach.h>
#include <semaphore.h>
#include <pthread.h>
#include <stdatomic.h>
#include <signal.h>
#include <stdlib.h>
#include <sys/wait.h>
#include <stdio.h>
#include <unistd.h>

static atomic_int ready, owned;
static dispatch_queue_t queue;
static sem_t* empty;

static void hold_owner(void* unused) {
  owned = 1;
  for (;;) usleep(1000000);
}

static void unexpected(void* unused) { _exit(21); }
static pthread_mutex_t mutex;
static pthread_rwlock_t rw;
static pid_t child;
static char writer[16];
static volatile sig_atomic_t received;

static void handler(int sig) { received = sig; }

static void* blocked(void* arg) {
  ++ready;
  if (arg == &mutex) pthread_mutex_lock(&mutex);
  else if (arg == &rw) pthread_rwlock_rdlock(&rw);
  else if (arg == &queue) dispatch_sync_f(queue, NULL, unexpected);
  else if (arg == &empty) {
    sem_wait(empty);
    _exit(22);
  } else waitpid(child, NULL, 0);
  return NULL;
}

static void* sibling(void* sleep) {
  ++ready;
  if (sleep) for (;;) usleep(1000000);
  for (;;) __asm__ volatile("yield");
}

static void* replace(void* path) {
  char* args[] = {path, "after", writer, NULL};
  execv(path, args);
  _exit(12);
}

int main(int argc, char** argv) {
  if (argc == 3 && argv[1][0] == 'a') {
    close(atoi(argv[2]));
    int status;
    if (waitpid(-1, &status, 0) < 0 || status != 0) return 14;
    if (signal(SIGUSR1, handler) == SIG_ERR || kill(getpid(), SIGUSR1)) return 15;
    for (int i = 0; !received && i < 100; ++i) usleep(5000);
    if (received != SIGUSR1) return 16;
    usleep(120000);
    thread_act_array_t ports = NULL;
    mach_msg_type_number_t count = 0;
    kern_return_t r = task_threads(mach_task_self(), &ports, &count);
    printf("after exec: pid=%d task_threads=%d count=%u\n", getpid(), r, count);
    return r || count != 1;
  }
  // Keep a sibling in waitpid until the new image closes the pipe writer.
  int gate[2];
  if (pipe(gate)) return 17;
  snprintf(writer, sizeof writer, "%d", gate[1]);
  child = fork();
  if (child < 0) return 18;
  if (!child) {
    close(gate[1]);
    char c;
    _exit(read(gate[0], &c, 1) != 0);
  }
  close(gate[0]);
  if (pthread_mutex_init(&mutex, NULL) || pthread_mutex_lock(&mutex) ||
      pthread_rwlock_init(&rw, NULL) || pthread_rwlock_wrlock(&rw)) return 19;
  // All names are unlinked before a possible exec failure. The waiting
  // thread still owns an open reference to the empty semaphore.
  char name[32];
  snprintf(name, sizeof name, "/exec-%d", getpid());
  empty = sem_open(name, O_CREAT | O_EXCL, 0600, 0);
  if (empty == SEM_FAILED || sem_unlink(name)) return 23;
  dispatch_workloop_t loop = dispatch_workloop_create("exec.owner");
  queue = dispatch_queue_create_with_target("exec.waiter", DISPATCH_QUEUE_SERIAL, loop);
  dispatch_async_f(loop, NULL, hold_owner);
  while (!owned) usleep(5000);
  pthread_t t;
  if (pthread_create(&t, NULL, blocked, &empty) || pthread_create(&t, NULL, blocked, &queue)) return 24;
  if (pthread_create(&t, NULL, blocked, &mutex) || pthread_create(&t, NULL, blocked, &rw) ||
      pthread_create(&t, NULL, blocked, NULL)) return 20;
  if (pthread_create(&t, NULL, sibling, NULL) || pthread_create(&t, NULL, sibling, argv) ||
      pthread_create_suspended_np(&t, NULL, sibling, NULL)) return 11;
  while (ready != 7) usleep(5000);
  usleep(50000);
  if (argc == 1) replace(argv[0]);
  if (pthread_create(&t, NULL, replace, argv[0])) return 13;
  for (;;) usleep(100000);
}
