// SPDX-License-Identifier: GPL-3.0-or-later
// xcrun -sdk macosx clang -arch arm64 spikes/mac-tcp-probe.c -o tcp-probe
// The child's lsof must see both of the parent's established endpoints.
// Compare its two loopback rows to the parent PID and ports printed below.
#include <arpa/inet.h>
#include <stdio.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

int main(void) {
  int listener = socket(AF_INET, SOCK_STREAM, 0);
  int client = socket(AF_INET, SOCK_STREAM, 0);
  struct sockaddr_in server = {.sin_len = sizeof server, .sin_family = AF_INET,
                               .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
  struct sockaddr_in local = {0};
  socklen_t len = sizeof server;
  if (bind(listener, (struct sockaddr*)&server, len) || listen(listener, 1) ||
      getsockname(listener, (struct sockaddr*)&server, &len) ||
      connect(client, (struct sockaddr*)&server, len)) return 1;
  int peer = accept(listener, NULL, NULL);
  if (peer < 0 || getsockname(client, (struct sockaddr*)&local, &len)) return 2;

  char port[40];
  snprintf(port, sizeof port, "-iTCP:%u", (unsigned)ntohs(local.sin_port));
  pid_t p = fork();
  if (p < 0) return 3;
  if (!p) {
    close(listener);
    close(client);
    close(peer);
    char* args[] = {"/usr/sbin/lsof", "-nP", port, NULL};
    execv(args[0], args);
    _exit(100);
  }
  int status;
  if (waitpid(p, &status, 0) != p) return 4;
  printf("parent=%d client=%d server=%d fd=%d peer=%d status=%d\n",
         getpid(), ntohs(local.sin_port), ntohs(server.sin_port), client, peer, status);
  return status != 0;
}
