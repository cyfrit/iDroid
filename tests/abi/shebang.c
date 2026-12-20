// SPDX-License-Identifier: GPL-3.0-or-later

// execve of #! scripts: the kernel starts the interpreter with the script path and the
// caller's arguments, passing at most one optional argument from the #! line. The test
// binary is copied to a temporary path and used as its own interpreter, so the test needs
// no /bin/sh or other interpreter (iOS firmware has none).
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <mach-o/dyld.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "abi.h"

static const char* g_script;
static char* g_argv[4];

static void run_child(void) {
  execv(g_script, g_argv);
  _exit(127);
}

static void run_errno_child(void) {
  alarm(5);  // an unresolved FIFO must not block the test
  execv(g_script, g_argv);
  _exit(errno);
}

// When the kernel starts the copied test binary as an interpreter, argv is
// [interpreter, optional-arg?, script-path, original argv[1..]].
static void interpret(int argc, char** argv) {
  int i = 1;
  if (i < argc && !strcmp(argv[i], "-opt")) ++i;
  if (i < argc) ++i;  // the script path
  const int n = argc - i;
  if (i >= 2 && !strcmp(argv[1], "-opt")) _exit(n == 1 && !strcmp(argv[i], "one") ? 11 : 3);
  if (n == 0) _exit(7);
  if (n == 2 && !strcmp(argv[i], "one") && !strcmp(argv[i + 1], "two")) _exit(9);
  _exit(3);
}

static int copy_self(int out) {
  char raw[PATH_MAX], self[PATH_MAX];
  uint32_t size = sizeof raw;
  if (_NSGetExecutablePath(raw, &size) != 0 || !realpath(raw, self)) return -1;
  int in = open(self, O_RDONLY);
  if (in < 0) return -1;
  char buf[8192];
  ssize_t n;
  while ((n = read(in, buf, sizeof buf)) > 0) {
    ssize_t off = 0;
    while (off < n) {
      ssize_t w = write(out, buf + off, (size_t)(n - off));
      if (w < 0) {
        close(in);
        return -1;
      }
      off += w;
    }
  }
  close(in);
  return n < 0 ? -1 : 0;
}

static int write_script(const char* path, const char* shebang) {
  int fd = open(path, O_WRONLY | O_TRUNC, 0755);
  if (fd < 0) return -1;
  const size_t len = strlen(shebang);
  ssize_t w = write(fd, shebang, len);
  close(fd);
  return w == (ssize_t)len && chmod(path, 0755) == 0 ? 0 : -1;
}

int main(int argc, char** argv) {
  if (strstr(argv[0], "abi-shebang-interp-")) interpret(argc, argv);

  char interp[] = "/tmp/abi-shebang-interp-XXXXXX";
  int interp_fd = mkstemp(interp);
  if (interp_fd < 0) {
    REC("interp file", "errno=%d", errno);
    ABI_END();
    return 0;
  }
  if (copy_self(interp_fd) != 0 || fchmod(interp_fd, 0755) != 0) {
    REC("copy self", "failed");
    close(interp_fd);
    unlink(interp);
    ABI_END();
    return 0;
  }
  close(interp_fd);

  char path[] = "/tmp/abi-shebang-XXXXXX";
  int fd = mkstemp(path);
  if (fd < 0) {
    REC("script file", "errno=%d", errno);
    unlink(interp);
    ABI_END();
    return 0;
  }
  close(fd);

  char shebang[PATH_MAX + 16];
  snprintf(shebang, sizeof shebang, "#!%s\n", interp);
  g_script = path;
  g_argv[0] = path;
  g_argv[1] = NULL;
  if (write_script(path, shebang) != 0) {
    REC("write script", "failed");
  } else {
    abi_child("shebang exit", run_child);
  }

  g_argv[0] = path;
  g_argv[1] = (char*)"one";
  g_argv[2] = (char*)"two";
  g_argv[3] = NULL;
  if (write_script(path, shebang) != 0) {
    REC("write args script", "failed");
  } else {
    abi_child("shebang arguments", run_child);
  }

  snprintf(shebang, sizeof shebang, "#!%s -opt\n", interp);
  g_argv[0] = path;
  g_argv[1] = (char*)"one";
  g_argv[2] = NULL;
  if (write_script(path, shebang) != 0) {
    REC("write -opt script", "failed");
  } else {
    abi_child("shebang optional argument", run_child);
  }

  snprintf(shebang, sizeof shebang, "#!%s\n", interp);
  chmod(interp, 0644);
  g_argv[0] = path;
  g_argv[1] = NULL;
  if (write_script(path, shebang) != 0) {
    REC("write non-executable interpreter script", "failed");
  } else {
    abi_child("shebang non-executable interpreter", run_errno_child);
  }

  // XNU permits one #! layer; a nested interpreter script is ENOEXEC.
  if (chmod(interp, 0755) != 0) REC("restore interpreter mode", "failed");
  char nested[] = "/tmp/abi-shebang-nested-XXXXXX";
  int nested_fd = mkstemp(nested);
  if (nested_fd < 0) {
    REC("nested script file", "errno=%d", errno);
  } else {
    close(nested_fd);
    snprintf(shebang, sizeof shebang, "#!%s\n", interp);
    if (write_script(nested, shebang) != 0) {
      REC("write nested interpreter script", "failed");
    } else {
      snprintf(shebang, sizeof shebang, "#!%s\n", nested);
      g_script = path;
      g_argv[0] = path;
      g_argv[1] = NULL;
      if (write_script(path, shebang) != 0) {
        REC("write nested script", "failed");
      } else {
        abi_child("shebang nested script", run_errno_child);
      }
    }
    snprintf(shebang, sizeof shebang, "#!%s\n", path);
    g_script = path;
    g_argv[0] = path;
    g_argv[1] = NULL;
    if (write_script(path, shebang) != 0) {
      REC("write self-referencing script", "failed");
    } else {
      abi_child("shebang self-referencing script", run_errno_child);
    }
    unlink(nested);
  }

  char fifo[] = "/tmp/abi-shebang-fifo-XXXXXX";
  int fifo_tmp = mkstemp(fifo);
  if (fifo_tmp >= 0) {
    close(fifo_tmp);
    unlink(fifo);
  }
  if (fifo_tmp >= 0 && mkfifo(fifo, 0700) == 0 && chmod(fifo, 0755) == 0) {
    g_script = fifo;
    g_argv[0] = fifo;
    g_argv[1] = NULL;
    abi_child("shebang fifo target", run_errno_child);

    snprintf(shebang, sizeof shebang, "#!%s\n", fifo);
    g_script = path;
    g_argv[0] = path;
    g_argv[1] = NULL;
    if (write_script(path, shebang) != 0) {
      REC("write fifo interpreter script", "failed");
    } else {
      abi_child("shebang fifo interpreter", run_errno_child);
    }

    // Four scripts ending at a FIFO: XNU refuses the nested script before the FIFO.
    char chain[4][PATH_MAX] = {};
    int chain_ok = 1;
    for (int i = 0; i < 4; ++i) {
      snprintf(chain[i], sizeof chain[i], "/tmp/abi-shebang-chain%d-XXXXXX", i);
      int cfd = mkstemp(chain[i]);
      if (cfd < 0) {
        chain_ok = 0;
        break;
      }
      close(cfd);
    }
    if (chain_ok) {
      for (int i = 0; i < 4; ++i) {
        if (i == 3) snprintf(shebang, sizeof shebang, "#!%s\n", fifo);
        else snprintf(shebang, sizeof shebang, "#!%s\n", chain[i + 1]);
        if (write_script(chain[i], shebang) != 0) {
          chain_ok = 0;
          break;
        }
      }
    }
    if (chain_ok) {
      g_script = chain[0];
      g_argv[0] = chain[0];
      g_argv[1] = NULL;
      abi_child("shebang four scripts to fifo", run_errno_child);
    } else {
      REC("fifo chain fixture", "failed");
    }
    for (int i = 0; i < 4; ++i)
      if (chain[i][0]) unlink(chain[i]);
    unlink(fifo);
  } else {
    REC("fifo fixture", "failed");
  }

  unlink(path);
  unlink(interp);
  ABI_END();
  return 0;
}
