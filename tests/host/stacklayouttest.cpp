// SPDX-License-Identifier: GPL-3.0-or-later
// Verify layout_stack_args's XNU-ordered string area, alignment, and trailing zero guard.
#include <sys/mman.h>
#include <unistd.h>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include "../../kernel/loader.cpp"

using namespace idroid::loader;

static void check(bool ok, const char* msg) {
  if (!ok) {
    fprintf(stderr, "stacklayouttest FAIL: %s\n", msg);
    std::abort();
  }
}

// Mirrors guest anti-injection scanners (e.g. QQ) that walk forward byte-by-byte from
// (*_NSGetEnviron())[0] with 8-byte unaligned loads up to 4096 bytes until a zero uint64_t.
static bool scan_env_forward(const char* env0, const char* needle) {
  const size_t needle_len = strlen(needle);
  check(needle_len >= sizeof(uint64_t), "needle at least 8 bytes");
  uint64_t prefix = 0;
  memcpy(&prefix, needle, sizeof prefix);
  uint64_t w = 0;
  memcpy(&w, env0, sizeof w);
  if (w == 0) return false;
  for (size_t off = 0; off < 0x1000; ++off) {
    if (w == prefix && memcmp(env0 + off, needle, needle_len) == 0) return true;
    memcpy(&w, env0 + off + 1, sizeof w);
    if (w == 0) return false;
  }
  return false;
}

int main() {
  const size_t page = static_cast<size_t>(sysconf(_SC_PAGESIZE));
  const size_t stack_size = 4 * page;
  void* raw = mmap(nullptr, stack_size + page, PROT_READ | PROT_WRITE,
                   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  check(raw != MAP_FAILED, "mmap test stack");
  // Place a PROT_NONE guard page immediately above hi, matching the worker stack guard at kMainStackTop.
  check(mprotect(static_cast<char*>(raw) + stack_size, page, PROT_NONE) == 0, "mprotect guard page");

  const uint64_t lo = reinterpret_cast<uintptr_t>(raw);
  const uint64_t hi = lo + stack_size;
  const uint64_t mh = 0x1008c4000ull;

  // 1. Standard XNU ordering, alignment, pointer table, and trailing zero bytes.
  {
    memset(raw, 0xaa, stack_size);
    const char* exec_apple = "executable_path=/private/var/containers/Bundle/Application/UUID/QQ.app/QQ";
    const char* argv[] = {"/private/var/containers/Bundle/Application/UUID/QQ.app/QQ", "--flag"};
    const char* envp[] = {"HOME=/var/mobile", "USER=mobile", "PATH=/usr/bin:/bin"};
    const char* apple[] = {"ptr_munge=0x1234", "main_stack=0x170000000,0x800000,0x16f800000,0x0",
                           "arm64e_abi=os"};

    const uint64_t sp = layout_stack_args(lo, hi, mh, exec_apple, 2, argv, 3, envp, 3, apple);
    check(sp >= lo && sp < hi, "sp in range");
    check((sp & 15ull) == 0, "sp 16-byte aligned");

    const uint64_t* p = reinterpret_cast<const uint64_t*>(sp);
    check(p[0] == mh, "mh slot");
    check(p[1] == 2, "argc slot");
    const uint64_t argv0 = p[2];
    const uint64_t argv1 = p[3];
    check(p[4] == 0, "argv NULL terminator");
    const uint64_t envp0 = p[5];
    const uint64_t envp1 = p[6];
    const uint64_t envp2 = p[7];
    check(p[8] == 0, "envp NULL terminator");
    const uint64_t apple0 = p[9];
    const uint64_t apple1 = p[10];
    const uint64_t apple2 = p[11];
    const uint64_t apple3 = p[12];
    check(p[13] == 0, "apple NULL terminator");

    check(strcmp(reinterpret_cast<const char*>(apple0), exec_apple) == 0, "exec_apple text");
    check(strcmp(reinterpret_cast<const char*>(argv0), argv[0]) == 0, "argv[0] text");
    check(strcmp(reinterpret_cast<const char*>(argv1), argv[1]) == 0, "argv[1] text");
    check(strcmp(reinterpret_cast<const char*>(envp0), envp[0]) == 0, "envp[0] text");
    check(strcmp(reinterpret_cast<const char*>(envp1), envp[1]) == 0, "envp[1] text");
    check(strcmp(reinterpret_cast<const char*>(envp2), envp[2]) == 0, "envp[2] text");
    check(strcmp(reinterpret_cast<const char*>(apple1), apple[0]) == 0, "apple[1] text");
    check(strcmp(reinterpret_cast<const char*>(apple2), apple[1]) == 0, "apple[2] text");
    check(strcmp(reinterpret_cast<const char*>(apple3), apple[2]) == 0, "apple[3] text");

    // XNU ascending string order: exec_apple < argv < envp < apple < hi - 16.
    check(sp + 14 * sizeof(uint64_t) <= apple0, "ptrs do not overlap string area");
    check((apple0 & 7ull) == 0, "string_area 8-byte aligned");
    check((argv0 & 7ull) == 0, "argv[0] 8-byte aligned");
    check((apple1 & 7ull) == 0, "apple[1] 8-byte aligned");
    check(apple0 < argv0 && argv0 < argv1 && argv1 < envp0 && envp0 < envp1 && envp1 < envp2 &&
              envp2 < apple1 && apple1 < apple2 && apple2 < apple3 && apple3 < hi - kStackTopZeroPad,
          "ascending XNU string order");
    check(envp0 == argv1 + strlen(argv[1]) + 1, "envp immediately follows argv");

    const uint8_t* tail = reinterpret_cast<const uint8_t*>(hi - kStackTopZeroPad);
    for (uint64_t i = 0; i < kStackTopZeroPad; ++i) check(tail[i] == 0, "trailing zero byte");
  }

  // 2. Forward 8-byte scan from envp[0] across all 8 tail-length moduli against the guard page.
  for (size_t pad = 0; pad < 8; ++pad) {
    memset(raw, 0xaa, stack_size);
    const char* exec_apple = "executable_path=/private/var/containers/Bundle/Application/UUID/QQ.app/QQ";
    const char* argv[] = {"/private/var/containers/Bundle/Application/UUID/QQ.app/QQ"};
    const char* envp_clean[] = {"USER=mobile", "HOME=/var/mobile", "LANG=en_US.UTF-8"};
    char tail_apple[16];
    snprintf(tail_apple, sizeof tail_apple, "tail=%.*s", static_cast<int>(pad), "xxxxxxx");
    const char* apple[] = {"ptr_munge=0x1", tail_apple};

    const uint64_t sp = layout_stack_args(lo, hi, mh, exec_apple, 1, argv, 3, envp_clean, 2, apple);
    check(sp != 0, "clean scan layout");
    const uint64_t* p = reinterpret_cast<const uint64_t*>(sp);
    const char* env0 = reinterpret_cast<const char*>(p[4]);
    check(!scan_env_forward(env0, "DYLD_INSERT_LIBRARIES"), "clean scan stops before guard page");

    const char* envp_injected[] = {"USER=mobile", "HOME=/var/mobile",
                                   "DYLD_INSERT_LIBRARIES=/usr/lib/foo.dylib"};
    const uint64_t sp2 =
        layout_stack_args(lo, hi, mh, exec_apple, 1, argv, 3, envp_injected, 2, apple);
    check(sp2 != 0, "injected scan layout");
    const uint64_t* p2 = reinterpret_cast<const uint64_t*>(sp2);
    const char* env0_2 = reinterpret_cast<const char*>(p2[4]);
    check(scan_env_forward(env0_2, "DYLD_INSERT_LIBRARIES"),
          "forward scan from envp[0] reaches later env entries");
  }

  // 3. Empty vectors and empty strings.
  {
    memset(raw, 0xaa, stack_size);
    const uint64_t sp = layout_stack_args(lo, hi, mh, "executable_path=/bin/sh", 0, nullptr, 0,
                                          nullptr, 0, nullptr);
    check(sp >= lo && sp < hi && (sp & 15ull) == 0, "empty vectors layout");
    const uint64_t* p = reinterpret_cast<const uint64_t*>(sp);
    check(p[0] == mh && p[1] == 0 && p[2] == 0 && p[3] == 0 && p[5] == 0, "empty vector nulls");
    check(strcmp(reinterpret_cast<const char*>(p[4]), "executable_path=/bin/sh") == 0,
          "empty vector exec_apple");

    const char* empty_argv[] = {""};
    const char* empty_envp[] = {"", "K=V"};
    const uint64_t sp2 = layout_stack_args(lo, hi, mh, "executable_path=/a", 1, empty_argv, 2,
                                           empty_envp, 0, nullptr);
    check(sp2 != 0, "empty string elements");
    const uint64_t* p2 = reinterpret_cast<const uint64_t*>(sp2);
    check(strcmp(reinterpret_cast<const char*>(p2[2]), "") == 0, "empty argv[0]");
    check(strcmp(reinterpret_cast<const char*>(p2[4]), "") == 0, "empty envp[0]");
    check(strcmp(reinterpret_cast<const char*>(p2[5]), "K=V") == 0, "envp[1] after empty");
  }

  // 4. Overflow and invalid arguments fail cleanly without writing out of bounds.
  {
    const char* argv[] = {"a"};
    check(layout_stack_args(hi, hi, mh, "executable_path=/a", 1, argv, 0, nullptr, 0, nullptr) == 0,
          "empty range rejected");
    check(layout_stack_args(lo, hi - 8, mh, "executable_path=/a", 1, argv, 0, nullptr, 0, nullptr) == 0,
          "unaligned hi rejected");
    check(layout_stack_args(lo, hi, mh, nullptr, 1, argv, 0, nullptr, 0, nullptr) == 0,
          "null exec_apple rejected");
    check(layout_stack_args(lo, hi, mh, "executable_path=/a", -1, argv, 0, nullptr, 0, nullptr) == 0,
          "negative argc rejected");
    check(layout_stack_args(lo, hi, mh, "executable_path=/a", 1, nullptr, 0, nullptr, 0, nullptr) == 0,
          "null argv with argc>0 rejected");
    const char* bad_argv[] = {nullptr};
    check(layout_stack_args(lo, hi, mh, "executable_path=/a", 1, bad_argv, 0, nullptr, 0, nullptr) == 0,
          "null argv element rejected");
    check(layout_stack_args(hi - 64, hi, mh, "executable_path=/a", 1, argv, 0, nullptr, 0, nullptr) == 0,
          "too-small buffer rejected");
  }

  munmap(raw, stack_size + page);
  puts("stacklayouttest: all ok");
  return 0;
}
