// SPDX-License-Identifier: GPL-3.0-or-later

// munmap(2) of nothing: a length of 0 is refused, and the mapping stays.

#include <errno.h>
#include <sys/mman.h>

#include "abi.h"

static char* page;

static void touch(void) { page[0] = 1; }

#define CALL(key, addr, len)                             \
  do {                                                   \
    int r = munmap((addr), (len));                       \
    REC(key, "r=%d errno=%d", r, r < 0 ? errno : 0);     \
  } while (0)

int main(void) {
  const size_t size = (size_t)getpagesize();
  page = mmap(NULL, 2 * size, PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE, -1, 0);
  if (page == MAP_FAILED) return 1;
  CALL("length 0", page, 0);
  abi_child("still mapped after length 0", touch);
  CALL("length 0 at no address", NULL, 0);
  CALL("an address off the page", page + 1, size);
  abi_child("still mapped after that", touch);
  CALL("one byte", page, 1);
  abi_child("the page of that byte", touch);
  CALL("the same page again", page, size);
  CALL("the rest", page + size, size);
  ABI_END();
  return 0;
}
