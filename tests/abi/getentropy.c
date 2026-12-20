// SPDX-License-Identifier: GPL-3.0-or-later

// getentropy(2): 256 bytes a call at most, and a buffer that is the caller's.

#include <errno.h>
#include <string.h>

#include "abi.h"

// <sys/random.h> declares it on a Mac; the iOS SDK has the call and no declaration.
int getentropy(void* buffer, size_t size);

#define CALL(key, buf, len)                              \
  do {                                                   \
    int r = getentropy((buf), (len));                    \
    REC(key, "r=%d errno=%d", r, r < 0 ? errno : 0);     \
  } while (0)

int main(void) {
  static unsigned char buf[512], zero[512];
  char* bad = (char*)8;  // no page of anybody's
  CALL("nothing", buf, 0);
  CALL("256 bytes", buf, 256);
  // 256 bytes that are all still zero were not written (one chance in 2^2048 otherwise).
  REC("256 bytes filled", "%s", memcmp(buf, zero, 256) ? "yes" : "no");
  // The last 32 of them on their own, which a call that filled only the start leaves zero.
  REC("to the last of them", "%s", memcmp(buf + 224, zero, 32) ? "yes" : "no");
  REC("and no further", "%s", memcmp(buf + 256, zero, 256) ? "no" : "yes");
  CALL("257 bytes", buf, 257);
  CALL("a buffer that is nobody's", bad, 16);
  CALL("nothing into such a buffer", bad, 0);
  CALL("257 bytes into such a buffer", bad, 257);
  CALL("no buffer", NULL, 16);
  ABI_END();
  return 0;
}
