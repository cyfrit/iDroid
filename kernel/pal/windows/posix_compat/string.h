// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include_next <string.h>
#ifndef IDROID_WIN_MEMMEM_DEFINED
#define IDROID_WIN_MEMMEM_DEFINED
inline void* memmem(const void* hay, size_t haylen, const void* needle, size_t needlelen) {
  if (needlelen == 0) return const_cast<void*>(hay);
  if (haylen < needlelen) return nullptr;
  const unsigned char* h = static_cast<const unsigned char*>(hay);
  const unsigned char* n = static_cast<const unsigned char*>(needle);
  const size_t limit = haylen - needlelen;
  for (size_t i = 0; i <= limit; ++i) {
    if (h[i] == n[0] && memcmp(h + i, n, needlelen) == 0) {
      return const_cast<unsigned char*>(h + i);
    }
  }
  return nullptr;
}
#endif
