// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <cstdint>
#include <cstring>

namespace idroid::mig {

// io_connect_method and io_connect_async_method return two counts, the
// word-padded bytes, scalars and the OOL byte count. The enclosing MIG
// writer lends only the payload area of its local reply, never guest memory.
struct MethodReply {
  uint8_t* data = nullptr;
  uint32_t capacity = 0;
  uint32_t written = 0;

  // A short destination must stay untouched for the ordinary MIG size path.
  bool write(const void* bytes, uint32_t len, const uint64_t* scalars, uint32_t count, uint64_t ool) {
    const uint64_t padded = (uint64_t{len} + 3) & ~uint64_t{3};
    const uint64_t size = 16 + padded + 8ull * count;
    if (!data || size > capacity) return false;
    std::memcpy(data, &len, 4);
    if (len) std::memcpy(data + 4, bytes, len);
    if (padded != len) std::memset(data + 4 + len, 0, padded - len);
    std::memcpy(data + 4 + padded, &count, 4);
    if (count) std::memcpy(data + 8 + padded, scalars, 8ull * count);
    std::memcpy(data + 8 + padded + 8ull * count, &ool, 8);
    written = static_cast<uint32_t>(size);
    return true;
  }
};

}  // namespace idroid::mig
