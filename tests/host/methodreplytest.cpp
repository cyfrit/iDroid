// SPDX-License-Identifier: GPL-3.0-or-later
// Compare the direct IOConnect output with the old MIG vector layout, including
// embedded zeroes, unaligned 64-bit fields, padding and a short destination.
#include "../../kernel/method_reply.h"

#include <algorithm>
#include <array>
#include <cassert>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <vector>

using idroid::mig::MethodReply;

static std::vector<uint8_t> staged(const uint8_t* bytes, uint32_t n, const uint64_t* words,
                                   uint32_t count, uint64_t ool) {
  std::vector<uint8_t> payload;
  payload.reserve(16 + ((n + 3) & ~3u) + 8 * count);
  auto append = [&](const void* src, size_t size) {
    const auto* p = static_cast<const uint8_t*>(src);
    payload.insert(payload.end(), p, p + size);
  };
  append(&n, 4);
  if (n) append(bytes, n);
  while (payload.size() & 3) payload.push_back(0);
  append(&count, 4);
  for (uint32_t i = 0; i < count; ++i) append(words + i, 8);
  append(&ool, 8);
  return payload;
}

static void bench(const uint8_t* bytes, uint32_t n, const uint64_t* words) {
  using Clock = std::chrono::steady_clock;
  uint8_t out[4608];
  std::vector<double> results[2];
  for (int round = 0; round < 3; ++round) {
    for (bool direct : {false, true, true, false}) {
      const auto start = Clock::now();
      for (uint32_t i = 0; i < 100000; ++i) {
        if (direct) {
          MethodReply reply{out, sizeof out};
          if (!reply.write(bytes, n, words, 2, i)) std::abort();
        } else {
          auto v = staged(bytes, n, words, 2, i);
          std::memcpy(out, v.data(), v.size());
        }
        asm volatile("" : : "r"(out) : "memory");
      }
      const auto elapsed = std::chrono::duration<double, std::nano>(Clock::now() - start).count();
      results[direct].push_back(elapsed / 100000);
    }
  }
  std::printf("%u bytes, staged / direct ns:", n);
  for (auto& times : results) {
    std::sort(times.begin(), times.end());
    std::printf(" %.2f", (times[2] + times[3]) / 2);
  }
  std::puts("");
}

int main(int argc, char** argv) {
  uint8_t bytes[4096];
  uint64_t words[16];
  for (unsigned i = 0; i < sizeof bytes; ++i) bytes[i] = static_cast<uint8_t>(i * 37);
  for (unsigned i = 0; i < 16; ++i) words[i] = 0xfedcba9876543210ull + i;
  for (uint32_t n = 0; n <= sizeof bytes; ++n) {
    for (uint32_t count = 0; count <= 16; ++count) {
      const uint64_t ool = n ? 0 : 0x123456789abcdef0ull;
      const auto expected = staged(bytes, n, words, count, ool);
      const auto size = static_cast<uint32_t>(expected.size());
      std::array<uint8_t, 4608> out;
      out.fill(0xa5);
      MethodReply short_reply{out.data() + 1, size - 1};
      assert(!short_reply.write(bytes, n, words, count, ool));
      assert(!short_reply.written && std::all_of(out.begin(), out.end(), [](auto c) { return c == 0xa5; }));
      MethodReply reply{out.data() + 1, size};
      assert(reply.write(n ? bytes : nullptr, n, count ? words : nullptr, count, ool));
      assert(reply.written == size && !std::memcmp(reply.data, expected.data(), size));
      assert(out.front() == 0xa5 && out[size + 1] == 0xa5);
    }
  }
  MethodReply small{bytes, sizeof bytes};
  assert(!small.write(nullptr, UINT32_MAX, nullptr, 0, 0));
  assert(!small.write(nullptr, 0, nullptr, UINT32_MAX, 0));
  std::puts("method reply: 69649 layouts and short-buffer guards passed");
  if (argc == 2 && !std::strcmp(argv[1], "--bench"))
    for (uint32_t n : {0u, 32u, 256u, 4096u}) bench(bytes, n, words);
}
