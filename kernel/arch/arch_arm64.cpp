// SPDX-License-Identifier: GPL-3.0-or-later
#if defined(__aarch64__)

#include "arch.h"
#include "signals.h"

#include <sys/auxv.h>

namespace idroid::arch {

void on_code_write(uint64_t guest_addr, size_t len) {
  __builtin___clear_cache(reinterpret_cast<char*>(guest_addr),
                          reinterpret_cast<char*>(guest_addr + len));
}

void on_code_invalidate_all() {}
void on_before_fork() {}
void on_after_fork(bool) {}
void on_global_cache_init(const uint64_t*, uint32_t, int, const char*) {}
void on_global_cache_attach(const char*) {}
void on_global_cache_set_enabled(bool) {}
void on_guest_range_changed(uint64_t, uint64_t) {}
void request_thread_pause(ThreadHost*) {}
void on_thread_retire(ThreadHost*) {}
void on_thread_park(ThreadHost*) {}
void init_cpu_backend() {}

uint64_t guest_capabilities(int ncpu) {
  unsigned long hw = getauxval(AT_HWCAP), hw2 = getauxval(AT_HWCAP2);
  uint64_t c = 0x100 /*AdvSIMD*/ | 0x400 /*Vfp*/ | 0x1000 /*Event*/ | 0x2000 /*FMA*/ |
               0x20 /*Cache64*/ | 0x80 /*FastThreadLocalStorage*/ | 0x800 /*UCNormalMemory*/;
  c |= static_cast<uint64_t>(ncpu & 0xFF) << 16;
  if (ncpu == 1) c |= 0x8000;
  if (hw & HWCAP_FPHP) c |= 0x8;
  if (hw & HWCAP_ASIMDHP) c |= 0x200;
  if (hw & HWCAP_ASIMDFHM) c |= 0x4000;
  if (hw & HWCAP_AES) c |= 0x01000000;
  if (hw & HWCAP_ATOMICS) c |= 0x02000000;
  if (hw & HWCAP_CRC32) c |= 0x04000000;
  if (hw & HWCAP_SHA512) c |= 0x80000000ull;
  if (hw & HWCAP_SHA3) c |= 0x100000000ull;
  if (hw & HWCAP_FCMA) c |= 0x200000000ull;
  if (hw & HWCAP_FLAGM) c |= 0x10000000000ull;
  if (hw2 & HWCAP2_FLAGM2) c |= 0x20000000000ull;
  if (hw & HWCAP_ASIMDDP) c |= 0x40000000000ull;
  if (hw & HWCAP_ASIMDRDM) c |= 0x80000000000ull;
  if (hw & HWCAP_SB) c |= 0x200000000000ull;
  if (hw2 & HWCAP2_FRINT) c |= 0x400000000000ull;
  if (hw & HWCAP_LRCPC) c |= 0x1000000000000ull;
  if (hw & HWCAP_ILRCPC) c |= 0x2000000000000ull;
  if (hw & HWCAP_JSCVT) c |= 0x4000000000000ull;
  if (hw & HWCAP_PACA) c |= 0x8000000000000ull;
  if (hw & HWCAP_DCPOP) c |= 0x10000000000000ull;
  if (hw2 & HWCAP2_DCPODP) c |= 0x20000000000000ull;
  if (hw & HWCAP_USCAT) c |= 0x40000000000000ull;
  if (hw & HWCAP_DIT) c |= 0x200000000000000ull;
  return c;
}

bool has_feature(Feature f) {
  const unsigned long hw = getauxval(AT_HWCAP), hw2 = getauxval(AT_HWCAP2);
  switch (f) {
    case Feature::Crc32: return (hw & HWCAP_CRC32) != 0;
    case Feature::Atomics: return (hw & HWCAP_ATOMICS) != 0;
    case Feature::Fhm: return (hw & HWCAP_ASIMDFHM) != 0;
    case Feature::Sha3: return (hw & HWCAP_SHA3) != 0;
    case Feature::Sha512: return (hw & HWCAP_SHA512) != 0;
    case Feature::Fcma: return (hw & HWCAP_FCMA) != 0;
    case Feature::Lse2: return (hw & HWCAP_USCAT) != 0;
    case Feature::Fp16: return (hw & HWCAP_FPHP) != 0;
    case Feature::DotProd: return (hw & HWCAP_ASIMDDP) != 0;
    case Feature::Jscvt: return (hw & HWCAP_JSCVT) != 0;
    case Feature::Lrcpc: return (hw & HWCAP_LRCPC) != 0;
    case Feature::Ilrcpc: return (hw & HWCAP_ILRCPC) != 0;
    case Feature::FlagM: return (hw & HWCAP_FLAGM) != 0;
    case Feature::FlagM2: return (hw2 & HWCAP2_FLAGM2) != 0;
    case Feature::Frint: return (hw2 & HWCAP2_FRINT) != 0;
    case Feature::I8mm: return (hw2 & HWCAP2_I8MM) != 0;
    case Feature::Bf16: return (hw2 & HWCAP2_BF16) != 0;
    case Feature::Dit: return (hw & HWCAP_DIT) != 0;
    case Feature::Dpb: return (hw & HWCAP_DCPOP) != 0;
    case Feature::Dpb2: return (hw2 & HWCAP2_DCPODP) != 0;
    case Feature::Sb: return (hw & HWCAP_SB) != 0;
    case Feature::Bti: return (hw2 & HWCAP2_BTI) != 0;
    case Feature::PAuth: return (hw & HWCAP_PACA) != 0;
  }
  return false;
}

}  // namespace idroid::arch

#endif  // __aarch64__
