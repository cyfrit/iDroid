// SPDX-License-Identifier: GPL-3.0-or-later
// Guard-page and ARC fast-path checks for the iOS 27.2.1 shared cache.
#include "aot_format.h"
#include <cassert>
#include <initializer_list>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

int main(int argc, char **argv) {
    assert(argc == 2);
    int fd = open(argv[1], O_RDONLY);
    struct stat st{};
    assert(fd >= 0 && !fstat(fd, &st));
    auto *map = (unsigned char *)mmap(nullptr, st.st_size, PROT_READ | PROT_EXEC, MAP_PRIVATE, fd, 0);
    assert(map != MAP_FAILED);
    auto &h = *reinterpret_cast<AotHeader*>(map);
    assert(h.magic == IDROID_AOT_MAGIC);
    auto *slots = reinterpret_cast<AotSlot*>(map + h.hash_offset);
    using Fn = const void*;
    auto find = [&](uint64_t pc) -> Fn {
        for (size_t i = 0; i != h.hash_size; ++i)
            if (slots[i].guest_pc == pc)
                return reinterpret_cast<Fn>(map + h.code_offset + slots[i].code_off);
        return nullptr;
    };
    auto compare = find(0x18c39e3d0);
    assert(compare);
    auto len = find(0x18c39e8e0), chr = find(0x18c39e740);
    auto give = find(0x180407f00), claim = find(0x18042f240);
    auto keep = find(0x18040e8bc), retain = find(0x180406804);
    assert(len && chr && give && claim && keep && retain);
    alignas(16) AotState s{};
    (void)0;
    const size_t page = sysconf(_SC_PAGESIZE);
    auto *buf = (char *)mmap(nullptr, 3 * page, PROT_NONE, MAP_ANONYMOUS | MAP_PRIVATE | MAP_32BIT, -1, 0);
    assert(buf != MAP_FAILED && !mprotect(buf + page, page, PROT_READ | PROT_WRITE));
    auto *end = buf + 2 * page;
    memset(buf + page, 'a', page);
    end[-1] = 0;
    s.x[30] = 0x12345678;
    for (size_t i = 0; i != page; ++i) {
        auto *str = end - i - 1;
        s.x[0] = uintptr_t(str);
        assert(idroid_call_aot_fastcc(len, &s) == s.x[30] && s.x[0] == i);
        for (int ch : {0, 97, 98, 353}) {
            s.x[0] = uintptr_t(str);
            s.x[1] = ch;
            assert(idroid_call_aot_fastcc(chr, &s) == s.x[30] && s.x[0] == uintptr_t(strchr(str, ch)));
        }
    }
    // A library thunk may clobber volatile scratch registers. Validate
    // memcmp as an AAPCS call including its int result and preserved state.
    auto *lhs = buf + page;
    auto *rhs = end - 1024;
    for (size_t n = 0; n <= 1024; ++n) {
        memset(lhs, 'x', 1024);
        memset(rhs, 'x', 1024);
        for (int delta : {0, -1, 1}) {
            auto *right = end - n;
            if (n) right[n-1] = char('x'+delta);
            s.x[0] = uintptr_t(lhs);
            s.x[1] = uintptr_t(right);
            s.x[2] = n;
            for (int r = 19; r <= 29; ++r) s.x[r] = 0x55550000u + r;
            assert(idroid_call_aot_fastcc(compare, &s) == s.x[30]);
            assert(int32_t(s.x[0]) == (n ? -delta : 0));
            for (int r = 19; r <= 29; ++r) assert(s.x[r] == 0x55550000u + r);
        }
    }
    auto *obj = reinterpret_cast<uint64_t*>(buf + page);
    auto *cls = obj + 16;
    auto *rw = cls + 16;
    auto *tls = rw + 16;
    memset(obj, 0, page);
    obj[0] = uintptr_t(cls) | 1 | (2ull << 56);
    const auto initial_isa = obj[0];
    cls[4] = uintptr_t(rw) | 4;
    rw[0] = 1;
    s.x[0] = uintptr_t(obj);
    s.x[18] = uintptr_t(tls);
    for (auto f : {give, keep}) {
        auto lr = s.x[30] = 0x20001000;
        assert(idroid_call_aot_fastcc(f, &s) == lr);
        assert(tls[44] == (uintptr_t(obj) | 1) && tls[45] == lr);
        if (f == give) {
            s.x[30] += 4;
            assert(idroid_call_aot_fastcc(claim, &s) == lr + 4 && !tls[44] && !tls[45]);
            s.x[30] = lr;
            assert(idroid_call_aot_fastcc(give, &s) == lr);
            s.x[30] += 8;
            assert(idroid_call_aot_fastcc(retain, &s) == lr + 8 && !tls[44] && !tls[45]);
        }
        assert(obj[0] == initial_isa + (f == keep ? 1ull << 56 : 0));
        assert(s.x[0] == uintptr_t(obj));
    }
    printf("HLE guard-page and ARC checks passed (%zu string calls)\n", page * 5);
}
