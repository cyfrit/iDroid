// SPDX-License-Identifier: GPL-3.0-or-later
// Parses iOS dyld_shared_cache_arm64e* subcaches: mappings, Mach-O images,
// LC_FUNCTION_STARTS, export tries, branch islands, and verified HLE entries.
#pragma once
#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <string>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#include <unordered_map>
#include <vector>

namespace idroid_aot {

struct DscMapping {
    uint64_t vm_lo;
    uint64_t vm_hi;
    uint64_t file_off;
    const uint8_t* base;
    size_t file_len;
    uint32_t init_prot;
};

struct FuncInfo {
    uint64_t start;
    uint64_t end;
    std::string dylib;
    std::string name;
};

struct HleTarget {
    uint64_t pc;
    uint64_t aux;
    uint32_t kind;
};

inline uint64_t read_uleb128(const uint8_t* buf, size_t len, size_t& pos) {
    uint64_t val = 0;
    unsigned shift = 0;
    while (pos < len) {
        uint8_t b = buf[pos++];
        val |= uint64_t(b & 0x7fu) << shift;
        if ((b & 0x80u) == 0) break;
        shift += 7;
    }
    return val;
}

template <typename T>
inline T rd_le(const uint8_t* p) {
    T v;
    memcpy(&v, p, sizeof(T));
    return v;
}

class DyldSharedCache {
public:
    uint64_t uuid_lo = 0, uuid_hi = 0;
    uint64_t ro_lo = UINT64_MAX, ro_hi = 0;
    std::vector<DscMapping> mappings;
    std::unordered_map<uint64_t, HleTarget> hle_map;
    std::vector<FuncInfo> hle_slow_funcs;

    ~DyldSharedCache() {
        for (auto& f : files_) {
            if (f.ptr && f.ptr != MAP_FAILED) munmap(f.ptr, f.len);
            if (f.fd >= 0) close(f.fd);
        }
    }

    bool load(const std::string& cache_dir) {
        DIR* d = opendir(cache_dir.c_str());
        if (!d) return false;
        std::vector<std::string> names;
        while (auto* de = readdir(d)) {
            std::string n = de->d_name;
            if (n.rfind("dyld_shared_cache_arm64e", 0) != 0) continue;
            auto dot = n.rfind('.');
            if (dot != std::string::npos) {
                std::string ext = n.substr(dot);
                if (ext == ".atlas" || ext == ".symbols" || ext == ".map" || ext == ".json") continue;
            }
            names.push_back(n);
        }
        closedir(d);
        std::sort(names.begin(), names.end());
        if (names.empty()) return false;

        for (size_t fi = 0; fi < names.size(); ++fi) {
            std::string full = cache_dir + "/" + names[fi];
            int fd = open(full.c_str(), O_RDONLY);
            if (fd < 0) continue;
            struct stat st{};
            if (fstat(fd, &st) != 0 || st.st_size < 0x200) { close(fd); continue; }
            void* ptr = mmap(nullptr, st.st_size, PROT_READ, MAP_PRIVATE, fd, 0);
            if (ptr == MAP_FAILED) { close(fd); continue; }
            files_.push_back({fd, ptr, static_cast<size_t>(st.st_size)});
            const auto* mm = static_cast<const uint8_t*>(ptr);
            if (memcmp(mm, "dyld_v1", 7) != 0) continue;
            if (names[fi] == "dyld_shared_cache_arm64e") {
                main_mm_ = mm;
                main_len_ = static_cast<size_t>(st.st_size);
                uuid_lo = rd_le<uint64_t>(mm + 0x58);
                uuid_hi = rd_le<uint64_t>(mm + 0x60);
            }
            uint32_t moff = rd_le<uint32_t>(mm + 0x10);
            uint32_t mcnt = rd_le<uint32_t>(mm + 0x14);
            for (uint32_t i = 0; i < mcnt; ++i) {
                const uint8_t* mp = mm + moff + i * 32;
                uint64_t addr = rd_le<uint64_t>(mp);
                uint64_t size = rd_le<uint64_t>(mp + 8);
                uint64_t foff = rd_le<uint64_t>(mp + 16);
                uint32_t initp = rd_le<uint32_t>(mp + 28);
                mappings.push_back({addr, addr + size, foff, mm, static_cast<size_t>(st.st_size), initp});
                if (initp & 4u) { // PROT_EXEC
                    if (addr < ro_lo) ro_lo = addr;
                    if (addr + size > ro_hi) ro_hi = addr + size;
                }
            }
        }
        std::sort(mappings.begin(), mappings.end(),
                  [](const DscMapping& a, const DscMapping& b) { return a.vm_lo < b.vm_lo; });
        return main_mm_ != nullptr;
    }

    size_t load_extra_macho(const std::string& path, uint64_t base_va,
                            std::vector<FuncInfo>& out_funcs,
                            std::vector<uint64_t>& out_hot_pcs) {
        int fd = open(path.c_str(), O_RDONLY);
        if (fd < 0) {
            fprintf(stderr, "idroid-aot: cannot open extra macho %s\n", path.c_str());
            return 0;
        }
        struct stat st{};
        if (fstat(fd, &st) != 0 || st.st_size < 0x1000) { close(fd); return 0; }
        void* ptr = mmap(nullptr, st.st_size, PROT_READ, MAP_PRIVATE, fd, 0);
        if (ptr == MAP_FAILED) { close(fd); return 0; }
        files_.push_back({fd, ptr, static_cast<size_t>(st.st_size)});
        const auto* mm = static_cast<const uint8_t*>(ptr);
        size_t flen = static_cast<size_t>(st.st_size);
        if (rd_le<uint32_t>(mm) != 0xfeedfacfu) return 0;
        uint32_t ncmds = rd_le<uint32_t>(mm + 16);
        size_t off = 32;
        uint64_t text_vmaddr = 0;
        uint64_t text_sect_lo = 0, text_sect_hi = 0;
        uint64_t auth_stubs_lo = 0, auth_stubs_hi = 0;
        uint64_t objc_stubs_lo = 0, objc_stubs_hi = 0;
        uint32_t fn_off = 0, fn_sz = 0;
        std::string dname = path;
        auto slash = dname.rfind("/");
        if (slash != std::string::npos) dname = dname.substr(slash + 1);
        for (uint32_t i = 0; i < ncmds && off + 8 <= flen; ++i) {
            uint32_t cmd = rd_le<uint32_t>(mm + off);
            uint32_t cmdsize = rd_le<uint32_t>(mm + off + 4);
            if (cmdsize < 8 || off + cmdsize > flen) break;
            if (cmd == 0x19u && cmdsize >= 72) { // LC_SEGMENT_64
                uint64_t vmaddr = rd_le<uint64_t>(mm + off + 24);
                uint64_t vmsize = rd_le<uint64_t>(mm + off + 32);
                uint64_t fileoff = rd_le<uint64_t>(mm + off + 40);
                uint64_t filesize = rd_le<uint64_t>(mm + off + 48);
                uint32_t initprot = rd_le<uint32_t>(mm + off + 60);
                uint32_t nsects = rd_le<uint32_t>(mm + off + 64);
                if (filesize > 0 && fileoff + filesize <= flen) {
                    mappings.push_back({base_va + vmaddr, base_va + vmaddr + filesize,
                                        fileoff, mm, flen, initprot});
                }
                if (initprot & 4u) {
                    if (base_va + vmaddr < ro_lo) ro_lo = base_va + vmaddr;
                    if (base_va + vmaddr + vmsize > ro_hi) ro_hi = base_va + vmaddr + vmsize;
                }
                if (memcmp(mm + off + 8, "__TEXT", 6) == 0) {
                    text_vmaddr = vmaddr;
                    size_t soff = off + 72;
                    for (uint32_t s = 0; s < nsects && soff + 80 <= off + cmdsize; ++s, soff += 80) {
                        char sname[17]{};
                        memcpy(sname, mm + soff, 16);
                        uint64_t saddr = rd_le<uint64_t>(mm + soff + 32);
                        uint64_t ssize = rd_le<uint64_t>(mm + soff + 40);
                        if (strcmp(sname, "__text") == 0) {
                            text_sect_lo = base_va + saddr;
                            text_sect_hi = base_va + saddr + ssize;
                        } else if (strcmp(sname, "__auth_stubs") == 0) {
                            auth_stubs_lo = base_va + saddr;
                            auth_stubs_hi = base_va + saddr + ssize;
                        } else if (strcmp(sname, "__objc_stubs") == 0) {
                            objc_stubs_lo = base_va + saddr;
                            objc_stubs_hi = base_va + saddr + ssize;
                        }
                    }
                }
            } else if (cmd == 0x26u && cmdsize >= 16) { // LC_FUNCTION_STARTS
                fn_off = rd_le<uint32_t>(mm + off + 8);
                fn_sz = rd_le<uint32_t>(mm + off + 12);
            }
            off += cmdsize;
        }
        std::sort(mappings.begin(), mappings.end(),
                  [](const DscMapping& a, const DscMapping& b) { return a.vm_lo < b.vm_lo; });
        size_t added = 0;
        if (fn_off && fn_sz && fn_off + fn_sz <= flen && text_sect_hi > text_sect_lo) {
            std::vector<uint64_t> starts;
            size_t pos = 0;
            uint64_t cur = base_va + text_vmaddr;
            while (pos < fn_sz) {
                uint64_t delta = read_uleb128(mm + fn_off, fn_sz, pos);
                if (delta == 0) break;
                cur += delta;
                if (cur >= text_sect_lo && cur < text_sect_hi && (cur & 3) == 0) {
                    starts.push_back(cur);
                }
            }
            std::sort(starts.begin(), starts.end());
            starts.erase(std::unique(starts.begin(), starts.end()), starts.end());
            for (size_t i = 0; i < starts.size(); ++i) {
                uint64_t end_va = (i + 1 < starts.size()) ? starts[i + 1] : text_sect_hi;
                if (end_va > starts[i]) {
                    out_funcs.push_back({starts[i], end_va, dname, ""});
                    out_hot_pcs.push_back(starts[i]);
                    ++added;
                }
            }
        }
        if (auth_stubs_hi > auth_stubs_lo) {
            for (uint64_t a = auth_stubs_lo; a + 16 <= auth_stubs_hi; a += 16) {
                out_funcs.push_back({a, a + 16, dname, ""});
                out_hot_pcs.push_back(a);
                ++added;
            }
        }
        if (objc_stubs_hi > objc_stubs_lo) {
            for (uint64_t a = objc_stubs_lo; a + 12 <= objc_stubs_hi; a += 12) {
                out_funcs.push_back({a, a + 12, dname, ""});
                out_hot_pcs.push_back(a);
                ++added;
            }
        }
        printf("idroid-aot: loaded %zu extra Mach-O functions from %s @ 0x%llx\n",
               added, dname.c_str(), (unsigned long long)base_va);
        return added;
    }

    const uint8_t* vm_ptr(uint64_t va, size_t need = 4) const {
        auto it = std::upper_bound(mappings.begin(), mappings.end(), va,
                                   [](uint64_t v, const DscMapping& m) { return v < m.vm_lo; });
        if (it == mappings.begin()) return nullptr;
        --it;
        if (va < it->vm_lo || va + need > it->vm_hi) return nullptr;
        uint64_t off = it->file_off + (va - it->vm_lo);
        if (off + need > it->file_len) return nullptr;
        return it->base + off;
    }

    bool is_exec_pc(uint64_t va) const {
        auto it = std::upper_bound(mappings.begin(), mappings.end(), va,
                                   [](uint64_t v, const DscMapping& m) { return v < m.vm_lo; });
        if (it == mappings.begin()) return false;
        --it;
        return va >= it->vm_lo && va + 4 <= it->vm_hi && (it->init_prot & 4u) != 0;
    }

    bool read_u32(uint64_t va, uint32_t& out) const {
        const uint8_t* p = vm_ptr(va, 4);
        if (!p) return false;
        out = rd_le<uint32_t>(p);
        return true;
    }

    static uint64_t decode_adrp_add(uint64_t pc, uint32_t w0, uint32_t w1) {
        int64_t immhi = static_cast<int32_t>((w0 >> 5) & 0x7ffffu);
        if (immhi & 0x40000) immhi |= ~0x7ffffll;
        int64_t immlo = (w0 >> 29) & 3u;
        int64_t adrp_off = ((immhi << 2) | immlo) << 12;
        uint64_t add_imm = (w1 >> 10) & 0xfffu;
        if (w1 & (1u << 22)) add_imm <<= 12;
        return (pc & ~0xfffull) + static_cast<uint64_t>(adrp_off) + add_imm;
    }

    uint64_t resolve_branch_island(uint64_t target) const {
        uint64_t cur = target;
        for (int hop = 0; hop < 2; ++hop) {
            if ((cur & 3) != 0 || !is_exec_pc(cur)) break;
            uint32_t w0, w1, w2, w3;
            if (!read_u32(cur, w0) || !read_u32(cur + 4, w1) || !read_u32(cur + 8, w2)) break;
            uint64_t dest = 0;
            if ((w0 & 0x9f00001fu) == 0x90000010u &&
                (w1 & 0xff8003ffu) == 0x91000210u &&
                w2 == 0xd61f0200u) {
                dest = decode_adrp_add(cur, w0, w1);
            } else if ((w0 & 0x9f00001fu) == 0x10000010u &&
                       (w1 & 0xffe0001fu) == 0xd2800011u &&
                       (w2 == 0x8b115610u || w2 == 0xcb115610u) &&
                       read_u32(cur + 12, w3) && w3 == 0xd61f0200u) {
                int64_t immhi = static_cast<int32_t>((w0 >> 5) & 0x7ffffu);
                if (immhi & 0x40000) immhi |= ~0x7ffffll;
                int64_t immlo = (w0 >> 29) & 3u;
                int64_t adr_off = (immhi << 2) | immlo;
                uint64_t imm16 = (w1 >> 5) & 0xffffu;
                dest = (w2 == 0x8b115610u)
                    ? (cur + static_cast<uint64_t>(adr_off) + (imm16 << 21))
                    : (cur + static_cast<uint64_t>(adr_off) - (imm16 << 21));
            } else {
                break;
            }
            if ((dest & 3) != 0 || dest == cur || !is_exec_pc(dest)) break;
            cur = dest;
        }
        return cur;
    }


    bool match_objc_stub(uint64_t pc, uint64_t& out_sel_va, uint64_t& out_msgsend_va) const {
        if ((pc & 3) != 0 || !is_exec_pc(pc)) return false;
        uint32_t w0, w1, w2;
        if (!read_u32(pc, w0) || !read_u32(pc + 4, w1) || !read_u32(pc + 8, w2)) return false;
        // adrp x1, #page; add x1, x1, #off; b _objc_msgSend
        if ((w0 & 0x9f00001fu) == 0x90000001u &&
            (w1 & 0xff8003ffu) == 0x91000021u &&
            (w2 & 0xfc000000u) == 0x14000000u) {
            out_sel_va = decode_adrp_add(pc, w0, w1);
            int64_t s26 = static_cast<int32_t>((w2 & 0x03ffffffu) << 6) >> 6;
            uint64_t raw_dest = (pc + 8) + static_cast<uint64_t>(s26 << 2);
            out_msgsend_va = resolve_branch_island(raw_dest);
            return true;
        }
        return false;
    }

    bool match_auth_got_stub(uint64_t pc, uint64_t& out_got_va) const {
        if ((pc & 3) != 0 || !is_exec_pc(pc)) return false;
        uint32_t w0, w1, w2, w3;
        if (!read_u32(pc, w0) || !read_u32(pc + 4, w1) || !read_u32(pc + 8, w2)) return false;
        // Form 1 (3 insns): adrp x16, #page; ldr x16, [x16, #uimm*8]; br x16
        if ((w0 & 0x9f00001fu) == 0x90000010u &&
            (w1 & 0xffc003ffu) == 0xf9400210u &&
            w2 == 0xd61f0200u) {
            int64_t immhi = static_cast<int32_t>((w0 >> 5) & 0x7ffffu);
            if (immhi & 0x40000) immhi |= ~0x7ffffll;
            int64_t immlo = (w0 >> 29) & 3u;
            int64_t adrp_off = ((immhi << 2) | immlo) << 12;
            uint64_t ldr_off = static_cast<uint64_t>((w1 >> 10) & 0xfffu) << 3;
            out_got_va = (pc & ~0xfffull) + static_cast<uint64_t>(adrp_off) + ldr_off;
            return true;
        }
        // Form 2 (4 insns): adrp x17, #page; add x17, x17, #off; ldr x16, [x17]; braa x16, x17 (or br x16)
        if (read_u32(pc + 12, w3) &&
            (w0 & 0x9f00001fu) == 0x90000011u &&
            (w1 & 0xff8003ffu) == 0x91000231u &&
            w2 == 0xf9400230u &&
            (w3 == 0xd71f0a11u || w3 == 0xd61f0200u)) {
            out_got_va = decode_adrp_add(pc, w0, w1);
            return true;
        }
        return false;
    }

    void collect_functions_and_hle(const std::vector<std::string>& want_dylibs,
                                   std::vector<FuncInfo>& out_funcs,
                                   bool include_hle_imgs = true) {
        if (!main_mm_) return;
        uint32_t ioff = rd_le<uint32_t>(main_mm_ + 0x18);
        uint32_t icnt = rd_le<uint32_t>(main_mm_ + 0x1c);
        if (icnt == 0) {
            ioff = rd_le<uint32_t>(main_mm_ + 0x1c0);
            icnt = rd_le<uint32_t>(main_mm_ + 0x1c4);
        }
        for (uint32_t i = 0; i < icnt; ++i) {
            const uint8_t* ent = main_mm_ + ioff + size_t(i) * 32;
            uint64_t mh_va = rd_le<uint64_t>(ent);
            uint32_t path_off = rd_le<uint32_t>(ent + 24);
            if (path_off >= main_len_) continue;
            const char* full_path = reinterpret_cast<const char*>(main_mm_ + path_off);
            const char* slash = strrchr(full_path, '/');
            std::string short_name = slash ? (slash + 1) : full_path;

            bool is_hle_img = (strcmp(full_path, "/usr/lib/system/libsystem_platform.dylib") == 0 ||
                               strncmp(full_path, "/usr/lib/objc/libobjcMsgSend", 28) == 0 ||
                               strcmp(full_path, "/usr/lib/libobjc.A.dylib") == 0);
            bool want = want_dylibs.empty();
            for (const auto& w : want_dylibs) {
                if (w == short_name || w == full_path) { want = true; break; }
            }
            if (!want && (!include_hle_imgs || !is_hle_img)) continue;

            const uint8_t* mh = vm_ptr(mh_va, 32);
            if (!mh || rd_le<uint32_t>(mh) != 0xfeedfacfu) continue;
            uint32_t ncmds = rd_le<uint32_t>(mh + 16);
            uint64_t text_lo = 0, text_hi = 0, le_vm = 0, le_foff = 0;
            uint32_t exp_off = 0, exp_sz = 0, fs_off = 0, fs_sz = 0;
            uint64_t pos = mh_va + 32;
            for (uint32_t c = 0; c < ncmds; ++c) {
                const uint8_t* lc = vm_ptr(pos, 8);
                if (!lc) break;
                uint32_t cmd = rd_le<uint32_t>(lc);
                uint32_t csz = rd_le<uint32_t>(lc + 4);
                const uint8_t* full_lc = vm_ptr(pos, csz);
                if (!full_lc) break;
                if (cmd == 0x19 && csz >= 72) { // LC_SEGMENT_64
                    if (strncmp(reinterpret_cast<const char*>(full_lc + 8), "__TEXT", 16) == 0) {
                        uint32_t nsects = rd_le<uint32_t>(full_lc + 64);
                        for (uint32_t si = 0; si < nsects && 72 + (si + 1) * 80 <= csz; ++si) {
                            const uint8_t* sec = full_lc + 72 + si * 80;
                            if (strncmp(reinterpret_cast<const char*>(sec), "__text", 16) == 0) {
                                text_lo = rd_le<uint64_t>(sec + 32);
                                text_hi = text_lo + rd_le<uint64_t>(sec + 40);
                                break;
                            }
                        }
                    } else if (strncmp(reinterpret_cast<const char*>(full_lc + 8), "__LINKEDIT", 16) == 0) {
                        le_vm = rd_le<uint64_t>(full_lc + 24);
                        le_foff = rd_le<uint64_t>(full_lc + 40);
                    }
                } else if (cmd == 0x80000033u && csz >= 16) { // LC_DYLD_EXPORTS_TRIE
                    exp_off = rd_le<uint32_t>(full_lc + 8);
                    exp_sz = rd_le<uint32_t>(full_lc + 12);
                } else if (cmd == 0x80000022u && csz >= 48) { // LC_DYLD_INFO_ONLY
                    exp_off = rd_le<uint32_t>(full_lc + 40);
                    exp_sz = rd_le<uint32_t>(full_lc + 44);
                } else if (cmd == 0x26u && csz >= 16) { // LC_FUNCTION_STARTS
                    fs_off = rd_le<uint32_t>(full_lc + 8);
                    fs_sz = rd_le<uint32_t>(full_lc + 12);
                }
                pos += csz;
            }

            std::unordered_map<uint64_t, std::string> exports_by_addr;
            std::unordered_map<std::string, uint64_t> exports_by_name;
            if (exp_off && exp_sz && le_vm) {
                const uint8_t* trie = vm_ptr(le_vm + (exp_off - le_foff), exp_sz);
                if (trie) {
                    struct Node { size_t off; std::string pfx; };
                    std::vector<Node> st = {{0, ""}};
                    while (!st.empty()) {
                        auto cur = std::move(st.back());
                        st.pop_back();
                        if (cur.off >= exp_sz) continue;
                        size_t p = cur.off;
                        uint64_t tsz = read_uleb128(trie, exp_sz, p);
                        if (tsz != 0 && p + tsz <= exp_sz) {
                            size_t p2 = p;
                            uint64_t flags = read_uleb128(trie, exp_sz, p2);
                            if ((flags & 0x08u) == 0) {
                                uint64_t sym_off = read_uleb128(trie, exp_sz, p2);
                                uint64_t sym_va = mh_va + sym_off;
                                exports_by_addr[sym_va] = cur.pfx;
                                exports_by_name[cur.pfx] = sym_va;
                            }
                        }
                        p += tsz;
                        if (p >= exp_sz) continue;
                        uint8_t nch = trie[p++];
                        for (uint8_t k = 0; k < nch && p < exp_sz; ++k) {
                            const char* es = reinterpret_cast<const char*>(trie + p);
                            size_t elen = strnlen(es, exp_sz - p);
                            std::string edge(es, elen);
                            p += elen + 1;
                            if (p >= exp_sz) break;
                            uint64_t coff = read_uleb128(trie, exp_sz, p);
                            st.push_back({static_cast<size_t>(coff), cur.pfx + edge});
                        }
                    }
                }
            }

            // Register verified HLE targets (matching kernel/loader.cpp!)
            if (is_hle_img) {
                register_hle_from_exports(full_path, exports_by_name);
            }

            if ((!want && !is_hle_img) || !fs_off || !fs_sz || !le_vm || text_hi <= text_lo) continue;
            const uint8_t* fbuf = vm_ptr(le_vm + (fs_off - le_foff), fs_sz);
            if (!fbuf) continue;
            std::vector<uint64_t> starts;
            size_t fp = 0;
            uint64_t cur = mh_va;
            while (fp < fs_sz) {
                uint64_t delta = read_uleb128(fbuf, fs_sz, fp);
                if (delta == 0) break;
                cur += delta;
                if (cur >= text_lo && cur < text_hi) starts.push_back(cur);
            }
            for (size_t k = 0; k < starts.size(); ++k) {
                uint64_t s = starts[k];
                uint64_t e = (k + 1 < starts.size()) ? starts[k + 1] : text_hi;
                if (e <= s || (s & 3) != 0 || (e - s) > 256 * 1024) continue;
                auto it = exports_by_addr.find(s);
                std::string fname = (it != exports_by_addr.end()) ? it->second : "";
                auto hit = hle_map.find(s);
                if (hit != hle_map.end()) {
                    // Save original ARM64 function for in-AOT `aot_slow_<pc>` direct `jmp rel32`!
                    hle_slow_funcs.push_back({s, e, short_name, std::move(fname)});
                    continue;
                }
                if (want || is_hle_img) {
                    out_funcs.push_back({s, e, short_name, std::move(fname)});
                }
            }
        }
    }

private:
    struct MappedFile { int fd; void* ptr; size_t len; };
    std::vector<MappedFile> files_;
    const uint8_t* main_mm_ = nullptr;
    size_t main_len_ = 0;

    void register_hle_from_exports(const char* full_path,
                                   const std::unordered_map<std::string, uint64_t>& exp) {
        auto get = [&](const char* sym) -> uint64_t {
            auto it = exp.find(sym);
            return it != exp.end() ? it->second : 0;
        };
        if (strcmp(full_path, "/usr/lib/system/libsystem_platform.dylib") == 0) {
            const struct { uint32_t k; const char* s; } plats[] = {
                {1, "__platform_memmove"}, {2, "__platform_bzero"}, {3, "__platform_memset"},
                {4, "__platform_memcmp"},  {5, "__platform_strlen"}, {6, "__platform_strcmp"}, {15, "__platform_memchr"}, {16, "__platform_strchr"},
            };
            for (auto& p : plats) if (uint64_t va = get(p.s)) hle_map[va] = {va, 0, p.k};
        } else if (strncmp(full_path, "/usr/lib/objc/libobjcMsgSend", 28) == 0) {
            if (uint64_t va = get("_objc_msgSend")) {
                const uint32_t* c = reinterpret_cast<const uint32_t*>(vm_ptr(va, 0xd0));
                if (c && c[0] == 0xf100001fu && c[9] == 0x3700030bu &&
                    (c[35] & 0x9f00001fu) == 0x90000009u && c[47] == 0x937e9631u) {
                    hle_map[va] = {va, decode_adrp_add(va + 0x8c, c[35], c[36]), 7};
                }
            }
            if (uint64_t va = get("_objc_msgSendSuper2")) {
                const uint32_t* c = reinterpret_cast<const uint32_t*>(vm_ptr(va, 0xc8));
                if (c && c[0] == 0xa9404400u && c[7] == 0x3700030bu &&
                    (c[33] & 0x9f00001fu) == 0x90000009u && c[45] == 0x937e9631u) {
                    hle_map[va] = {va, decode_adrp_add(va + 33 * 4, c[33], c[34]), 8};
                }
            }
            if (uint64_t va = get("_cache_getImp")) {
                const uint32_t* c = reinterpret_cast<const uint32_t*>(vm_ptr(va, 0xd4));
                if (c && c[0] == 0xaa0003f0u && c[3] == 0x370003ebu &&
                    (c[36] & 0x9f00001fu) == 0x90000009u && c[48] == 0x937e9631u) {
                    hle_map[va] = {va, decode_adrp_add(va + 36 * 4, c[36], c[37]), 9};
                }
            }
        } else if (strcmp(full_path, "/usr/lib/libobjc.A.dylib") == 0) {
            static const uint32_t kRegs[] = {
                0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,19,20,21,22,23,24,25,26,27,28
            };
            for (uint32_t rn : kRegs) {
                char sym[32];
                snprintf(sym, sizeof sym, "_objc_retain_x%u", rn);
                if (uint64_t va = get(sym)) hle_map[va] = {va, rn, 10};
                snprintf(sym, sizeof sym, "_objc_release_x%u", rn);
                if (uint64_t va = get(sym)) hle_map[va] = {va, rn, 11};
            }
            if (uint64_t va = get("_objc_opt_class")) hle_map[va] = {va, 0, 12};
            if (uint64_t va = get("_objc_opt_isKindOfClass")) hle_map[va] = {va, 0, 13};
            if (uint64_t va = get("_objc_retainAutoreleasedReturnValue")) {
                auto *c = reinterpret_cast<const uint32_t*>(vm_ptr(va, 76));
                if (c && c[6] == 0xf940b100 && c[9] == 0xf940b501 && c[16] == 0xa9167d1f && c[17] == 0xf100213f)
                    hle_map[va] = {va, 0, 17};
            }
            for (unsigned k : {18u, 19u}) {
                auto va = get(k == 18 ? "_objc_autoreleaseReturnValue" : "_objc_retainAutoreleaseReturnValue");
                auto *c = va ? reinterpret_cast<const uint32_t*>(vm_ptr(va, 220)) : nullptr;
                if (c && c[7] == 0xf940b2a0 && c[11] == 0xf940b6a1 && c[15] == 0xb27d9fea &&
                    c[16] == 0xf2e1e00a && c[13] == (k == 18 ? 0xf100027fu : 0xf100067fu))
                {
                    if (c[40] != 0x927ef269 || c[41] != 0xb2400129) continue;
                    uint64_t retain = 0;
                    if (k == 19) {
                        retain = get("_objc_retain_x0");
                        if (!retain || c[45] != 0xa91622a9 || (c[54] >> 26) != 5 ||
                            va + 216 + (int32_t(c[54] << 6) >> 4) != retain) continue;
                    } else if (c[42] != 0xa91622a9) continue;
                    hle_map[va] = {va, retain, k};
                }
            }
            if (uint64_t va = get("_objc_claimAutoreleasedReturnValue")) hle_map[va] = {va, 0, 14};
        }
    }
};

}  // namespace idroid_aot
