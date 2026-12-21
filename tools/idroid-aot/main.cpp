// SPDX-License-Identifier: GPL-3.0-or-later
// idroid-aot: Rosetta 2 (oahd)-style multi-core LLVM-18 full-function SSA AOT compiler
// for iOS dyld_shared_cache -> persistent flat PIC x86-64 Zen 4 AVX-512 binary.
#include "aot_format.h"
#include "arm64_lifter.hpp"
#include "macho_dsc.hpp"

#include <llvm/Analysis/CGSCCPassManager.h>
#include <llvm/Analysis/LoopAnalysisManager.h>
#include <llvm/Analysis/TargetLibraryInfo.h>
#include <llvm/BinaryFormat/ELF.h>
#include <llvm/IR/LLVMContext.h>
#include <llvm/IR/LegacyPassManager.h>
#include <llvm/IR/Module.h>
#include <llvm/IR/Verifier.h>
#include <llvm/MC/TargetRegistry.h>
#include <llvm/Object/ELFObjectFile.h>
#include <llvm/Passes/PassBuilder.h>
#include <llvm/Support/MemoryBuffer.h>
#include <llvm/Support/CommandLine.h>
#include <llvm/Support/TargetSelect.h>
#include <llvm/Support/raw_ostream.h>
#include <llvm/Target/TargetMachine.h>
#include <llvm/Target/TargetOptions.h>

#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <mutex>
#include <sstream>
#include <string>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <vector>
#include <algorithm>

using namespace idroid_aot;

struct CompiledObj {
    std::vector<char> bytes;
    LiftStats stats;
};

static std::unique_ptr<llvm::TargetMachine> make_target_machine(bool cold = false) {
    std::string err;
    const std::string triple = "x86_64-unknown-linux-gnu";
    const llvm::Target* target = llvm::TargetRegistry::lookupTarget(triple, err);
    if (!target) {
        fprintf(stderr, "idroid-aot: lookupTarget failed: %s\n", err.c_str());
        return nullptr;
    }
    llvm::TargetOptions opt;
    opt.EnableFastISel = false;
    opt.EnableMachineOutliner = cold;
    opt.SupportsDefaultOutlining = cold;
    // Full AMD EPYC Zen 4 AVX-512 (32 ZMM registers -> 1:1 ARM64 V0-V31!) + FMA + BMI2
    const std::string cpu = "znver4";
    const std::string features = "+avx512f,+avx512vl,+avx512bw,+avx512dq,+avx512vbmi,+avx512bitalg,+fma,+bmi2,+popcnt,+lzcnt";
    auto* tm = target->createTargetMachine(
        triple, cpu, features, opt, llvm::Reloc::PIC_, llvm::CodeModel::Small,
        llvm::CodeGenOptLevel::Aggressive);
    return std::unique_ptr<llvm::TargetMachine>(tm);
}

static bool optimize_and_emit_obj(llvm::Module& mod, llvm::TargetMachine& tm, std::vector<char>& out_obj,
                                  llvm::OptimizationLevel opt_level) {
    mod.setDataLayout(tm.createDataLayout());
    mod.setTargetTriple(tm.getTargetTriple().str());

    llvm::LoopAnalysisManager LAM;
    llvm::FunctionAnalysisManager FAM;
    llvm::CGSCCAnalysisManager CGAM;
    llvm::ModuleAnalysisManager MAM;

    llvm::TargetLibraryInfoImpl TLII(llvm::Triple(tm.getTargetTriple()));
    TLII.disableAllFunctions();
    FAM.registerPass([&] { return llvm::TargetLibraryAnalysis(TLII); });

    llvm::PassBuilder PB(&tm);
    PB.registerModuleAnalyses(MAM);
    PB.registerCGSCCAnalyses(CGAM);
    PB.registerFunctionAnalyses(FAM);
    PB.registerLoopAnalyses(LAM);
    PB.crossRegisterProxies(LAM, FAM, CGAM, MAM);

    llvm::ModulePassManager MPM = PB.buildPerModuleDefaultPipeline(opt_level);
    MPM.run(mod, MAM);

    llvm::SmallVector<char, 0> buf;
    llvm::raw_svector_ostream os(buf);
    llvm::legacy::PassManager codegen_pm;
    if (tm.addPassesToEmitFile(codegen_pm, os, nullptr, llvm::CodeGenFileType::ObjectFile)) {
        fprintf(stderr, "idroid-aot: TargetMachine cannot emit ELF object!\n");
        return false;
    }
    codegen_pm.run(mod);
    out_obj.assign(buf.begin(), buf.end());
    return true;
}

// Flat PIC ELF64-x86_64 Linker: merges all compiled ELF objects into ONE contiguous
// PIC buffer (.text + .rodata) with all PC32/PLT32/PC64 relocations resolved!
struct FlatAotImage {
    std::vector<uint8_t> code;
    std::unordered_map<uint64_t, std::pair<uint32_t, uint32_t>> func_map; // guest_pc -> (off, size)
};

static bool link_objects_flat(const std::vector<CompiledObj>& objs, FlatAotImage& out) {
    using namespace llvm::object;
    using namespace llvm::ELF;

    struct SecPlacement {
        size_t obj_idx;
        unsigned sec_idx;
        uint64_t out_off;
        uint64_t size;
    };
    struct PendingReloc {
        size_t obj_idx;
        uint64_t place_off;
        uint32_t rtype;
        int64_t addend;
        std::string sym_name; // non-empty for global/named sym
        unsigned local_sec_idx; // used for STT_SECTION / local sym
        uint64_t local_sym_off;
    };

    std::vector<std::unordered_map<unsigned, uint64_t>> obj_sec_off(objs.size());
    std::unordered_map<std::string, std::pair<uint64_t, uint64_t>> global_syms; // name -> (off, size)
    std::vector<PendingReloc> relocs;

    // Pass 1: Place all SHF_ALLOC sections into `out.code` and collect global symbols + relocations.
    for (size_t oi = 0; oi < objs.size(); ++oi) {
        if (objs[oi].bytes.empty()) continue;
        auto mb = llvm::MemoryBuffer::getMemBuffer(
            llvm::StringRef(objs[oi].bytes.data(), objs[oi].bytes.size()), "", false);
        auto ef_or = ELF64LEObjectFile::create(mb->getMemBufferRef());
        if (!ef_or) {
            fprintf(stderr, "idroid-aot: failed to parse ELF object %zu\n", oi);
            return false;
        }
        const auto& ef = ef_or->getELFFile();
        auto secs_or = ef.sections();
        if (!secs_or) return false;
        const auto& secs = *secs_or;

        // Place SHF_ALLOC sections (skip .eh_frame to keep image ultra-compact!)
        for (unsigned si = 0; si < secs.size(); ++si) {
            const auto& sh = secs[si];
            if (!(sh.sh_flags & SHF_ALLOC) || sh.sh_size == 0) continue;
            auto name_or = ef.getSectionName(sh);
            std::string sname = name_or ? name_or->str() : "";
            if (sname == ".eh_frame" || sname.rfind(".eh_frame", 0) == 0 || sname.rfind(".note", 0) == 0) continue;
            uint64_t align = sh.sh_addralign ? sh.sh_addralign : 16;
            if (align < 16 && (sh.sh_flags & SHF_EXECINSTR)) align = 16;
            uint64_t aligned = (out.code.size() + align - 1) & ~(align - 1);
            out.code.resize(aligned, (sh.sh_flags & SHF_EXECINSTR) ? 0x90 : 0x00);
            obj_sec_off[oi][si] = aligned;
            if (sh.sh_type == SHT_NOBITS) {
                out.code.resize(aligned + sh.sh_size, 0);
            } else {
                auto data_or = ef.getSectionContents(sh);
                if (!data_or) return false;
                out.code.insert(out.code.end(), data_or->begin(), data_or->end());
            }
        }

        // Find symtab
        const llvm::object::ELF64LE::Shdr* symtab_sh = nullptr;
        for (const auto& sh : secs) {
            if (sh.sh_type == SHT_SYMTAB) { symtab_sh = &sh; break; }
        }
        if (!symtab_sh) continue;
        auto syms_or = ef.symbols(symtab_sh);
        auto strtab_or = ef.getStringTableForSymtab(*symtab_sh);
        if (!syms_or || !strtab_or) return false;
        const auto& syms = *syms_or;
        const auto& strtab = *strtab_or;

        // Record defined global symbols
        for (unsigned symi = 0; symi < syms.size(); ++symi) {
            const auto& sym = syms[symi];
            if (sym.st_shndx == SHN_UNDEF || sym.st_shndx >= SHN_LORESERVE) continue;
            auto it = obj_sec_off[oi].find((unsigned)sym.st_shndx);
            if (it == obj_sec_off[oi].end()) continue;
            if (sym.getBinding() == STB_GLOBAL || sym.getBinding() == STB_WEAK) {
                auto sname_or = sym.getName(strtab);
                if (!sname_or || sname_or->empty()) continue;
                std::string sname = sname_or->str();
                uint64_t off = it->second + sym.st_value;
                global_syms[sname] = {off, sym.st_size};
            }
        }

        // Collect all SHT_RELA relocations targeting placed sections
        for (unsigned si = 0; si < secs.size(); ++si) {
            const auto& sh = secs[si];
            if (sh.sh_type != SHT_RELA) continue;
            unsigned target_si = sh.sh_info;
            auto tit = obj_sec_off[oi].find(target_si);
            if (tit == obj_sec_off[oi].end()) continue;
            auto relas_or = ef.relas(sh);
            if (!relas_or) return false;
            for (const auto& r : *relas_or) {
                uint32_t symi = r.getSymbol(false);
                uint32_t rtype = r.getType(false);
                if (symi >= syms.size()) return false;
                const auto& sym = syms[symi];
                PendingReloc pr{};
                pr.obj_idx = oi;
                pr.place_off = tit->second + r.r_offset;
                pr.rtype = rtype;
                pr.addend = r.r_addend;
                pr.local_sec_idx = 0;
                pr.local_sym_off = 0;
                if (sym.getType() == STT_SECTION || sym.getBinding() == STB_LOCAL) {
                    auto lsit = obj_sec_off[oi].find((unsigned)sym.st_shndx);
                    if (lsit == obj_sec_off[oi].end()) {
                        fprintf(stderr, "idroid-aot: relocation to unplaced local section %u\n", (unsigned)sym.st_shndx);
                        return false;
                    }
                    pr.local_sec_idx = sym.st_shndx;
                    pr.local_sym_off = lsit->second + sym.st_value;
                } else {
                    auto sname_or = sym.getName(strtab);
                    if (!sname_or) return false;
                    pr.sym_name = sname_or->str();
                }
                relocs.push_back(std::move(pr));
            }
        }
    }

    // Pass 2: Apply all relocations!
    uint64_t unresolved = 0;
    for (const auto& pr : relocs) {
        uint64_t S = 0;
        if (pr.sym_name.empty()) {
            S = pr.local_sym_off;
        } else {
            auto it = global_syms.find(pr.sym_name);
            if (it == global_syms.end()) {
                if (unresolved < 10) fprintf(stderr, "idroid-aot: UNRESOLVED symbol '%s' (rtype=%u)\n", pr.sym_name.c_str(), pr.rtype);
                unresolved++;
                continue;
            }
            S = it->second.first;
        }
        uint64_t P = pr.place_off;
        int64_t A = pr.addend;
        if (pr.rtype == R_X86_64_PC32 || pr.rtype == R_X86_64_PLT32) {
            int64_t val = static_cast<int64_t>(S) + A - static_cast<int64_t>(P);
            if (val < INT32_MIN || val > INT32_MAX) {
                fprintf(stderr, "idroid-aot: PC32 overflow (%lld) for '%s'!\n", (long long)val, pr.sym_name.c_str());
                return false;
            }
            int32_t v32 = static_cast<int32_t>(val);
            memcpy(out.code.data() + P, &v32, 4);
        } else if (pr.rtype == R_X86_64_PC64) {
            int64_t val = static_cast<int64_t>(S) + A - static_cast<int64_t>(P);
            memcpy(out.code.data() + P, &val, 8);
        } else {
            fprintf(stderr, "idroid-aot: unsupported relocation type %u for '%s'\n", pr.rtype, pr.sym_name.c_str());
            return false;
        }
    }
    if (unresolved > 0) {
        fprintf(stderr, "idroid-aot: %llu unresolved external symbols!\n", (unsigned long long)unresolved);
        return false;
    }

    // Populate func_map from `aot_<12-hex-pc>` symbols!
    for (const auto& [name, off_sz] : global_syms) {
        if (name.rfind("aot_", 0) == 0 && name.size() == 16) {
            uint64_t pc = strtoull(name.c_str() + 4, nullptr, 16);
            out.func_map[pc] = {static_cast<uint32_t>(off_sz.first), static_cast<uint32_t>(off_sz.second)};
        }
    }
    return true;
}

static bool write_aot_file(const std::string& out_path, const DyldSharedCache& dsc,
                           const FlatAotImage& img, const LiftStats& total, bool tight_range) {
    // Power-of-2 hash table with < 50% load factor
    uint64_t hsz = 1024;
    while (hsz < img.func_map.size() * 2 + 64) hsz <<= 1;
    uint64_t hmask = hsz - 1;
    unsigned shift = 64 - __builtin_ctzll(hsz);

    std::vector<AotSlot> slots(hsz);
    memset(slots.data(), 0, slots.size() * sizeof(AotSlot));
    for (const auto& [pc, os] : img.func_map) {
        uint64_t idx = ((pc >> 2) * 0x9e3779b97f4a7c15ull) >> shift;
        while (slots[idx].guest_pc != 0) idx = (idx + 1) & hmask;
        slots[idx] = {pc, os.first, os.second};
    }

    uint64_t hash_off = 4096;
    uint64_t hash_bytes = hsz * sizeof(AotSlot);
    uint64_t code_off = (hash_off + hash_bytes + 4095) & ~4095ull;

    AotHeader hdr{};
    hdr.magic = IDROID_AOT_MAGIC;
    hdr.version = IDROID_AOT_VERSION;
    hdr.flags = IDROID_AOT_FLAG_PKU_SHIELD | IDROID_AOT_FLAG_AVX512;
    hdr.dsc_uuid_lo = dsc.uuid_lo;
    hdr.dsc_uuid_hi = dsc.uuid_hi;
    if (tight_range && !img.func_map.empty()) {
        uint64_t lo = ~0ull, hi = 0;
        for (const auto& [pc, os] : img.func_map) {
            if (pc < lo) lo = pc;
            if (pc + 4 > hi) hi = pc + 4;
        }
        hdr.ro_lo = lo;
        hdr.ro_hi = hi;
    } else {
        hdr.ro_lo = dsc.ro_lo;
        hdr.ro_hi = dsc.ro_hi;
    }
    hdr.func_count = img.func_map.size();
    hdr.hash_size = hsz;
    hdr.hash_offset = hash_off;
    hdr.code_offset = code_off;
    hdr.code_bytes = img.code.size();
    hdr.arm64_bytes = total.arm64_bytes;
    hdr.total_insns = total.total_insns;
    hdr.fallback_insns = total.fallback_insns;

    std::string tmp = out_path + ".tmp";
    FILE* f = fopen(tmp.c_str(), "wb");
    if (!f) { perror("fopen"); return false; }
    std::vector<uint8_t> pad(4096, 0);
    memcpy(pad.data(), &hdr, sizeof hdr);
    fwrite(pad.data(), 1, 4096, f);
    fwrite(slots.data(), sizeof(AotSlot), hsz, f);
    uint64_t cur = hash_off + hash_bytes;
    if (code_off > cur) {
        std::vector<uint8_t> z(code_off - cur, 0);
        fwrite(z.data(), 1, z.size(), f);
    }
    fwrite(img.code.data(), 1, img.code.size(), f);
    fclose(f);
    if (rename(tmp.c_str(), out_path.c_str()) != 0) { perror("rename"); return false; }
    return true;
}

int main(int argc, char** argv) {
    std::string cache_dir = "/home/gpu/idroid/data/root/System/Cryptexes/OS/System/Library/Caches/com.apple.dyld";
    std::string out_path = "/home/gpu/idroid/data/idroid_aot_v1.bin";
    std::vector<std::string> dylibs;
    std::vector<std::pair<std::string, uint64_t>> extra_machos;
    int jobs = 64;
    bool cold_outline = false, native_hle = true, tight_range = false;
    size_t batch_sz = 96;
    std::unordered_map<uint64_t, uint64_t> heat;
    int opt_num = 2; // -O2 default (fast compile, 99% of -O3 quality), -O3 optional
    size_t max_funcs = 0;
    size_t func_lo = 0, func_hi = 0;

    for (int i = 1; i < argc; ++i) {
        if (!strcmp(argv[i], "--cache-dir") && i + 1 < argc) cache_dir = argv[++i];
        else if (!strcmp(argv[i], "--out") && i + 1 < argc) out_path = argv[++i];
        else if (!strcmp(argv[i], "--jobs") && i + 1 < argc) jobs = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--opt") && i + 1 < argc) opt_num = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--max-funcs") && i + 1 < argc) max_funcs = strtoull(argv[++i], nullptr, 0);
        else if (!strcmp(argv[i], "--func-lo") && i + 1 < argc) func_lo = strtoull(argv[++i], nullptr, 0);
        else if (!strcmp(argv[i], "--func-hi") && i + 1 < argc) func_hi = strtoull(argv[++i], nullptr, 0);
        else if (!strcmp(argv[i], "--no-hle")) native_hle = false;
        else if (!strcmp(argv[i], "--extra-macho") && i + 1 < argc) {
            std::string spec = argv[++i];
            auto at = spec.rfind("@");
            if (at != std::string::npos) {
                extra_machos.emplace_back(spec.substr(0, at),
                                          strtoull(spec.substr(at + 1).c_str(), nullptr, 16));
            }
        } else if (!strcmp(argv[i], "--outline-cold")) cold_outline = true;
        else if (!strcmp(argv[i], "--tight-range")) tight_range = true;
        else if (!strcmp(argv[i], "--profile") && i + 1 < argc) {
            std::ifstream file(argv[++i]);
            if (!file) { fprintf(stderr, "Cannot open profile %s\n", argv[i]); return 1; }
            uint64_t pc, count;
            while (file >> std::hex >> pc >> std::dec >> count) heat[pc] += count;
            if (!file.eof()) { fprintf(stderr, "Invalid profile %s\n", argv[i]); return 1; }
        }
        else if (!strcmp(argv[i], "--batch-size") && i + 1 < argc)
            batch_sz = std::clamp<size_t>(strtoul(argv[++i], nullptr, 10), 1, 1024);
        else if (!strcmp(argv[i], "--dylib") && i + 1 < argc) dylibs.push_back(argv[++i]);
    }
    if (dylibs.empty() && extra_machos.empty()) {
        // Default hot iOS 27.2.1 system libraries driven directly by our 1000Hz SpringBoard/backboardd profile!
        dylibs = {
            "libobjc.A.dylib", "CoreFoundation", "QuartzCore", "UIKitCore",
            "AnimationKit", "AttributeGraph", "UIFoundation", "UpdateCycle",
            "libsystem_featureflags.dylib", "BackBoardHIDTouchEventProcessor",
            "SpringBoardHome", "libswiftCore.dylib", "Foundation",
            "libsystem_malloc.dylib", "libsystem_platform.dylib", "libsystem_c.dylib",
            "libsystem_blocks.dylib", "libdispatch.dylib", "libate.dylib",
            "Gestures", "BaseBoard", "FrontBoardServices", "CoreGraphics",
            "RenderBox", "SwiftUICore", "SwiftUI", "IOKit",
            "libsystem_pthread.dylib", "libsystem_trace.dylib", "libswiftObservation.dylib",
            "SpringBoard", "ShellSceneKit", "SpringBoardFoundation", "SpringBoardServices",
            "SpringBoardUIServices", "BackBoardServices", "CoreUI", "vImage",
            "libsystem_kernel.dylib", "libdyld.dylib", "Metal", "GraphicsServices",
            "CoreText", "ImageIO", "ColorSync", "libxpc.dylib", "dyld", "FrontBoard", "RunningBoardServices",
            "CoreMaterial", "UIKitServices", "SpringBoardUI", "BoardServices", "CoreServices", "Security",
            "libc++.1.dylib", "libcorecrypto.dylib", "BaseBoardUI",
            "libsystem_m.dylib", "BackBoardHIDEventFoundation", "BackBoardHIDEventProcessors",
            "IOSurface", "IOMobileFramebuffer", "CoreBrightness",
            "ChronoServices", "ChronoUIServices", "ChronoCore", "WidgetKit",
            "libswift_Concurrency.dylib", "libsystem_darwin.dylib",
            "DesignLibrary", "ProtocolBuffer", "HangTracer"
        };
    }

    auto t0 = std::chrono::steady_clock::now();
    if (std::getenv("IDROID_AOT_OUTLINE")) {
        const char *opts[] = {"idroid-aot", "-enable-machine-outliner=always"};
        llvm::cl::ParseCommandLineOptions(2, opts);
    }
    llvm::InitializeNativeTarget();
    llvm::InitializeNativeTargetAsmPrinter();
    llvm::InitializeNativeTargetAsmParser();

    DyldSharedCache dsc;
    if (!dsc.load(cache_dir)) {
        fprintf(stderr, "idroid-aot: failed to load dyld_shared_cache from %s\n", cache_dir.c_str());
        return 1;
    }

    std::vector<FuncInfo> raw_funcs;
    if (!dylibs.empty()) dsc.collect_functions_and_hle(dylibs, raw_funcs, native_hle);
    // Test instruction-by-instruction state equivalence separately from HLE
    // calls, whose contract is the library ABI including callee-saved registers.
    if (!native_hle) {
        if (!tight_range) {
            raw_funcs.insert(raw_funcs.end(), dsc.hle_slow_funcs.begin(), dsc.hle_slow_funcs.end());
        }
        dsc.hle_slow_funcs.clear();
        dsc.hle_map.clear();
    }
    for (const auto& [mpath, mbase] : extra_machos) {
        std::vector<uint64_t> extra_hot;
        dsc.load_extra_macho(mpath, mbase, raw_funcs, extra_hot);
        for (uint64_t pc : extra_hot) {
            if (!heat.count(pc)) heat[pc] = 5;
        }
    }
    // Exclude functions containing runtime-patched words (ikernel loader.cpp restore_metal_compositor + idroid-cpu*)
    // so per-process GPU / --gpu-not RAM patches are NEVER overridden by on-disk DSC AOT code!
    {
        std::vector<uint64_t> patched_addrs = {0x184301BB4ull, 0x1846BA540ull, 0x1846BA544ull};
        for (const char* fname : {"idroid-cpu", "idroid-cpu-apps"}) {
            std::string fpath = cache_dir + "/" + fname;
            if (FILE* pf = fopen(fpath.c_str(), "r")) {
                char line[256];
                while (fgets(line, sizeof(line), pf)) {
                    uint64_t a = 0, wv = 0;
                    if (sscanf(line, "%lx %lx", &a, &wv) == 2 && a >= 0x100000000ull) {
                        patched_addrs.push_back(a);
                    }
                }
                fclose(pf);
            }
        }
        size_t before = raw_funcs.size();
        raw_funcs.erase(std::remove_if(raw_funcs.begin(), raw_funcs.end(), [&](const FuncInfo& fi) {
            for (uint64_t pa : patched_addrs) {
                if (pa >= fi.start && pa < fi.end) return true;
            }
            return false;
        }), raw_funcs.end());
        printf("idroid-aot: excluded %zu runtime-patched functions (%zu patch addrs)\n",
               before - raw_funcs.size(), patched_addrs.size());
    }

    std::unordered_set<uint64_t> hle_emitted;
    for (const auto& [pc, h] : dsc.hle_map) {
        hle_emitted.insert(pc);
    }
    std::vector<FuncInfo> funcs;
    funcs.reserve(raw_funcs.size());
    std::unordered_set<uint64_t> seen_pcs;
    seen_pcs.reserve(raw_funcs.size());
    for (const auto& f : raw_funcs) {
        if (hle_emitted.count(f.start)) continue;
        if (!seen_pcs.insert(f.start).second) continue;
        uint64_t ninsns = (f.end > f.start) ? (f.end - f.start) / 4 : 0;
        if (ninsns == 0 || ninsns > 65536) continue;
        if (!dsc.vm_ptr(f.start, f.end - f.start)) continue;
        funcs.push_back(f);
    }
    if (func_hi > func_lo && func_lo < funcs.size()) {
        size_t hi = std::min(func_hi, funcs.size());
        funcs = std::vector<FuncInfo>(funcs.begin() + func_lo, funcs.begin() + hi);
    }
    if (max_funcs && funcs.size() > max_funcs) funcs.resize(max_funcs);

    std::unordered_set<uint64_t> aot_targets;
    aot_targets.reserve(funcs.size() + hle_emitted.size());
    for (const auto& f : funcs) aot_targets.insert(f.start);
    for (uint64_t pc : hle_emitted) aot_targets.insert(pc);

    printf("idroid-aot: loaded %zu functions + %zu HLE thunks from %zu dylibs (jobs=%d, -O%d)\n",
           funcs.size(), dsc.hle_map.size(), dylibs.size(), jobs, opt_num);
    fflush(stdout);

    NzcvInfo nzcv_info;
    analyze_dsc_nzcv(dsc, funcs, nzcv_info);
    printf("idroid-aot: NZCV analysis: %zu nzcv_in, %zu nzcv_out (out of %zu funcs)\n",
           nzcv_info.nzcv_in.size(), nzcv_info.nzcv_out.size(), funcs.size());
    fflush(stdout);

    // 3-tier layout:
    //  Tier 1 (hot): sampled functions packed densely at front, compiled at -O3, never outlined.
    //  Tier 2 (warm): short core-dylib functions (<= 32 insns) or core UI/compositor dylibs,
    //                 compiled at -O2 without MinSize or outlining.
    //  Tier 3 (cold): remaining functions in original guest locality order, compiled at -Os
    //                 (and outlined only if --outline-cold is passed).
    static const std::unordered_set<std::string> warm_dylibs = {
        "libobjc.A.dylib", "CoreFoundation", "QuartzCore", "UIKitCore",
        "AnimationKit", "AttributeGraph", "RenderBox", "CoreGraphics",
        "libsystem_malloc.dylib", "libsystem_pthread.dylib", "libdispatch.dylib",
        "libsystem_platform.dylib", "libsystem_c.dylib", "libsystem_m.dylib",
        "SpringBoard", "SpringBoardHome", "BackBoardHIDTouchEventProcessor",
        "BackBoardHIDEventFoundation", "BackBoardHIDEventProcessors", "IOSurface"
    };
    size_t hot_count = funcs.size();
    size_t warm_end_idx = funcs.size();
    if (!heat.empty()) {
        auto hot_it = std::stable_partition(funcs.begin(), funcs.end(),
            [&](const FuncInfo &f) { return heat.count(f.start) != 0; });
        hot_count = hot_it - funcs.begin();
        std::stable_sort(funcs.begin(), hot_it, [&](const FuncInfo &a, const FuncInfo &b) {
            return heat.at(a.start) > heat.at(b.start);
        });
        auto warm_it = std::stable_partition(hot_it, funcs.end(),
            [&](const FuncInfo &f) {
                return (f.end - f.start) <= 128 || warm_dylibs.count(f.dylib) != 0;
            });
        warm_end_idx = warm_it - funcs.begin();
        printf("Profile selected %zu hot (-O3), %zu warm (-O2), %zu cold (-Os) functions\n",
               hot_count, warm_end_idx - hot_count, funcs.size() - warm_end_idx);
    }
    size_t nbatches = (funcs.size() + batch_sz - 1) / batch_sz + 1;
    std::vector<CompiledObj> objs(nbatches);
    std::atomic<size_t> next_batch{0};
    std::atomic<size_t> done_batches{0};
    std::atomic<bool> failed{false};

    llvm::OptimizationLevel opt_level = (opt_num == 0) ? llvm::OptimizationLevel::Oz :
                                        (opt_num >= 3) ? llvm::OptimizationLevel::O3 :
                                        (opt_num == 1) ? llvm::OptimizationLevel::O1 : llvm::OptimizationLevel::O2;
    LiftConfig lcfg{};

    size_t batch_end = nbatches;
    auto worker = [&]() {
        auto tm = make_target_machine();
        auto cold_tm = make_target_machine(true);
        if (!tm || !cold_tm) { failed = true; return; }
        while (!failed.load(std::memory_order_relaxed)) {
            size_t bi = next_batch.fetch_add(1);
            if (bi >= batch_end) break;
            llvm::LLVMContext lctx;
            llvm::Module mod("aot_batch_" + std::to_string(bi), lctx);
            LiftStats ls{};
            const bool is_hot = (bi == 0) || (!heat.empty() && (bi - 1) * batch_sz < hot_count);
            const bool is_cold = (bi != 0) && (!heat.empty() && (bi - 1) * batch_sz >= warm_end_idx);
            if (bi == 0) {
                std::vector<uint64_t> hpcs;
                emit_aot_hle_thunks(mod, dsc, lcfg, hpcs);
                for (const auto& sf : dsc.hle_slow_funcs) {
                    lift_arm64_function(mod, dsc, sf, aot_targets, lcfg, ls, aot_slow_sym_name(sf.start), &nzcv_info);
                }
            } else {
                size_t lo = (bi - 1) * batch_sz;
                size_t hi = std::min(lo + batch_sz, funcs.size());
                for (size_t fi = lo; fi < hi; ++fi) {
                    auto *fn = lift_arm64_function(mod, dsc, funcs[fi], aot_targets, lcfg, ls, "", &nzcv_info);
                    if (fn) {
                        if (is_cold) fn->addFnAttr(llvm::Attribute::OptimizeForSize);
                        else if (is_hot) fn->addFnAttr(llvm::Attribute::Hot);
                    }
                }
            }
            llvm::OptimizationLevel batch_opt = is_cold ? llvm::OptimizationLevel::Os :
                                                is_hot ? llvm::OptimizationLevel::O3 : opt_level;
            if (!optimize_and_emit_obj(mod, is_cold ? *cold_tm : *tm, objs[bi].bytes, batch_opt)) {
                failed = true;
                return;
            }
            objs[bi].stats = ls;
            size_t d = done_batches.fetch_add(1) + 1;
            if (d % 50 == 0 || d == nbatches) {
                printf("  compiled %zu / %zu batches...\r", d, nbatches);
                fflush(stdout);
            }
        }
    };

    auto compile_range = [&](size_t begin, size_t end) {
        next_batch.store(begin);
        batch_end = end;
        int nthreads = std::clamp(jobs, 1, static_cast<int>(end - begin));
        std::vector<std::thread> pool;
        for (int t = 0; t < nthreads; ++t) pool.emplace_back(worker);
        for (auto& th : pool) th.join();
    };
    const size_t cold_start_batch = 1 + (warm_end_idx + batch_sz - 1) / batch_sz;
    if (cold_outline && cold_start_batch < nbatches) {
        compile_range(0, cold_start_batch);
        // LLVM's outliner switch is process-wide. All workers have joined.
        const char *opts[] = {"idroid-aot", "-enable-machine-outliner=always"};
        llvm::cl::ParseCommandLineOptions(2, opts);
        compile_range(cold_start_batch, nbatches);
    } else {
        compile_range(0, nbatches);
    }
    const int nthreads = std::clamp(jobs, 1, static_cast<int>(nbatches));
    printf("\n");
    if (failed) {
        fprintf(stderr, "idroid-aot: compilation failed!\n");
        return 1;
    }

    LiftStats total{};
    for (const auto& o : objs) {
        total.funcs_lifted += o.stats.funcs_lifted;
        total.funcs_skipped += o.stats.funcs_skipped;
        total.funcs_loop_skipped += o.stats.funcs_loop_skipped;
        for (uint64_t spc : o.stats.loop_skipped_pcs) total.loop_skipped_pcs.insert(spc);
        total.total_insns += o.stats.total_insns;
        total.lifted_insns += o.stats.lifted_insns;
        total.fallback_insns += o.stats.fallback_insns;
        total.direct_aot_calls += o.stats.direct_aot_calls;
        total.direct_hle_calls += o.stats.direct_hle_calls;
        for (const auto& [k, v] : o.stats.fallback_hist) {
            auto& dst = total.fallback_hist[k];
            dst.first += v.first;
            if (dst.second == 0) dst.second = v.second;
        }
        total.arm64_bytes += o.stats.arm64_bytes;
    }

    auto t1 = std::chrono::steady_clock::now();
    FlatAotImage img;
    if (!link_objects_flat(objs, img)) return 1;
    for (uint64_t spc : total.loop_skipped_pcs) img.func_map.erase(spc);
    printf("  Loop-step_one skipped (routed to native JIT): %llu funcs\n", (unsigned long long)total.funcs_loop_skipped);
    if (!write_aot_file(out_path, dsc, img, total, tight_range)) return 1;
    auto t2 = std::chrono::steady_clock::now();

    double compile_s = std::chrono::duration<double>(t1 - t0).count();
    double link_s = std::chrono::duration<double>(t2 - t1).count();
    double ratio = total.arm64_bytes ? (double(img.code.size()) / double(total.arm64_bytes)) : 0.0;
    double lifted_pct = total.total_insns ? (100.0 * double(total.lifted_insns) / double(total.total_insns)) : 0.0;

    printf("==================== idroid-aot SUMMARY ====================\n");
    printf("  Output          : %s\n", out_path.c_str());
    printf("  Functions       : %zu total (%llu lifted + HLE thunks)\n",
           img.func_map.size(), (unsigned long long)total.funcs_lifted);
    printf("  ARM64 code      : %.2f MiB (%llu insns: %.1f%% lifted natively, %.1f%% step_one)\n",
           total.arm64_bytes / 1048576.0, (unsigned long long)total.total_insns,
           lifted_pct, 100.0 - lifted_pct);
    printf("  x86-64 AOT code : %.2f MiB (expansion ratio = %.2fx vs ~10x template JIT!)\n",
           img.code.size() / 1048576.0, ratio);
    printf("  Direct links    : %llu AOT call/jmp rel32 + %llu static HLE thunks\n",
           (unsigned long long)total.direct_aot_calls, (unsigned long long)total.direct_hle_calls);
    printf("  Build time      : %.2fs compile (%d cores) + %.2fs link\n", compile_s, nthreads, link_s);
    printf("============================================================\n");
    if (!total.fallback_hist.empty()) {
        std::vector<std::pair<uint64_t, uint32_t>> top;
        top.reserve(total.fallback_hist.size());
        for (const auto& [k, v] : total.fallback_hist) top.emplace_back(v.first, v.second);
        std::sort(top.begin(), top.end(), [](auto& a, auto& b){ return a.first > b.first; });
        printf("Top 25 unlifted ARM64 opcode groups:\n");
        for (size_t i = 0; i < std::min<size_t>(25, top.size()); ++i) {
            printf("  %2zu. count=%7llu  sample=0x%08x  (mask=0x%08x)\n",
                   i + 1, (unsigned long long)top[i].first, top[i].second, top[i].second & 0xffe0fc00u);
        }
    }
    return 0;
}
