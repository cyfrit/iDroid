// SPDX-License-Identifier: GPL-3.0-or-later
// Exercise the same lift, optimize and link pipeline on synthetic leaf functions.
#define main aot_driver_main
#include "main.cpp"
#undef main
#include <sys/mman.h>
#include <bit>

int main() {
    llvm::InitializeNativeTarget();
    llvm::InitializeNativeTargetAsmPrinter();
    llvm::InitializeNativeTargetAsmParser();
    auto tm = make_target_machine();
    llvm::LLVMContext ctx;
    llvm::Module mod("lookup-tests",ctx);
    std::vector<uint32_t> words;
    for (unsigned q : {0,1}) {
        for (unsigned n=0; n<4; ++n)
            for (unsigned ext : {0,1})
                for (unsigned rd : {1,2,31}) {
                    // V31, V0, V1, V2 wrap and overlap both input and output.
                    words.push_back(0x0e000000 | (q<<30) | (n<<13) | (ext<<12) | (2<<16) | (31<<5) | rd);
                    words.push_back(0xd65f03c0);
                }
        words.push_back(0x0e205800 | (q<<30) | (2<<5) | 2);
        words.push_back(0xd65f03c0);
    }
    DyldSharedCache dsc;
    constexpr uint64_t base = 0x181000000;
    const auto len = words.size()*4;
    dsc.mappings.push_back({base,base+len,0,reinterpret_cast<uint8_t*>(words.data()),len,5});
    std::vector<CompiledObj> objs(1);
    std::unordered_set<uint64_t> targets;
    for (size_t i=0; i<len; i+=8) {
        FuncInfo info{base+i,base+i+8,"test",""};
        if (!lift_arm64_function(mod,dsc,info,targets,{},objs[0].stats)) return 1;
    }
    if (objs[0].stats.fallback_insns || llvm::verifyModule(mod,&llvm::errs())) return 2;
    if (!optimize_and_emit_obj(mod,*tm,objs[0].bytes,llvm::OptimizationLevel::O2)) return 3;
    FlatAotImage img;
    if (!link_objects_flat(objs,img)) return 4;
    auto *code = static_cast<unsigned char*>(mmap(nullptr,img.code.size(),PROT_READ|PROT_WRITE,MAP_ANONYMOUS|MAP_PRIVATE,-1,0));
    if (code == MAP_FAILED) return 5;
    memcpy(code,img.code.data(),img.code.size());
    if (mprotect(code,img.code.size(),PROT_READ|PROT_EXEC)) return 6;
    unsigned trials = 0;
    for (size_t i=0; i<len; i+=8) {
        const unsigned word = words[i/4], rd=word&31, lanes=(word&(1u<<30)) ? 16:8;
        const unsigned tables = ((word>>13)&3)+1;
        const void* fn = code + img.func_map.at(base+i).first;
        for (unsigned seed=0; seed<256; seed++) {
            alignas(16) AotState state{};
            auto *v = reinterpret_cast<unsigned char*>(state.v);
            for (unsigned j=0;j<512;j++) v[j]=(j*31+17)&255;
            for (unsigned j=0;j<16;j++) v[32+j]=(seed+j)&255;
            uint8_t want[16]={};
            for (unsigned j=0;j<lanes;j++) {
                unsigned idx = v[32+j];
                want[j] = (word&0x200000) ? __builtin_popcount(idx) :
                           idx < 16*tables ? v[(31*16+idx)%512] :
                           (word&4096) ? v[rd*16+j] : 0;
            }
            state.x[30]=0x1000;
            if (idroid_call_aot_fastcc(fn, &state) != 0x1000 ||
                memcmp(want, v+rd*16,16)) {
                fprintf(stderr,"failed opcode %08x seed %u\n",word,seed);
                return 7;
            }
            ++trials;
        }
    }
    printf("%u NEON table and population-count cases passed\n",trials);
}
