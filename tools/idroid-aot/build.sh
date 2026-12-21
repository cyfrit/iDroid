#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
llvm_config=${LLVM_CONFIG:-llvm-config-18}
"${CXX:-clang++-18}" $("$llvm_config" --cxxflags) -std=c++17 -O3 -DNDEBUG -pthread main.cpp arm64_lifter.cpp aot_hle.cpp $("$llvm_config" --ldflags --system-libs --libs all) -o idroid-aot.new
mv idroid-aot.new idroid-aot
