#!/usr/bin/env bash
#
# mayhem/build.sh — build jemalloc's fuzz harnesses and its own test suite.
#
# Three out-of-tree builds of the same source (all under build/, which upstream's .gitignore covers):
#   build/fuzz  libjemalloc.a with the je_ prefix, $SANITIZER_FLAGS + SanCov, --enable-debug (internal
#               asserts on) -> the five libFuzzer harnesses (+ -standalone reproducers)
#   build/afl   the same, compiled with afl-clang-fast -> fuzz_malloc_conf (one input per process:
#               jemalloc parses malloc_conf once, at init)
#   build/test  upstream's normal build + `make tests` (unit/integration/stress) for mayhem/test.sh
# The je_ prefix keeps jemalloc from replacing the process allocator, so libFuzzer and the sanitizer
# runtimes keep using libc malloc and crashes stay attributable.
set -euo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${MAYHEM_JOBS:=$(nproc)}"
: "${COVERAGE_FLAGS=}"
: "${STANDALONE_FUZZ_MAIN:=/opt/mayhem/StandaloneFuzzTargetMain.c}"
# jemalloc's alignment macros do arithmetic on NULL hints (ALIGNMENT_ADDR2BASE(NULL, ...) in
# include/jemalloc/internal/os/posix/vm.h, reached on every init), which UBSan's pointer-overflow check
# reports before any input is read. Relax only that check, only when UBSan is on; ASan and the rest of
# UBSan stay halting.
case "$SANITIZER_FLAGS" in *undefined*) SANITIZER_FLAGS="$SANITIZER_FLAGS -fno-sanitize=pointer-overflow" ;; esac
export SANITIZER_FLAGS DEBUG_FLAGS CC CXX LIB_FUZZING_ENGINE MAYHEM_JOBS COVERAGE_FLAGS

cd "$SRC"
H="$SRC/mayhem/harnesses"

# upstream's autogen.sh = autoconf + configure; configure is gitignored, so (re)create it here.
[ -f configure ] || autoconf

# configure_lib <dir> <cc> <cflags> [extra configure args]: configure once, then build the static lib.
configure_lib() {
  local dir="$1" cc="$2" cflags="$3"; shift 3
  mkdir -p "$dir"
  if [ ! -f "$dir/config.status" ]; then
    (cd "$dir" && CC="$cc" CFLAGS="$cflags" "$SRC/configure" "$@" >/dev/null)
  fi
}

# 1) Sanitized, SanCov-instrumented library for the libFuzzer harnesses.
FUZZ_CFLAGS="$SANITIZER_FLAGS -fsanitize=fuzzer-no-link $DEBUG_FLAGS -O1"
configure_lib build/fuzz "$CC" "$FUZZ_CFLAGS" --with-jemalloc-prefix=je_ --enable-debug --disable-cxx
make -C build/fuzz -j"$MAYHEM_JOBS" lib/libjemalloc.a

$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c "$SRC/mayhem/lsan_off.cc" -o build/fuzz/lsan_off.o
$CC $DEBUG_FLAGS -c "$STANDALONE_FUZZ_MAIN" -o build/fuzz/standalone_main.o

link_harness() {  # link_harness <name> <source> [cflags...]
  local name="$1" src="$2"; shift 2
  local common=($SANITIZER_FLAGS $DEBUG_FLAGS -O1 -I"$SRC/build/fuzz/include" "$@")
  $CC "${common[@]}" $LIB_FUZZING_ENGINE "$src" build/fuzz/lsan_off.o \
      build/fuzz/lib/libjemalloc.a -lpthread -lm -ldl -o "/mayhem/$name"
  $CC "${common[@]}" build/fuzz/standalone_main.o "$src" build/fuzz/lsan_off.o \
      build/fuzz/lib/libjemalloc.a -lpthread -lm -ldl -o "/mayhem/$name-standalone"
}
link_harness fuzz_alloc_ops   "$H/fuzz_alloc_ops.c"
link_harness fuzz_hpa_ops     "$H/fuzz_alloc_ops.c" -DFUZZ_HPA
link_harness fuzz_mallctl     "$H/fuzz_mallctl.c"
link_harness fuzz_arenas      "$H/fuzz_arenas.c"
link_harness fuzz_stats_print "$H/fuzz_stats_print.c"

# 2) AFL build for the malloc_conf target (afl-clang-fast; its own reproducer).
AFL_CFLAGS="$SANITIZER_FLAGS $DEBUG_FLAGS -O1"
configure_lib build/afl afl-clang-fast "$AFL_CFLAGS" --with-jemalloc-prefix=je_ --enable-debug --disable-cxx
make -C build/afl -j"$MAYHEM_JOBS" lib/libjemalloc.a
afl-clang-fast $SANITIZER_FLAGS $DEBUG_FLAGS -c "$SRC/mayhem/lsan_off.cc" -o build/afl/lsan_off.o
afl-clang-fast $AFL_CFLAGS -I"$SRC/build/afl/include" "$H/fuzz_malloc_conf.c" build/afl/lsan_off.o \
    build/afl/lib/libjemalloc.a -lpthread -lm -ldl -o /mayhem/fuzz_malloc_conf

# 3) Upstream's own test suite, normal flags (test.sh only runs it).
(
  unset CFLAGS LDFLAGS
  configure_lib build/test "$CC" "$COVERAGE_FLAGS" --disable-cxx
  make -C build/test -j"$MAYHEM_JOBS" tests
)
