# Vectorscan x86 comparison with public Hyperscan 5.4.2

Research date: 2026-10-25. Compare our pinned Vectorscan commit
`c039c145649bd1f21d62b09974de506a5e5816c6` with public Intel Hyperscan
`v5.4.2`, commit `bc3b191ab56055e8560c7cdc161c289c4d76e3d2`.
This is a source-based comparison, not a comparison with Intel's later
proprietary releases or a performance certification. The Vectorscan checkout
contains the public baseline tag; its commit identifies the April 19, 2023
release. [1][2]

## What changes on x86

| Area | Relevant Vectorscan difference | Practical meaning |
| --- | --- | --- |
| Older CPUs | Optional SIMDe backend emulates the SSE4.2 interface on SSE2 hardware; a fat runtime can include that fallback (`NO_SIMDE_IN_FAT=OFF`). | Can cover x86-64-v1 machines that lack native SSSE3/SSE4.2. This is a portability fallback, not a newer instruction set or a promised speedup. [3][4] |
| Windows GNU builds | The pinned commit adds explicit MSYS2 UCRT64 support, compiler portability fixes, UCRT symbol handling and a MinGW fat-runtime wrapper. The wrapper also renames `.refptr` sections to avoid COMDAT conflicts. | Makes our GCC/UCRT64 route and a future Windows fat-runtime experiment concrete. Windows DLL support itself was already present in Hyperscan 5.2; Windows is not entirely new to Vectorscan. [2][5][6] |
| Fat-runtime portability | The current build removes the `ifunc` prerequisite and supports the Windows-specific wrapper. Dispatch now uses cached function pointers rather than requiring GNU `ifunc`. | Runtime CPU dispatch is inherited; the expanded ability to build it outside the original Linux setup is the relevant change. The README's general statement that fat runtime is Linux-only is stale relative to the pinned build code. [5][6][7] |
| SIMD implementation | SuperVector templates unify and refactor Shufti, Truffle, Noodle and Vermicelli implementations, including x86 SSE/AVX variants; Teddy loops have also been reworked. | Ongoing implementation maintenance and workload-dependent optimization opportunities. Do not interpret the refactor as a guaranteed improvement for all x86 workloads. [8][9] |
| FDR matcher | The FDR refactor replaces critical-loop macros, merges stride helpers, removes a switch and separates architecture implementations. | Primarily clearer, more maintainable internals. Its commit explicitly says the architecture implementations are “same for now”; it does not establish a new x86 matching algorithm or measured speedup. [10] |
| Correctness and memory safety | Continued accelerator, pattern-parser and build fixes, with expanded accelerator tests. | Benefits can matter even with the same CPU instructions and API; see the examples below. Some changes repair regressions introduced during Vectorscan development, rather than bugs necessarily present in Hyperscan 5.4.2. [8] |

The SIMDe change's original commit message incorrectly calls SSE2-only hardware
“x86-64-v2”; the current README correctly says **x86-64-v1**, and the implementation
uses `-msse2`. Do not reproduce that historical terminology error. [3][4]

Representative x86-relevant maintenance includes:

- AVX-512 reverse/nonmatching Vermicelli tail-mask correction; AVX512VBMI
  Fat Teddy out-of-bounds-read and regression fixes; AVX512VBMI compiler flags.
  [8][11][12]
- Double-Shufti tail out-of-bounds handling, vector-end false positives,
  regressions and missed matches across streaming chunks; reverse double
  Vermicelli stack-buffer overflow; accelerator offsets clamped to the buffer
  start. [8][13][14][15]
- SSE4.2 platform checks and SIMDe platform validity; invalid-character-class
  rejection and acceptance of patterns beginning with `\0`; compiler compatibility
  work including GCC 15/16, Clang 21, and MinGW. [8]

These are selected material examples, not a vulnerability assessment. The
Vectorscan changelog and corresponding commit diffs distinguish architecture
specific fixes from generic changes. [8]

## Capabilities that Hyperscan already had

Do not credit Vectorscan with introducing these x86 capabilities:

- SSE/SSSE3 scanning, AVX2 implementations and CPU detection.
- AVX-512 scanning and AVX-512 VBMI acceleration.
- Teddy and Fat Teddy literal matching; Sheng32, Sheng64 and McSheng64;
  VBMI LimEx exceptional-state handling and AVX-512 lookaround models.
- Fat runtime: multiple SIMD implementations in one library with runtime CPU
  selection. Hyperscan introduced it in 4.4, originally Linux-only; 5.4.2's
  CMake already builds AVX2, AVX512 and AVX512VBMI components.
- Streaming/block/vectored matching, the literal API, logical combinations,
  approximate matching and stream-state compression.

All are documented in the public Hyperscan changelog or baseline build code.
In particular, Sheng32/Sheng64/McSheng64 and Fat Teddy VBMI improvements were
already announced in Hyperscan 5.4.0. [2][16]

## Build, API and license implications

Vectorscan retains the `hs_*` API and aims at public Hyperscan 5.4 compatibility;
it explicitly does not target compatibility with proprietary 5.5/5.6 APIs.
Its 5.4.12 changelog describes that release as the last intended 100% ABI/API
compatible release and anticipates later extensions. Therefore the project goal
is not a blanket guarantee that every future Vectorscan release can replace
every Hyperscan binary without validation. [3][8]

Both comparison endpoints use the BSD license. Vectorscan's continued BSD
development is relevant compared with later proprietary Hyperscan, but is not
a license advantage over public 5.4.2 itself. No claim about the functionality
or performance of unavailable later Intel releases follows from this comparison.
[3][17]

## Implication for our Suricata package

Our verified package is fixed SSE4.2: fat runtime, AVX2, AVX512 and AVX512VBMI
are disabled, and native CPU tuning is off. It uses the current portability
and correctness work, but does not currently use the wider SIMD backends or
SIMDe fallback. The build settings and integration evidence are recorded in
[WINDOWS-VECTORSCAN.md](WINDOWS-VECTORSCAN.md) and
[VECTORSCAN-STATUS.md](VECTORSCAN-STATUS.md). [18]

On the Ryzen 7 5800X host discussed in this work, AVX2 is the relevant next
backend to evaluate; that CPU has no AVX-512/VBMI. A separate SSE4.2 + AVX2
fat-runtime build could select an implementation on first use. However, the pinned
[`cmake/cflags-x86.cmake`](https://github.com/VectorCamp/vectorscan/blob/c039c145649bd1f21d62b09974de506a5e5816c6/cmake/cflags-x86.cmake)
unconditionally sets `BUILD_AVX2`, `BUILD_AVX512` and `BUILD_AVX512VBMI` on
in its fat-runtime branch, overriding attempts to disable the higher variants
with ordinary options. An AVX2-only fat build therefore needs a source/build
adjustment and inspection of the effective compiler flags. Merely enabling
fat runtime does not accelerate an SSE4.2-only build, and wider vectors do
not imply a proportional Suricata throughput gain. Preserve the verified
package and benchmark representative rules/traffic before accepting a benefit.
The proposed experiment is recorded in the checkpoint. [18]

## Primary sources

Links below are pinned to the compared revisions where appropriate.

1. [Public Hyperscan v5.4.2 release](https://github.com/intel/hyperscan/releases/tag/v5.4.2).
2. [Hyperscan 5.4.2 changelog](https://github.com/intel/hyperscan/blob/bc3b191ab56055e8560c7cdc161c289c4d76e3d2/CHANGELOG.md).
3. [Pinned Vectorscan README: compatibility, license, build and SIMDe options](https://github.com/VectorCamp/vectorscan/blob/c039c145649bd1f21d62b09974de506a5e5816c6/README.md).
4. [SIMDe SSE2 fallback change](https://github.com/VectorCamp/vectorscan/commit/f1e0977f075a5c0a3441f391cf7a567543cbafe0) and [pinned SIMDe compiler flags](https://github.com/VectorCamp/vectorscan/blob/c039c145649bd1f21d62b09974de506a5e5816c6/cmake/simde.cmake).
5. [Pinned Windows UCRT64 integration commit](https://github.com/VectorCamp/vectorscan/commit/c039c145649bd1f21d62b09974de506a5e5816c6).
6. [MinGW fat-runtime wrapper](https://github.com/VectorCamp/vectorscan/blob/c039c145649bd1f21d62b09974de506a5e5816c6/cmake/build_wrapper_mingw.sh), [wrapper selection](https://github.com/VectorCamp/vectorscan/blob/c039c145649bd1f21d62b09974de506a5e5816c6/cmake/build_wrapper.cmake), and [fat-runtime build gates](https://github.com/VectorCamp/vectorscan/blob/c039c145649bd1f21d62b09974de506a5e5816c6/cmake/osdetection.cmake).
7. [Remove ifunc build prerequisite](https://github.com/VectorCamp/vectorscan/commit/0ba7222c), [current dispatcher](https://github.com/VectorCamp/vectorscan/blob/c039c145649bd1f21d62b09974de506a5e5816c6/src/dispatcher.c), and [baseline dispatcher](https://github.com/intel/hyperscan/blob/bc3b191ab56055e8560c7cdc161c289c4d76e3d2/src/dispatcher.c).
8. [Pinned Vectorscan changelog](https://github.com/VectorCamp/vectorscan/blob/c039c145649bd1f21d62b09974de506a5e5816c6/CHANGELOG-vectorscan.md).
9. [Teddy loop change](https://github.com/VectorCamp/vectorscan/commit/328b7465).
10. [FDR refactor](https://github.com/VectorCamp/vectorscan/commit/87d8b357a98aad59e1a7d82795d6d895cbcf18ad).
11. [AVX-512 Vermicelli tail masking](https://github.com/VectorCamp/vectorscan/commit/8cde78d5).
12. [AVX512VBMI Fat Teddy bounds fix](https://github.com/VectorCamp/vectorscan/commit/4f40db07) and [VBMI compiler flags](https://github.com/VectorCamp/vectorscan/commit/2ca6eb15).
13. [Shufti tail bounds fix](https://github.com/VectorCamp/vectorscan/commit/b0b14713) and [stream-boundary missed matches](https://github.com/VectorCamp/vectorscan/commit/a1c107ed).
14. [Reverse double Vermicelli stack bounds fix](https://github.com/VectorCamp/vectorscan/commit/fe94004d).
15. [Accelerator offset clamping](https://github.com/VectorCamp/vectorscan/commit/be54fb18).
16. [Hyperscan 5.4.2 build configuration and runtime components](https://github.com/intel/hyperscan/blob/bc3b191ab56055e8560c7cdc161c289c4d76e3d2/CMakeLists.txt).
17. [Pinned Vectorscan license](https://github.com/VectorCamp/vectorscan/blob/c039c145649bd1f21d62b09974de506a5e5816c6/LICENSE) and [Hyperscan 5.4.2 license](https://github.com/intel/hyperscan/blob/bc3b191ab56055e8560c7cdc161c289c4d76e3d2/LICENSE).
18. [Local integration report](WINDOWS-VECTORSCAN.md), [build script](../../../scripts/build-vectorscan-windows.sh), and [checkpoint/future experiment](VECTORSCAN-STATUS.md).
