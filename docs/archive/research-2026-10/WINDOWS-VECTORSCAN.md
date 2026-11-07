# Windows Vectorscan integration

Test date: 2026-10-25. Branch: `feature/windows-vectorscan`.
Status: working opt-in integration; not a production-default change.

## Implementation

The existing Suricata `hs` MPM/SPM backends now build against an isolated,
pinned Vectorscan dependency. No matching-engine rewrite or PCRE2 replacement
was needed. See [build and verification commands](../../../WINDOWS-BUILD.md#experimental-vectorscan-backend).

- Source: VectorCamp/Vectorscan
  `c039c145649bd1f21d62b09974de506a5e5816c6` (Windows UCRT64 merge).
- Toolchain: MSYS2 UCRT64 GCC 15.1.0, CMake 4.1.1, Ninja 1.13.1,
  Boost 1.89.0, Ragel 6.10. Host: AMD Ryzen 7 5800X, Windows x86-64.
- Build: Release; fixed SSE4.2, no native tuning, AVX2/AVX512 or fat runtime.
  Shared and static libraries are built; Suricata uses the shared library.
- Upstream still reports `5.4.13`; use the source commit, not that version
  string, to distinguish this post-release Windows port.
- The import library names `hs.dll`, while CMake installs `libhs.dll`.
  The dependency script installs a matching-name copy, without changing upstream
  source. The same workaround is supplied for `hs_runtime`.
- Packaging resolves DLLs recursively from the isolated prefix and UCRT64,
  retaining Vectorscan's LICENSE (including third-party notices), COPYING,
  and build metadata.
- Suricata's cache code needed two portability fixes: use `PATH_MAX` rather
  than unavailable `NAME_MAX`, and use `SCStat` with `SCStatFn` on Windows.
- Configure now supports explicit `--enable-hyperscan` (fail if unavailable)
  and `--disable-hyperscan`. The regular Windows build explicitly disables it;
  `build-windows.sh --vectorscan` explicitly enables it.
- Verification exposes packaged DLLs to the upstream runner's `src` executable
  copy, after separately testing the package with a Windows-system-only PATH.
- Both Windows variants explicitly disable LZ4 PCAP logging. Its development
  dependency arrived transitively with CMake and otherwise changed the baseline's
  automatically detected features. Configure gains `--disable-lz4` for this.

The preserved no-HS package is under
`.build-tmp/vectorscan-baseline/windows-install/`. Both package and build logs
are generated local evidence, not committed binary distributions.

## Completed checks

| Check | Result |
| --- | --- |
| Vectorscan public unit suite | 4,150 passed, 0 failed |
| Vectorscan internal unit suite | 14,161 passed, 0 failed |
| Shared-library platform check | `hs_valid_platform()` succeeds |
| Suricata built-in C suite | 2,648 passed, 0 failed; baseline had 2,619 |
| Selected `HS` C tests | 35 passed, including the 29 `SCHSTest` matcher cases |
| Native package startup | `-V` and `--build-info` succeed with Windows-only PATH |
| Effective matcher integration | Explicit `mpm-algo=hs`, `spm-algo=hs` replays succeed; build-info says Hyperscan yes |
| Offline output comparison | HTTP, HTTP/2, TLS, DNS, SMB match across three runs per build |
| Pattern cache | Cold creation, warm loading, corrupt-cache regeneration pass |
| Editor database | 555 commands regenerated; three existing C syntax checks pass |

The fresh baseline suricata-verify run completed with **2,668 passed, 0 failed,
287 skipped**, out of 2,955 cases (submodule
`06ccb56dd41b1290c3d7f27eae0a224931d8a542`). The final feature-matched
Vectorscan run completed with **2,667 passed, 0 failed, 288 skipped** using
16 jobs. A Windows file-sharing failure in a parallel shell prerequisite
accounts for the extra skip: `eve-alert-metadata-off` had no execution output.
All five script-prerequisite cases (`eve-alert-metadata-defaults`,
`eve-alert-metadata-enable-rule`, `eve-alert-metadata-off`, `ipopts-esec`, and
`tls-ja3s-requires`) passed in a separate serial run (5 passed, 0 failed, no
whole-case skips; one unsupported shell assertion remains skipped). Do not add
these five passes to the full-run total: four overlap already counted cases.

The initial Vectorscan build auto-enabled LZ4 after installing the CMake
prerequisites. That full run produced **2,668 passed, 3 failed, 284 skipped**.
The three newly eligible cases were `pcap-log-lz4-02-multi`,
`pcap-log-lz4-03-multi-ring`, and `pcap-log-lz4-04-multi-ring-profile`, each
crashing with Windows status `0xc0000005`. All three also crash when explicitly
selecting AC/BM in the same executable, so changing matcher selection does not
resolve them. Their root cause was not diagnosed, and a no-HS/LZ4-enabled
executable was not tested. The final configuration disables this unintended
feature change instead of suppressing test failures or claiming the logging
bugs are fixed. The no-LZ4 baseline also skips these cases.

The replay comparison checks all non-statistics EVE records as multisets,
including alerts, protocol events, flow states and counters. It normalizes
timestamps, flow IDs, capture filenames, and the flow cleanup reason
`timeout` versus `shutdown`: an initial SMB replay differed only in that
asynchronous cleanup detail. Other reasons and detection outcomes remain
compared. The five captures produce respectively 5, 21, 4, 5, and 243 events.
These are small regression workloads, not production ruleset/throughput evidence.

## Investigating upstream #417

[Issue #417](https://github.com/VectorCamp/vectorscan/issues/417) reports two
MinGW regression tests with four fewer matches each. The pinned source compiles
them out on Windows. They are **not** included in the public-suite pass count;
other platform-guarded tests (including mmap-dependent coverage) are also absent.
The XML reports contain no runtime-disabled tests, which does not count
preprocessor exclusions.

`scripts/tests/vectorscan-regressions.cpp` independently runs the same regexes
and upstream UTF-8 conversion against the same fixture, using the shared DLL.
Only the file open mode changes:

| Fixture input | Decoded bytes | URI/email expression | Email expression |
| --- | ---: | ---: | ---: |
| Windows text mode | 39,886,591 | 888,983 | 232,350 |
| Binary mode | 39,887,141 | 888,987 | 232,354 |
| Upstream expected counts | | 888,987 | 232,354 |

Thus the reported discrepancy is reproduced, and binary input restores both
expected counts. The raw fixture has exactly 550 CRLF pairs and no DOS EOF
bytes, accounting for the 550-byte difference after text-mode newline conversion.
This identifies test-input text translation as the explanation
in this experiment; it is not evidence of four missed matches when scanning
identical packet bytes. It does not certify all matching behavior, revive all
excluded tests, or mean upstream has accepted a fix. The dependency source is
left untouched, and no issue/comment/PR was submitted.

## Bounded performance measurement

`C:/msys64/ucrt64/bin/python.exe scripts/benchmark-vectorscan-windows.py`
completed on 2026-10-25 with five samples per variant/mode. The host is the
Ryzen 7 5800X above (16 logical CPUs), Windows 11 build 26100. The input is
`suricata-verify/tests/bug-2482-01/proxyCONNECT_443.pcap`: 13,675 packets,
11,414,474 captured bytes. Rules are 1,024 deterministic random 16-byte TCP
content patterns (seed 20261025), a synthetic rejection workload. This does
not model a representative production ruleset.

All variants use single runmode, checksum checking disabled, statistics and
event outputs disabled, and explicit matcher selection. A real replay primes
each variant before timing warm `-T` configuration checks and full replays;
sample order rotates. AC has no HS pattern cache. Each measured HS replay
reports one loaded cache group, zero newly saved groups, and one total group.
Cache hashes and modification times stay unchanged for every warm sample.
The script records binary/input hashes, commands, configuration, host details,
raw samples and median/min/max in `results.json`.

Replay results below are median (minimum–maximum); memory is MiB:

| Variant | Wall seconds | Process CPU seconds | Observed peak working set |
| --- | --- | --- | --- |
| Preserved baseline AC/BM | 0.746 (0.738–0.822) | 0.156 (0.141–0.188) | 62.2 (61.9–62.2) |
| Current executable AC/BM | 0.746 (0.737–0.760) | 0.141 (0.141–0.156) | 63.8 (63.8–63.9) |
| Current executable HS/HS | 0.749 (0.746–0.758) | 0.172 (0.156–0.203) | 50.1 (49.8–50.1) |

Warm configuration wall-time medians are respectively 0.119, 0.127 and
0.138 seconds. Single empty-pattern-cache configuration observations are
0.127, 0.119 and 0.158 seconds; these are not repeated cold-start estimates.
Filesystem caches are warm, and this is not a clean-machine experiment.
Whole-process wall time includes startup/shutdown and up to one polling
interval (10 ms plus scheduling delay); it is not sustained packet-processing
throughput. CPU uses Windows process kernel/user accounting; short samples
have coarse increments. Memory polls the OS working-set high-water counter,
so a peak after the last successful poll can be missed. No affinity, thermal,
background-load or filesystem-cache controls are imposed.

This workload shows similar wall time and a smaller observed HS working set;
it provides no evidence of a general speedup or lower CPU use. Representative
user rules/traffic and longer runs are needed for deployment conclusions.

The original cache assertion failed because the default console sink filters
Perf messages even with `-vv`. Explicit console `level: perf` fixes the
one-rule reproduction and full benchmark while statistics remain disabled;
enabling statistics alone did not fix it. The harness requires all cacheable
groups loaded and none newly saved, rather than accepting any cache file as
proof of reuse. `-T` alone does not save a newly compiled database.

Evidence: `.build-tmp/vectorscan-benchmark-20261025T180650439150Z/`.
The restricted process environment stalled the baseline before rule loading;
that attempt timed out and is excluded. The completed run used ordinary native
execution outside that restricted environment. Earlier uncached measurements
and runs stopped by the cache assertion are excluded as well.

## Evidence and remaining limits

Local evidence:

- `.build-tmp/vectorscan-{configure,build,install}.log`
- `.build-tmp/vectorscan-unit-{hyperscan,internal}.{log,xml}`
- `.build-tmp/vectorscan-regressions.log`
- `.build-tmp/vectorscan-hs-tests.log` and `.build-tmp/unit-tests.log`
- `.build-tmp/vectorscan-baseline/verify.log` and `.build-tmp/integration-tests.log`
- `.build-tmp/vectorscan-serial-prerequisites.log`: the five serial follow-up checks.
- `.build-tmp/vectorscan-lz4-enabled-verify.log` and
  `.build-tmp/vectorscan-lz4-isolation.log`: retained unsuccessful LZ4 variant
  and AC/BM reproduction, not erased from the validation record.
- `.build-tmp/vectorscan-comparison-20261025T172719885264Z/`: final feature-matched three-run
  comparison, including cold/warm/corrupt-cache outputs and elapsed diagnostics.
  HTTP logs explicitly show cache loaded/new counts of 0/1, 1/0, then 0/1.

Still unvalidated: fat-runtime and CPU-dispatch matrix, unsupported compilers
and architectures, representative production throughput/CPU/memory benchmarks, a
separately provisioned clean machine, live Npcap/WinDivert traffic, and live
ruleset reload. This baseline has no Windows reload-control implementation;
repeated offline startup/cache reuse is not live rule reload. Existing Rust
C-FFI test-link problems are not fixed or concealed by this integration.

Keep the backend opt-in until broader distribution/performance validation is
complete. The current local executable has HS enabled; the regular build
command remains the no-HS fallback. Do not reuse serialized caches across
different library revisions/platforms.
