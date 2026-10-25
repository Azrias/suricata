# Windows Vectorscan integration

Test date: 2026-10-25. Branch: `feature/windows-vectorscan`.
Status: working opt-in integration; not a production-default change.

## Implementation

The existing Suricata `hs` MPM/SPM backends now build against an isolated,
pinned Vectorscan dependency. No matching-engine rewrite or PCRE2 replacement
was needed. See [build and verification commands](WINDOWS-BUILD.md#experimental-vectorscan-backend).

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
and architectures, representative throughput/CPU/peak-memory benchmarks, a
separately provisioned clean machine, live Npcap/WinDivert traffic, and live
ruleset reload. This baseline has no Windows reload-control implementation;
repeated offline startup/cache reuse is not live rule reload. Existing Rust
C-FFI test-link problems are not fixed or concealed by this integration.

Keep the backend opt-in until broader distribution/performance validation is
complete. The current local executable has HS enabled; the regular build
command remains the no-HS fallback. Do not reuse serialized caches across
different library revisions/platforms.
