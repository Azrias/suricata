# Vectorscan work checkpoint

Updated: 2026-10-25, 21:07 Europe/Moscow.

## Current state

Vectorscan is integrated and working as an **opt-in Windows UCRT64 backend**.
The local packaged executable has HS enabled. The ordinary build command still
provides the explicit no-HS fallback. LZ4 PCAP logging remains disabled; no LZ4
fix has been applied. This is not a production-readiness certification.

- Branch: `feature/windows-vectorscan`.
- Committed integration: `caaa0b29a` — `feat: integrate opt-in Vectorscan for Windows UCRT64`.
- That integration commit has not been pushed.
- `main` remains unchanged from upstream.
- Pinned Vectorscan source: `c039c145649bd1f21d62b09974de506a5e5816c6`.
- Build: GNU/UCRT64, Release, fixed SSE4.2; no native tuning, AVX2/AVX512 or fat runtime.
- Package: `windows-install/bin/suricata.exe`; native startup without MSYS2 PATH passed.

## Completed validation

| Check | Result |
| --- | --- |
| Vectorscan public unit suite | 4,150 passed, 0 failed |
| Vectorscan internal unit suite | 14,161 passed, 0 failed |
| Suricata C unit suite | 2,648 passed, 0 failed; baseline 2,619 |
| Selected HS C tests | 35 passed, including 29 dedicated `SCHSTest` cases |
| Full baseline suricata-verify | 2,668 passed, 0 failed, 287 skipped |
| Full final HS suricata-verify | 2,667 passed, 0 failed, 288 skipped |
| Serial prerequisite follow-up | All five cases passed; do not add these overlapping passes to the full-run total |
| Offline differential replays | Nine workloads passed, three runs per build |
| Cache handling | Cold creation, warm loading and invalid-cache regeneration passed |
| Editor support | 555 compile commands regenerated; existing three C syntax checks passed |

The extra full-run skip was a parallel Windows prerequisite file-sharing issue,
not an engine failure. The skipped metadata case passed serially. Unsupported
Windows assertions and other unmet feature/platform requirements remain skips.

The nine replay workloads are HTTP, HTTP/2, TLS, DNS, SMB, malformed DNS,
truncated MQTT, truncated HTTP, and overlapping TCP. AC/BM and explicit HS/HS
produced equivalent non-statistics EVE events after documented normalization
of timestamps, flow IDs, capture filenames, and timing-dependent
`timeout`/`shutdown` flow cleanup reasons. Other actions, states and counters
remain compared. This is small regression-corpus coverage, not a production
traffic or ruleset benchmark.

Upstream #417 was reproduced independently: Windows text-mode input gives the
reported four-match deficits; binary input restores both expected counts.
The fixture contains 550 CRLF pairs, accounting for the decoded-byte difference.
The two upstream cases remain compiled out on MinGW and are not counted as
passed upstream unit tests. No upstream fix or report was submitted.

## Completed bounded performance measurements

`scripts/benchmark-vectorscan-windows.py` is validated on the one-rule cache
reproduction and full default workload. It measures whole-process wall time, CPU time and observed peak
working set, comparing:

1. Preserved baseline with AC/BM.
2. Current executable with AC/BM.
3. The same current executable with HS/HS.

Defaults are 1,024 deterministic synthetic content rules, the existing
13,675-packet `proxyCONNECT_443.pcap`, and five repeated samples. The script
also accepts an explicit ruleset and capture. Synthetic rejection workloads
cannot establish a general production speedup.

The missing cache diagnostic was caused by the default console sink filtering
Perf messages; `-vv` alone does not override that sink. Explicit console Perf
logging fixes it with statistics still disabled; enabling statistics alone
does not. The script primes using a real replay (`-T` alone does not save new
databases), then requires all cacheable groups loaded, zero newly saved, and
unchanged cache hashes/modification times throughout measured warm samples.

Five-repeat default run completed in
`.build-tmp/vectorscan-benchmark-20261025T180650439150Z/`. All replay samples
processed 13,675 packets. Median whole-process wall times: baseline AC/BM
0.746 s, current AC/BM 0.746 s, HS/HS 0.749 s. Median CPU times: 0.156,
0.141, 0.172 s; observed peak working sets: 62.2, 63.8, 50.1 MiB.
This synthetic workload shows similar wall time and smaller observed HS
memory, with no demonstrated general speedup or CPU reduction. Full ranges,
method and limitations are in [the integration report](WINDOWS-VECTORSCAN.md#bounded-performance-measurement).
The initial restricted-environment attempt stalled and timed out before rule
loading; it is excluded. Successful measurements used ordinary native execution.

Next bounded work:

- Use representative user traffic/rules before making deployment performance claims.
- Keep the backend opt-in until broader CPU/distribution validation is complete.

### Future experiment: Windows fat runtime

Try Vectorscan's fat runtime using the existing MSYS2 UCRT64 toolchain. The
pinned source includes a Windows/MinGW build wrapper and CPU dispatcher, but
this configuration has not been built or validated locally.

Start with Release and Ninja, using:

```text
FAT_RUNTIME=ON
USE_CPU_NATIVE=OFF
```

Correction from subsequent source inspection: the pinned
`cmake/cflags-x86.cmake` unconditionally enables AVX2, AVX512 and AVX512VBMI
when `FAT_RUNTIME=ON`, overriding command-line `OFF` values. The earlier
suggestion that those flags alone produce an SSE4.2 + AVX2-only fat build
was incorrect. Accept all compiled variants for the first experiment, or
make and document an isolated source change to permit selective variants;
verify effective CMake settings and generated targets rather than relying on
requested flags. Runtime dispatch selects a compatible path; building AVX512
code does not make the Ryzen 5800X capable of executing or validating it.

Use separate build/install directories and preserve the verified SSE4.2
package. The current dependency script hardcodes `FAT_RUNTIME=OFF`, so it
needs an explicit experimental option or a separate invocation rather than
silently changing the existing build. Review the pinned source's SIMDE fat
runtime defaults before choosing whether to include that backend.

Validate DLL packaging/native startup, public library tests, Suricata HS
tests, differential replays, fresh cache creation/reuse, and CPU dispatch on
hosts with different supported instruction sets. Upstream's internal unit
target is disabled for fat builds; do not carry over the fixed-build internal
test count as fat-runtime coverage. The Ryzen 7 5800X can exercise AVX2 but
cannot validate AVX512 or the full CPU compatibility matrix. Use separate
pattern caches for this experiment. Repeat the benchmark against the preserved
SSE4.2 build before drawing performance conclusions.

Still unvalidated: fat-runtime/CPU dispatch matrix, MSVC/Windows ARM64,
a separately provisioned clean machine, representative throughput/CPU/memory,
and live capture/IPS. Live rule reload is not supported by this baseline;
repeated offline startup is not a substitute. Existing Rust C-FFI test-link
problems are not fixed by this integration.

## LZ4 is separate and stopped

Findings are saved in [WINDOWS-LZ4-FINDINGS.md](WINDOWS-LZ4-FINDINGS.md).
Two code defects were identified, but the exact access-violation chain was
not established. No LZ4 fix was applied; the user asked to record the findings
and return to Vectorscan.

The stopped reproduction harness is preserved on
`research/windows-lz4-logging`, commit `e4d419eee`, not on this feature branch.
Do not use that diagnostic executable as the verified Vectorscan package.

## Uncommitted work at this checkpoint

- This checkpoint: `VECTORSCAN-STATUS.md`.
- `WINDOWS-LZ4-FINDINGS.md`.
- `scripts/benchmark-vectorscan-windows.py`.
- Updated bounded measurements in `WINDOWS-VECTORSCAN.md`.
- Boundary-workload extension in `scripts/compare-vectorscan-windows.py`.
- Progress notes in `.scratch/vectorscan-switch/issues/01-evaluate-and-switch-windows-matcher.md`.

No commit or push was performed for this checkpoint request.

## Evidence and documents

- [Integration report](WINDOWS-VECTORSCAN.md).
- [Build/verification guide](../../../WINDOWS-BUILD.md#experimental-vectorscan-backend).
- [Original primary-source research](VECTORSCAN-RESEARCH.md).
- `.build-tmp/integration-tests.log`: final full suite, 2,667/0/288.
- `.build-tmp/vectorscan-baseline/verify.log`: fresh baseline, 2,668/0/287.
- `.build-tmp/vectorscan-serial-prerequisites.log`: five serial follow-up passes.
- `.build-tmp/vectorscan-comparison-20261025T175753412308Z/`: nine-workload comparison.
- `.build-tmp/vectorscan-benchmark-20261025T175556641722Z/`: first uncached measurements.
- `.build-tmp/vectorscan-benchmark-20261025T175743995965Z/`: incomplete revised benchmark,
  including the cache file and absent expected cache-stat line.
- `.build-tmp/vectorscan-benchmark-20261025T180619234908Z/`: passing one-rule reproduction.
- `.build-tmp/vectorscan-benchmark-20261025T180650439150Z/`: completed default benchmark,
  raw samples, hashes, configuration, commands and validated cache reuse.

Generated evidence is local and ignored by Git; it is not a binary distribution.
