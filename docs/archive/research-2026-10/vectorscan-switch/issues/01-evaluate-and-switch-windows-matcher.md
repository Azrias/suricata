# Switch the Windows Suricata matcher to Vectorscan after validation

Status: ready-for-agent
Type: task
Workflow: claimed
Created: 2026-10-25

## Goal

Build Vectorscan with the project's MSYS2 UCRT64 toolchain, integrate it through
Suricata's existing `hs` matcher backend, and switch the local Windows build
once correctness and packaging gates pass. Preserve a reproducible baseline
and fallback build without Vectorscan.

## Context and sources

- [Research and proposed evaluation](../../VECTORSCAN-RESEARCH.md).
- Current baseline: Suricata `e16087fab`, packaged by
  `scripts/build-windows.sh`; `--build-info` reports `Hyperscan support: no`.
- [Vectorscan Windows port #414](https://github.com/VectorCamp/vectorscan/pull/414)
  merged as `c039c145649bd1f21d62b09974de506a5e5816c6`. Start with that pinned
  Windows-capable revision or document a newer reviewed revision and why.
  Release 5.4.13 predates this port.
- [Known Windows regression #417](https://github.com/VectorCamp/vectorscan/issues/417)
  reports two disabled regex tests with match-count discrepancies. The cause
  is unresolved in the research; do not assume either a harmless test issue
  or confirmed production missed detections.

## Implementation scope

1. Preserve the current runnable package and record its toolchain, configure
   options, rules, PCAP inputs, outputs, and test results for comparison.
2. Build the pinned library in an isolated directory/prefix with the same
   UCRT64 toolchain. Record build options, CPU requirements, and dependency
   versions; avoid mixing UCRT64 with MINGW64/MSVCRT or MSVC artifacts.
3. Add a concise reproducible dependency-build path and integrate `libhs`
   discovery into the Windows build script. Keep a documented no-`hs` fallback.
   Rebuild against matching headers/library rather than swapping an arbitrary
   DLL into the existing package.
4. Extend packaging as necessary for the isolated dependency prefix, recursive
   DLL dependencies, and BSD/third-party notices. Retain native Windows
   startup without the development MSYS2 PATH.
5. Verify `Hyperscan support: yes`, exercise `hs_valid_platform`, and confirm
   effective `mpm-algo=hs` / `spm-algo=hs` selection. Keep PCRE2 enabled;
   Vectorscan is not a wholesale replacement for Suricata's PCRE2 engine.
6. Complete the acceptance checks below and document results and limitations.
   Enable the new default only after correctness gates pass. If #417 remains
   reproducible or unexplained, retain an opt-in experimental build and record
   the blocker instead of silently accepting it as production-ready.

## Acceptance criteria

- [x] Vectorscan revision, dependencies, build options, CPU ISA, and rebuild
  commands are recorded; fixed-ISA/fat-runtime choices match intended hosts.
- [x] Library unit-test results include actual failures and skips. Explicitly
  reproduce or explain #417, including its normally disabled cases; disabled
  tests are not counted as passes.
- [x] Suricata starts natively, reports `Hyperscan support: yes`, and actually
  uses `hs`; package dependencies are verified without the developer's PATH.
- [x] All built-in C tests and applicable suricata-verify tests run, including
  `hs`-dependent coverage. Compare failures/skips with the preserved baseline;
  explain changes rather than assuming prior counts must remain identical.
- [x] Baseline and new builds inspect identical rules and representative PCAPs;
  alert sets and relevant detection outputs agree, with nondeterministic
  timestamps/ordering normalized and every substantive difference investigated.
- [ ] Exercise cache regeneration, repeated startup, malformed/boundary input,
  and rule reload where supported. Do not reuse incompatible serialized caches.
- [ ] Measure repeated-run throughput, CPU, peak memory, and cold-start/rule
  compilation time. Record workload and hardware; do not promise a universal
  speedup or use throughput as a substitute for correctness.
- [x] Document the default/fallback decision, remaining blockers, and exact
  commands in the Windows build guide and verification workflow.

## Out of scope

Npcap/WinDivert installation, fixing the unrelated Rust C-FFI link failure,
MSVC or Windows ARM64 ports, publishing an upstream issue/PR, and production
deployment. Keep all implementation changes on a feature branch; preserve
`main` as upstream.

## Comments

2026-10-25: Created at the user's request. Implementation has not started.

2026-10-25: Implementation claimed on `feature/windows-vectorscan`. Preserve
the baseline package; keep Vectorscan opt-in until the correctness gates pass.

2026-10-25: Opt-in integration builds and runs. See
[implementation/results](../../WINDOWS-VECTORSCAN.md). Public/internal
Vectorscan suites pass (4,150/14,161); Suricata C tests pass (2,648, +29 HS
cases). Shared-library probe reproduces #417 in text mode and restores both
expected counts with binary input. Five protocol replays match across three
runs/build, including warm cache and invalid-cache rebuild. Full verification:
baseline 2,668/0/287 passed/failed/skipped; final HS build 2,667/0/288, with
the additional prerequisite skip passing serially (all five probes passed).
Production-default switch remains pending
broader workloads, performance/CPU/memory measurements and clean-machine/CPU
matrix validation; no live reload capability was added.

## Answer

Opt-in integration and correctness validation are delivered in
`feature/windows-vectorscan`. This broader switching task stays open for the
unchecked performance/distribution gates; the standard build retains its
explicit no-HS fallback. LZ4 PCAP logging is disabled in both variants after
newly detected logging crashes; its diagnosis is separate work.

2026-10-25: Resumed Vectorscan validation at the user's request. LZ4 findings
are preserved in `WINDOWS-LZ4-FINDINGS.md`; no LZ4 fix is in scope. Next:
controlled startup/replay CPU/memory measurements, without claiming production
representativeness or changing the opt-in default.

2026-10-25: Bounded benchmark completed (five repeats, 1,024 synthetic content
rules, 13,675 packets); full method/ranges are in `WINDOWS-VECTORSCAN.md`.
The cache assertion was a console Perf filtering issue, reproduced with one
rule and fixed by explicitly configuring the console level. Statistics remain
disabled. Every measured HS replay loads all cacheable groups with zero new
saves; cache hashes/mtimes remain unchanged. Median replay wall seconds for
baseline AC, current AC and HS: 0.746/0.746/0.749; process CPU seconds:
0.156/0.141/0.172; observed peak working-set MiB: 62.2/63.8/50.1.
No general speedup or CPU reduction established. Representative production
measurements remain pending; single cold configuration observations are not
repeated cold-start estimates. Evidence:
`.build-tmp/vectorscan-benchmark-20261025T180650439150Z/`.
