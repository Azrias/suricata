# October 2026 research archive

Archived on 2026-11-07 to close the previous research phase and clear the
working documentation for the next stage. These documents preserve the
findings, experiments, plans, and unfinished questions as recorded at the time.
Their recommendations and tracker states are historical, not a current work queue.
Archiving does not mark unfinished implementation or validation as completed.

Build, test, editor, and reporting instructions remain at the repository root:
[Windows build and verification](../../../WINDOWS-BUILD.md),
[skipped-test reference](../../../SKIPPED-TESTS.md),
[Rust test-linking findings](../../../WINDOWS-RUST-TESTS.md), and
[upstream resources](../../../UPSTREAM-RESOURCES.md).
Reusable build, verification, comparison, and benchmark scripts remain in
`scripts/`.

## Closeout and handoff

- Vectorscan works as an opt-in UCRT64 backend using the existing `hs`
  matchers. The ordinary build retains the no-HS fallback. Library/C tests,
  integration runs, nine differential replays, and cache checks are recorded
  in the [integration report](WINDOWS-VECTORSCAN.md).
- Bounded synthetic measurements did not establish a general speedup or CPU
  reduction. Representative traffic/rules, clean-machine distribution, the
  CPU/fat-runtime matrix, and live capture/IPS remain unvalidated. See the
  [checkpoint](VECTORSCAN-STATUS.md) for measurements and experimental notes.
- LZ4 logging stays disabled. Findings identify defects but do not establish
  the exact crash chain; no fix was applied. See the
  [stopped investigation](WINDOWS-LZ4-FINDINGS.md).
- Windows static embedding and plugin loading have bounded prototype evidence;
  a reusable engine DLL and a supported plugin distribution path remain future
  work. See the [combined research](WINDOWS-LIBRARY-PLUGINS-RESEARCH.md) and
  [historical implementation plan](WINDOWS-LIBRARY-PLUGINS-PLAN.md).
- The Rust C-FFI test-linking failure remains documented in the active
  [test reference](../../../WINDOWS-RUST-TESTS.md).

## Research index

| Topic | Preserved material |
| --- | --- |
| Vectorscan | [Original research](VECTORSCAN-RESEARCH.md), [x86 comparison](VECTORSCAN-X86-COMPARISON.md), [integration evidence](WINDOWS-VECTORSCAN.md), [checkpoint](VECTORSCAN-STATUS.md) |
| Embedding and plugins | [Library research](LIBSURICATA-RESEARCH.md), [plugin research](SURICATA-PLUGINS-RESEARCH.md), [upstream roadmap evidence](LIBRARY-PLUGINS-ROADMAP.md) |
| Windows embedding and plugins | [Experiments](WINDOWS-LIBRARY-PLUGINS-RESEARCH.md), [implementation plan](WINDOWS-LIBRARY-PLUGINS-PLAN.md) |
| Windows backlog and capture | [Upstream plans](WINDOWS-UPSTREAM-PLANS.md), [WinDivert batching](WINDIVERT-BATCHING-RESEARCH.md) |
| LZ4 | [Findings](WINDOWS-LZ4-FINDINGS.md) |
| Previous local task | [Map](vectorscan-switch/map.md), [task and progress notes](vectorscan-switch/issues/01-evaluate-and-switch-windows-matcher.md) |

The task and map were moved from `.scratch/vectorscan-switch/`; their workflow
fields and unchecked gates preserve the prior state. New work should use a new
effort under `.scratch/` following the repository's
[issue conventions](../../agents/issue-tracker.md).

Relative Markdown links have been updated for the archive location. Bare paths,
commands, branch/commit references, and dated claims inside the old notes retain
their historical meaning; repository paths such as `.build-tmp/` are relative
to the repository root. The checkpoint's uncommitted-file list describes that
checkpoint, not today's working tree.

Generated logs, packages, benchmark output, and upstream snapshots remain in
their existing ignored locations. They are local evidence and are not included
in this archive or guaranteed to exist in a fresh clone.
