# Windows build

For official support, bug reports, and Windows-related upstream discussions,
see [Upstream community and issue tracking](UPSTREAM-RESOURCES.md).

Built from https://github.com/OISF/suricata at commit
`e16087fab` (version `9.0.0-dev`) using MSYS2 UCRT64, GCC 15.1.0,
and Rust 1.87.0.

The runnable package is `windows-install/bin/`. Keep its DLLs beside
`suricata.exe`. It runs from PowerShell without MSYS2 on PATH:

```powershell
.\windows-install\bin\suricata.exe -V
.\windows-install\bin\suricata.exe --build-info
```

Both commands were verified with exit code 0 and PATH restricted to Windows
system directories. Version output:

```text
This is Suricata version 9.0.0-dev (e16087fab 2026-10-23)
```

Upstream does not implement `--version`: that command was tested and returned
`unknown option -- version` with exit code 1. Use `-V` instead.

## Rebuilding

See `doc/userguide/install/windows.rst` for MSYS2 dependencies. In an MSYS2
UCRT64 shell, from this repository:

```bash
git submodule update --init --recursive
pacman -S --needed mingw-w64-ucrt-x86_64-python-yaml mingw-w64-ucrt-x86_64-jq
bash scripts/build-windows.sh
bash scripts/verify-windows.sh
```

Build logs are `autogen-windows.log`, `configure-windows.log`, and
`build-windows.log`. The actual executable is `src/.libs/suricata.exe`;
the generated `src/suricata.exe` libtool launcher is replaced by a copy of the
actual executable because the MinGW launcher loses child exit codes. The
packaged executable is also a copy of the actual executable, with its recursive
non-system DLL dependencies copied from `C:/msys64/ucrt64/bin`.

The build script enables C unit tests, packages the executable and its DLLs,
and regenerates the compile database. Its optional first argument sets the
parallel build jobs (default: 8).

The verification script checks startup without MSYS2 on PATH, runs all built-in
C unit tests and the pinned OISF `suricata-verify` integration-test submodule,
and syntax-checks three C files using the compile database.
Any failing check exits nonzero; test logs are saved under `.build-tmp/`.
Integration-test results are in `.build-tmp/integration-tests.log`, with each
test's artifacts in its `suricata-verify/tests/.../output/` directory. Upstream
requirements determine skips for unavailable features or unsupported Windows
tests. The script requires `src/suricata.exe` to be identical to the packaged binary,
so the tests see Suricata's real exit status rather than a libtool launcher's.
Pass runner arguments to select tests, for example:
`bash scripts/verify-windows.sh --exact alert-distance-within-1 max-flowbits-per-signature`.
Without arguments the complete integration suite runs.

For a fresh clone, use `git clone --recurse-submodules` or initialize the
submodule as above. Updates are explicit: `git submodule update --remote
suricata-verify`, then review and commit the changed submodule pointer.

Use `bash scripts/verify-windows.sh --rust` to additionally run the upstream
Rust workspace test target (`make -C rust check`). At this commit that target
fails to link on Windows due to unresolved C FFI symbols; its failure is
reported, not suppressed. The default checks passed all 2,619 built-in C tests.

See [Rust test-linking findings](WINDOWS-RUST-TESTS.md) for this limitation and
[the skipped-test reference](SKIPPED-TESTS.md) for the earlier Windows run's
skip categories. Historical counts are not targets for a fresh verification run.

This build uses MSYS2 libpcap for offline PCAP processing. Npcap live capture
and WinDivert IPS support are not configured. Configuration files and rules
are not installed.

## Experimental Vectorscan backend

Vectorscan is opt-in. The ordinary build explicitly disables `hs`, preserving
a reproducible AC/Boyer-Moore fallback even when `libhs` is installed.
Both variants explicitly disable LZ4 PCAP logging to retain the baseline feature
set: the Vectorscan prerequisites install LZ4 transitively, and enabling that
separate feature exposes three Windows multi-file logging crashes even with
AC/BM selected. This integration does not claim to fix those logging bugs.
To build the pinned Windows-capable Vectorscan revision and enable it:

```bash
pacman -S --needed mingw-w64-ucrt-x86_64-cmake mingw-w64-ucrt-x86_64-ninja \
    mingw-w64-ucrt-x86_64-boost mingw-w64-ucrt-x86_64-ragel
bash scripts/build-vectorscan-windows.sh
bash scripts/build-windows.sh --vectorscan
bash scripts/verify-vectorscan-windows.sh
bash scripts/verify-windows.sh
```

The dependency lives entirely under `.build-tmp/vectorscan-{src,build,install}`;
it is not installed into `/ucrt64`. Source is pinned to
`c039c145649bd1f21d62b09974de506a5e5816c6`, rather than a moving branch or
the pre-port 5.4.13 release tag. The library still reports version 5.4.13;
the commit and build options in `build-metadata.txt` identify the actual build.
Both build scripts accept a final parallel-job count (default 8).

This configuration is Release, fixed SSE4.2, without host-native tuning, AVX2,
AVX512, or fat runtime. Do not distribute it to CPUs lacking SSE4.2. Shared and
static libraries are built so the dependency's public/internal unit suites can
run; Suricata links the shared library. Its import library requests `hs.dll`,
although the pinned CMake install emits `libhs.dll`, so the dependency script
installs a copy with the required name. Packaging follows imports into this
isolated prefix and `/ucrt64/bin`, and retains the upstream BSD/third-party
notices and dependency build metadata under `windows-install/share/licenses/`.

Confirm `Hyperscan support: yes` in `--build-info`. The backend retains the
upstream name `hs`; both MPM and SPM select it for `auto` on a valid platform.
Explicit configuration uses `mpm-algo: hs` and `spm-algo: hs`. PCRE2 remains
enabled and is not replaced by Vectorscan.

`verify-vectorscan-windows.sh --library-only` tests the dependency before building
Suricata. The complete form also runs the engine's HS-specific tests. Upstream
excludes two #417 regex regressions on MinGW; the independent C++ probe exercises
the same expressions and UTF-8 conversion with both text and binary reads.
It requires the binary-input counts to match upstream expectations and logs the
text-mode discrepancy, rather than claiming the excluded upstream cases passed.
Other compile-time Windows exclusions remain outside the executed test totals.

Before the first Vectorscan rebuild, preserve the existing package if comparison
is desired (the build replaces `windows-install/bin/suricata.exe`). For example,
copy `windows-install` to `.build-tmp/vectorscan-baseline/windows-install`.
Then run `python scripts/compare-vectorscan-windows.py --include-boundary` to replay nine pinned
captures (HTTP/HTTP2/TLS/DNS/SMB plus malformed DNS, truncated MQTT/HTTP, and
overlapping TCP) through AC/BM and explicit HS/HS matchers using
identical rules, with three runs per build and an isolated reusable cache.
The third HS run corrupts only its own generated cache to check regeneration.
It compares all non-statistics EVE events, normalizing timestamps, flow IDs,
capture filenames, and the timing-dependent `timeout`/`shutdown` flow cleanup
reason (other reasons, actions, states and counters remain checked).
Output is retained under a fresh
`.build-tmp/vectorscan-comparison-*` directory. Use `--baseline PATH` to select
a differently located baseline executable. This is correctness coverage, not
a representative throughput benchmark or clean-machine certification.

For bounded startup/replay CPU and memory measurements, run
`python scripts/benchmark-vectorscan-windows.py --help` to inspect the workload,
baseline, and repeat options, then `python scripts/benchmark-vectorscan-windows.py`.
The default workload is synthetic; results under
`.build-tmp/vectorscan-benchmark-*` do not establish production throughput.

Fallback: `bash scripts/build-windows.sh` rebuilds without Vectorscan. No
serialized pattern cache should be shared across different library versions
or platforms. See [integration results](docs/archive/research-2026-10/WINDOWS-VECTORSCAN.md) and the
[original research](docs/archive/research-2026-10/VECTORSCAN-RESEARCH.md) for maturity and remaining gates.

## Editor / LSP setup

The root `compile_commands.json` contains the configured Windows C compiler
commands. Zed discovers this database automatically. Project settings in
`.zed/settings.json` allow clangd to query the UCRT64 GCC driver for Windows
system headers and enable background indexing. Restart the C language server
in Zed after changing these settings.

Optional VS Code settings in `.vscode/settings.json` point C/C++ IntelliSense
at the same database and configure Rust Analyzer for the generated
`rust/Cargo.toml` workspace and GNU Windows target.

Regenerate the database after reconfiguring the build, from PowerShell:

```powershell
& C:\msys64\ucrt64\bin\python.exe scripts/compile-commands-windows.py
```

The generator reads Make's expanded dry-run commands; it does not rebuild.
The database and VS Code settings are ignored by upstream Git rules.
Upstream also provides `make compile-commands` in `Makefile.am`, but that
target requires a build configured with Clang and performs a C rebuild.
