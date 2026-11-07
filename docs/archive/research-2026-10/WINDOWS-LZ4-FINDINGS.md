# Windows LZ4 PCAP logging: findings, not a completed diagnosis

Date: 2026-10-25. Suricata engine baseline: upstream
`e16087fab426e1edbc1a3ea8a75ce7e0ee76a4e4`, with the Windows Vectorscan
integration from `caaa0b29a`. Toolchain: MSYS2 UCRT64 GCC 15.1.0;
installed LZ4 package 1.10.0-1. Investigation stopped at the user's request;
no LZ4 fix has been applied and no upstream report was submitted.

## Summary

Enabling LZ4 exposed access violations in Suricata's compressed PCAP logger.
The investigation found two concrete code defects: the logger assumes memory
stream semantics not provided by the Windows wrapper, and its compression
error check tests the wrong variable. The precise access-violation instruction
and the complete causal chain remain unconfirmed. Do not present these findings
as a debugger-proven root cause or evidence of a Vectorscan matching defect.

## What was reproduced

- The initial full LZ4-enabled verification run had 2,668 passes, 3 failures,
  and 284 skips. Failures: `pcap-log-lz4-02-multi`,
  `pcap-log-lz4-03-multi-ring`, and `pcap-log-lz4-04-multi-ring-profile`.
  Each process exited with `0xc0000005` (Windows access violation).
- Those three cases still failed with AC/BM selected. They use
  `--disable-detection`, so the failing workload does not inspect rules with
  Vectorscan. A separately built no-HS/LZ4-enabled executable was not tested.
- An isolated diagnostic executable, made by recompiling `log-pcap.c` with
  `HAVE_LIBLZ4` into a copied engine archive, reproduced the original case
  three times in approximately one second per run. Configured build-info
  still describes the no-LZ4 baseline; actual compressed output proves that
  this diagnostic executable exercises LZ4 logging.
- A binary search over valid prefixes of `proxyCONNECT_443.pcap` found a
  4,017-packet, 3,737,993-byte crashing prefix. The immediately shorter prefix
  (4,016 packets, 3,737,923 bytes) passed in that experiment.
- A 12-packet HTTP capture passed three times. For the failing prefix, changing
  the file limit from 4 MB to 8 MB passed. Changing multi-file mode to normal
  mode still crashed: the issue is not demonstrated to be multi-mode-only.
- The 3.7 MB prefix produced roughly 32 MB of compressed output, an abnormal
  expansion that supports investigating buffer/input accounting.
- A native GDB run of the failing prefix exited normally. Consequently no
  crash stack was captured. Heap layout or timing changes under a debugger
  may matter; the capture threshold is not a universal guarantee.

## Confirmed code defects

### 1. Windows `SCFmemopen` does not implement a live memory stream

[`src/util-fmemopen.c`](../../../src/util-fmemopen.c) implements the Windows wrapper by
copying the supplied buffer into a temporary disk file, then reopening that
file. Subsequent writes do **not** synchronize back into the original buffer.

[`src/log-pcap.c`](../../../src/log-pcap.c), in its compressed-output opening path and
`PcapWrite`, uses that wrapper as if it were POSIX `fmemopen`:
libpcap writes the PCAP data to the stream, then `LZ4F_compressUpdate` consumes
the original `comp->pcap_buf` memory using the stream position as its length.
That memory is allocated with `SCMalloc`, not populated from the temporary
file. The compressor can therefore consume stale/uninitialized memory rather
than the packet bytes actually written to the stream. This is a correctness
defect independently of whether a given run crashes.

Both the compressed output and the wrapper are opened using text-mode `"w"`
in this path. Windows binary/text translation is another relevant concern,
but its individual contribution to the access violation was not isolated.

### 2. The compression error check examines the input length

In `PcapWrite`, the code stores the return from `LZ4F_compressUpdate` in
`out_size` but calls `LZ4F_isError(len)` and `LZ4F_getErrorName(len)`.
`len` is the original write/input length, not the compression result.

An LZ4 error can therefore escape the check and its size-like encoded return
value can reach `fwrite` as a requested output length. This is a concrete
error-handling bug, but no captured failing run yet proves that this exact
sequence caused the observed access violation. Targeted instrumentation did
not capture an LZ4 error return before the crashes.

The inspected `libpcap.dll` imports UCRT functions, like the host build; an
obvious UCRT-versus-MSVCRT mismatch was not found. Broader ABI problems were
not exhaustively excluded.

## Reproduction and local evidence

The diagnostic harness is kept under `experiments/windows-lz4/` on branch
`research/windows-lz4-logging`, commit `e4d419eee` (not on the integration branch).
It is not an installed or supported Suricata build, and it does not alter
the verified `windows-install` package or the original static archives.

```powershell
& C:\msys64\usr\bin\bash.exe experiments/windows-lz4/build.sh
& C:\msys64\ucrt64\bin\python.exe experiments/windows-lz4/reproduce.py --repeat 3
```

Local, generated evidence (not a committed binary distribution):

- `.build-tmp/vectorscan-lz4-enabled-verify.log`: full initial failing run.
- `.build-tmp/vectorscan-lz4-isolation.log`: AC/BM reproduction of three cases.
- `.build-tmp/lz4-diagnosis/runs/20261025T173734738189Z/` and the next two runs:
  repeated crashes using the original test configuration.
- `.build-tmp/lz4-diagnosis/minimize-20261025T173947662396Z/`: prefix search,
  including passing 4,016-packet and failing 4,017-packet fixtures.
- `.build-tmp/lz4-diagnosis/runs/20261025T174434674692Z/`: normal mode still crashes.
- `.build-tmp/lz4-diagnosis/runs/20261025T174436275533Z/`: 8 MB limit passes.
- `.build-tmp/lz4-diagnosis/backtrace.log`: debugger run exited normally,
  **not** a captured access-violation backtrace.
- Temporary instrumented source stays under `.build-tmp/lz4-diagnosis/`;
  no diagnostic prints were added to the production source.

## Current decision

Keep LZ4 PCAP logging explicitly disabled in the Windows Vectorscan build.
Preserve these findings for a separate future diagnosis/fix. Do not conflate
passing no-LZ4 verification with fixing this defect, or treat a green process
exit as proof that compressed PCAP contents are valid. Any future fix needs
round-trip decompression and packet-byte equality checks, not just no-crash
tests. Vectorscan development continues independently.
