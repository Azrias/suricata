# Vectorscan integration map

## Notes

- [Implementation task](issues/01-evaluate-and-switch-windows-matcher.md).
- [Build instructions](../../../../WINDOWS-BUILD.md#experimental-vectorscan-backend).
- [Integration evidence and limits](../WINDOWS-VECTORSCAN.md).

## Decisions-so-far

- Reuse the existing `hs` backends and matched UCRT64 shared library.
- Pin the Windows merge; use a fixed SSE4.2 build first, not an untested fat runtime.
- Keep the integration opt-in and the no-HS fallback explicit.
- The #417 reproduction is explained by Windows text input conversion in the
  tested fixture; binary input gives the expected counts. Do not count upstream's
  excluded tests as passed or silently change its source.
- [Task 01](issues/01-evaluate-and-switch-windows-matcher.md) delivered the
  opt-in integration: 18,311 library tests, 2,648 C tests and a failure-free
  full integration run. A parallel prerequisite skip passed serially.

## Fog

- Representative throughput, peak memory/CPU, clean-machine distribution,
  fat-runtime/CPU matrix and live reload remain outside completed validation.
