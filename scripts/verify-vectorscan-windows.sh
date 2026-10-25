#!/usr/bin/env bash
# Run after building Vectorscan and Suricata with --vectorscan.
set -euo pipefail
export PATH="/ucrt64/bin:/usr/bin:$PATH"
cd "$(dirname "${BASH_SOURCE[0]}")/.."
build_dir="$PWD/.build-tmp/vectorscan-build"
prefix="$PWD/.build-tmp/vectorscan-install"
export PATH="$prefix/bin:$PATH"
case "${1:-}" in
    ''|--library-only|--engine-only) ;;
    *) echo "Usage: $0 [--library-only|--engine-only]" >&2; exit 2 ;;
esac
if [[ "${1:-}" != --engine-only ]]; then
    for suite in unit-hyperscan unit-internal; do
        [[ -x "$build_dir/bin/$suite.exe" ]] || {
            echo "Missing $suite; run scripts/build-vectorscan-windows.sh first." >&2; exit 1;
        }
        "$build_dir/bin/$suite.exe" --gtest_output="xml:$(cygpath -m "$PWD/.build-tmp/vectorscan-$suite.xml")" \
            > ".build-tmp/vectorscan-$suite.log" 2>&1
        tail -n 8 ".build-tmp/vectorscan-$suite.log"
    done
    export PKG_CONFIG_PATH="$prefix/lib/pkgconfig${PKG_CONFIG_PATH:+:$PKG_CONFIG_PATH}"
    g++ -std=c++17 scripts/tests/vectorscan-regressions.cpp $(pkg-config --cflags --libs libhs) \
        -o .build-tmp/vectorscan-regressions.exe
    .build-tmp/vectorscan-regressions.exe \
        .build-tmp/vectorscan-src/unit/hyperscan/datafiles/lh3lh3-reb-howto.txt \
        > .build-tmp/vectorscan-regressions.log 2>&1
    cat .build-tmp/vectorscan-regressions.log
fi
[[ "${1:-}" != --library-only ]] || exit 0
exe="$PWD/windows-install/bin/suricata.exe"
"$exe" --build-info > .build-tmp/vectorscan-build-info-tests.log
grep -q 'Hyperscan support:.*yes' .build-tmp/vectorscan-build-info-tests.log
# The upstream matcher initialization invokes hs_valid_platform as well.
"$exe" -u -U 'HS' -l "$(cygpath -m "$PWD/.build-tmp")" \
    > .build-tmp/vectorscan-hs-tests.log 2>&1
tail -n 8 .build-tmp/vectorscan-hs-tests.log
grep -Eq 'PASSED: +[1-9][0-9]*' .build-tmp/vectorscan-hs-tests.log
echo 'Run scripts/verify-windows.sh for the complete engine/integration suite.'
echo 'Upstream #417 cases are compiled out; the independent probe above tests their expressions.'
