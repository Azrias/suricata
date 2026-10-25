#!/usr/bin/env bash
# Run from MSYS2: bash scripts/build-windows.sh [--vectorscan] [parallel jobs]
set -euo pipefail
export PATH="/ucrt64/bin:/usr/bin:$PATH"
cd "$(dirname "${BASH_SOURCE[0]}")/.."
mkdir -p .build-tmp rust/gen windows-install/bin
export TMPDIR="$(cygpath -m "$PWD/.build-tmp")"
export TEMP="$TMPDIR" TMP="$TMPDIR"
trap 'echo "Build failed; see *-windows.log in the repository root." >&2' ERR

hs_options=(--disable-hyperscan)
dependency_prefix="$PWD/.build-tmp/vectorscan-install"
if [[ "${1:-}" == --vectorscan ]]; then
    shift
    [[ -f "$dependency_prefix/lib/pkgconfig/libhs.pc" ]] || {
        echo 'Run scripts/build-vectorscan-windows.sh first.' >&2; exit 1;
    }
    export PKG_CONFIG_PATH="$dependency_prefix/lib/pkgconfig${PKG_CONFIG_PATH:+:$PKG_CONFIG_PATH}"
    export PATH="$dependency_prefix/bin:$PATH"
    hs_options=(--enable-hyperscan)
fi

./autogen.sh > autogen-windows.log 2>&1
./configure --prefix="$PWD/windows-install" --disable-gccmarch-native \
    --enable-unittests --disable-lz4 "${hs_options[@]}" > configure-windows.log 2>&1
make -j"${1:-8}" > build-windows.log 2>&1
python scripts/compile-commands-windows.py

# Package the real executable (src/suricata.exe is a libtool launcher).
cp src/.libs/suricata.exe windows-install/bin/
declare -A seen=()
pending=(windows-install/bin/suricata.exe)
while ((${#pending[@]})); do
    binary="${pending[0]}"
    pending=("${pending[@]:1}")
    imports=$(objdump -p "$binary")
    while read -r dll; do
        [[ -n "$dll" && -z "${seen[$dll]:-}" ]] || continue
        seen[$dll]=1
        for directory in "$dependency_prefix/bin" /ucrt64/bin; do
            if [[ -f "$directory/$dll" ]]; then
                cp "$directory/$dll" windows-install/bin/
                pending+=("windows-install/bin/$dll")
                break
            fi
        done
    done < <(awk '/DLL Name:/ {gsub(/\r/, ""); print $3}' <<< "$imports")
done
if [[ "${hs_options[0]}" == --enable-hyperscan ]]; then
    mkdir -p windows-install/share/licenses/vectorscan
    cp "$dependency_prefix/share/licenses/vectorscan/"* windows-install/share/licenses/vectorscan/
    cp "$dependency_prefix/build-metadata.txt" windows-install/share/licenses/vectorscan/
    windows-install/bin/suricata.exe --build-info > .build-tmp/vectorscan-suricata-build-info.log
    grep -q 'Hyperscan support:.*yes' .build-tmp/vectorscan-suricata-build-info.log
fi
# The MinGW libtool launcher loses child exit codes; expose the real binary.
cp windows-install/bin/suricata.exe src/suricata.exe
echo "Built windows-install/bin/suricata.exe (unit tests enabled)."
