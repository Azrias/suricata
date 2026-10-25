#!/usr/bin/env bash
# Experimental pinned UCRT64 dependency; no system-wide library installation.
set -euo pipefail
export PATH="/ucrt64/bin:/usr/bin:$PATH"
cd "$(dirname "${BASH_SOURCE[0]}")/.."
revision=c039c145649bd1f21d62b09974de506a5e5816c6
source_dir="$PWD/.build-tmp/vectorscan-src"
build_dir="$PWD/.build-tmp/vectorscan-build"
prefix="$PWD/.build-tmp/vectorscan-install"
mkdir -p .build-tmp
export TMPDIR="$(cygpath -m "$PWD/.build-tmp")"
export TEMP="$TMPDIR" TMP="$TMPDIR"
trap 'echo "Vectorscan failed; see .build-tmp/vectorscan-*.log." >&2' ERR
for tool in cmake ninja ragel gcc g++; do
    command -v "$tool" >/dev/null || { echo "Missing UCRT64 dependency: $tool" >&2; exit 1; }
done
if [[ ! -d "$source_dir/.git" ]]; then
    git clone --no-checkout https://github.com/VectorCamp/vectorscan.git "$source_dir"
fi
[[ -z "$(git -C "$source_dir" status --porcelain)" ]] || {
    echo "Vectorscan source has local changes; refusing to overwrite them." >&2; exit 1;
}
git -C "$source_dir" checkout --detach "$revision"
cmake -S "$source_dir" -B "$build_dir" -G Ninja \
    -DCMAKE_BUILD_TYPE=Release -DCMAKE_POLICY_VERSION_MINIMUM=3.5 \
    -DCMAKE_INSTALL_PREFIX="$(cygpath -m "$prefix")" \
    -DBUILD_SHARED_LIBS=ON -DBUILD_STATIC_LIBS=ON -DBUILD_UNIT=ON \
    -DFAT_RUNTIME=OFF -DUSE_CPU_NATIVE=OFF -DBUILD_AVX2=OFF \
    -DBUILD_AVX512=OFF -DBUILD_AVX512VBMI=OFF \
    > .build-tmp/vectorscan-configure.log 2>&1
cmake --build "$build_dir" --parallel "${1:-8}" > .build-tmp/vectorscan-build.log 2>&1
cmake --install "$build_dir" > .build-tmp/vectorscan-install.log 2>&1
# This revision's .def files name hs/hs_runtime, but CMake emits libhs*.dll.
# Match the import-library names without modifying the pinned upstream source.
cp "$prefix/bin/libhs.dll" "$prefix/bin/hs.dll"
cp "$prefix/bin/libhs_runtime.dll" "$prefix/bin/hs_runtime.dll"
mkdir -p "$prefix/share/licenses/vectorscan"
cp "$source_dir/LICENSE" "$source_dir/COPYING" "$prefix/share/licenses/vectorscan/"
{
    echo "Revision: $revision"
    echo 'Release; fixed SSE4.2; no native tuning, AVX2/AVX512 or fat runtime.'
    gcc --version | head -n 1
    cmake --version | head -n 1
    pacman -Q mingw-w64-ucrt-x86_64-boost mingw-w64-ucrt-x86_64-ragel
} > "$prefix/build-metadata.txt"
echo "Built experimental Vectorscan in $prefix; run its tests before deployment."
