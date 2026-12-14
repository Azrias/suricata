# Debugging MinGW64 Suricata with separate symbols on Windows

## Result

**Use DWARF 4 or 5 for C, retain Rust debug information, then convert the intact executable with the pinned upstream x64 cv2pdb build.** Distribute the rewritten EXE and archive the corresponding PDB privately with the source revision. This passed C and Rust source debugging in both Visual Studio and CDB for both profiles. The tables below record the original DWARF 4 comparison. A tested v0.54 backport follows for builds tied to that release. Repeat the breakpoint checks after toolchain upgrades. Optimized variables and type information remain less reliable than stack and line information.

The published cv2pdb64 0.54 binary produced a runnable EXE but an empty PDB in each case. Both conversions warned about missing equivalent type entries. GNU split DWARF worked well with GDB. Keep that pair separately if detailed GNU debugging is useful.

### Sizes and debugger results

All sizes are bytes. Each cell lists EXE / separate symbol file. A dash means no sidecar.

| Method | Debug | Optimized | Observed debugging |
|---|---:|---:|---|
| Original DWARF | 127,397,705 / - | 143,135,111 / - | Input for conversion and GNU stripping |
| GNU strip --strip-debug | 47,067,257 / - | 18,323,773 / - | Retained COFF symbols, no separate lines |
| GNU strip --strip-all | 37,843,968 / - | 14,487,552 / - | No COFF symbols or separate lines |
| GNU split DWARF | 37,844,499 / 89,554,761 | 14,488,083 / 128,648,583 | GDB hit C and Rust in both |
| cv2pdb64 0.54 | 37,844,556 / 11,264 | 14,488,140 / 11,264 | Neither Windows debugger hit either source breakpoint |
| **Pinned upstream x64 cv2pdb** | **37,844,992 / 92,729,344** | **14,488,576 / 98,619,392** | **Both Windows debuggers hit C and Rust** |
| Mixed CodeView, GNU ld PDB, stripped | 37,844,480 / 21,170,176 | 14,488,064 / 17,611,776 | Release C function breakpoint only. No Rust source hit |
| Same mixed build before strip | 105,771,393 / 21,170,176 | 113,514,600 / 17,611,776 | Functional baseline for native strip |
| DWARF relink with GNU ld PDB | 127,398,217 / 9,093,120 | 143,135,623 / 5,011,456 | Functional control only. Still contains DWARF |

The winning EXEs are just 1,024 bytes above the fully stripped control in each profile. SHA-256 of the PE .text virtual bytes matched the corresponding unstripped baseline for every post-processing method. The native builds have their own baseline. This checks code preservation alongside the functional tests.

### What the debuggers proved

The converted folders contained only suricata.exe and suricata.pdb, with zero COFF symbols and no embedded DWARF. The PE RSDS and PDB GUIDs matched, age 1 in both cases. Debug used E5819C2E-2456-4319-9305-E74A3DF975C7 and release used 3A03F7AF-F5BE-41DB-B814-69CB7017BC34. A copy of the debug EXE paired with the release PDB completed the same replay in Visual Studio without hitting either breakpoint.

| Debugger | Debug observations | Optimized observations |
|---|---|---|
| VS 2022 native engine | source-pcap-file-helper.c:115 and dns.rs:943. Packet header caplen 72, DNSState tx_id 0 | C lines 105 and 115. Rust request for 943 stopped at 945 |
| CDB | C line 115 and Rust line 944. Line 943 mapped to two addresses | C line 115 and Rust line 945 using addresses resolved from matching PDB line records |
| GDB with separate .debug | C 115 and Rust 943 | C 115 and Rust 945. Some arguments optimized out |

The converted Rust stack included suricata::dns::dns::parse_request, AppLayerParserParse and AppLayerHandleUdp. Visual Studio traced it back through FlowWorker to PcapFileCallbackLoop. Debug stream_slice was unavailable in Visual Studio and some optimized locals looked unreliable. These tests establish usable source breakpoints and mixed stacks on the exercised path. They do not establish full Rust expression evaluation or complete variable fidelity.

### DWARF 4 vs. 5 and GCC optimization

For this toolchain, prefer `-O2 -gdwarf-5` for release builds. GCC 15.2 in this MSYS2 installation also emitted DWARF 5 with plain `-g`. To repeat the comparison, change `dbg` and `opt` in the DWARF build below, recompile the C objects in fresh directories and keep the Rust archive identical within each profile. The linked binaries still include other DWARF versions from Rust and runtime objects.

| GCC settings | Original EXE (bytes) | Converted EXE | GNU .debug | PDB from 2cba0e1 |
|---|---:|---:|---:|---:|
| -O0 -gdwarf-4 | 127,397,705 | 37,844,992 | 89,554,761 | 92,729,344 |
| -O0 -gdwarf-5 | 127,321,517 | 37,844,992 | 89,478,573 | 92,753,920 |
| -O2 -gdwarf-4 | 143,135,111 | 14,488,576 | 128,648,583 | 98,619,392 |
| -O2 -gdwarf-5 | 140,014,571 | 14,488,576 | 125,528,043 | 98,652,160 |
| -O3 -gdwarf-5 | 142,072,487 | 14,951,936 | 127,122,599 | 101,314,560 |

Switching from DWARF 4 to 5 at -O2 saved 3,120,540 bytes in the separate GNU symbols. The PDB grew by 32,768 bytes. Both formats supported C and Rust breakpoints in their respective debuggers at all tested optimization levels.

With one warm-up per build and six timed runs each, median end-to-end replay took 651.6 ms at -O2 and 652.9 ms at -O3. Runs alternated in blocks of -O2, -O3, -O3, -O2 using the converted EXEs, single-threaded replay, one DNS rule and EVE logging disabled. The synthetic PCAP held 100,000 DNS query/reply pairs across 4,096 client ports. The timing ranges overlapped. This short workload includes process startup and shutdown and cannot establish general throughput.

### GCC 11.5 compatibility

GCC 11.5.0 is the oldest compiler verified here for DWARF 5 conversion. Earlier versions remain untested. This check used the original Suricata sources, the existing MSYS2 configuration, headers and libraries, and the same Rust 1.89.0 debug and release archives as the GCC 15.2 runs. Only the C objects and final links were rebuilt. GCC 11.5 rejected `-gcodeview`.

Use the [WinLibs x64 POSIX SEH MSVCRT build](https://github.com/brechtsanders/winlibs_mingw/releases/tag/11.5.0posix-12.0.0-msvcrt-r1) in a separate directory. Keep MSYS2 first on PATH for GNU symbol tools. In each fresh configured tree with the corresponding Rust archive, select the compiler explicitly and use the MSYS2 startup objects at link time.

```bash
cc11=C:/Temp/leafpdb/gcc11/mingw64/bin/gcc.exe
opt=-O2  # use -O0 in the debug tree
make -C src CC="$cc11" CFLAGS="$opt -gdwarf-5 -DOS_WIN32 -std=c11" \
    LDFLAGS="-BC:/msys64/mingw64/lib/" V=1
```

The test replayed the final link command with `-BC:/msys64/mingw64/lib/`. For both manual DLL and host links below, use `"$cc11" -BC:/msys64/mingw64/lib/ -LC:/msys64/mingw64/lib` in place of `gcc`. Mixing WinLibs startup objects with MSYS2 runtime libraries caused recursion between `atexit` and `_onexit` before main and an unresolved `DllEntryPoint` in the DLL link. The prefix is specific to this mixed installation.

| GCC 11.5 layout | Profiles | GDB with separate symbols | Visual Studio and CDB with PDBs |
|---|---|---|---|
| Single EXE | -O0, -O2 | C and Rust | C and Rust |
| Host EXE and standalone engine DLL | -O0, -O2 | C and Rust | C and Rust |

Each layout and profile passed build-info, configuration validation, offline DNS replay and 2,619 unit tests for the original, GNU split and pinned cv2pdb outputs (12 runs). Normalized EVE output matched the GCC 15.2 baseline. All six converted images carried matching PDB references without embedded DWARF. CDB function breakpoints on `PcapFileCallbackLoop` and `suricata::dns::dns::parse_request` resolved to C and Rust source lines even where optimized line breakpoints were ambiguous. The full GCC 11.5 debugger matrix excludes `-O3`.

## Reproduce the builds

Tested Suricata `e16087fab426e1edbc1a3ea8a75ce7e0ee76a4e4` (9.0.0-dev) in MSYS2 **MINGW64**, GCC 15.2.0, GNU binutils 2.45, GNU Rust 1.89.0 and GDB 16.3. The Windows debuggers were Visual Studio 2022 Community and Windows SDK x64 CDB 10.0.26100.6901. Tests use libpcap offline, with no live capture driver. Both profiles include the unit tests, so binary sizes apply to these builds.

Use fresh source directories for each combination. The first automatic configure detected `x86_64-pc-mingw64` and compilation failed in `alert-syslog.c`. Specifying GCC's triplet selected the Windows configuration and added `-DOS_WIN32`. Put `/mingw64/bin` before any rustup shims. This checkout already enables Rust release debug information in `rust/Cargo.toml.in`.

```bash
# In each fresh copy of the source tree, from a MINGW64 shell
export PATH="/mingw64/bin:$PATH:$HOME/.cargo/bin"
export CARGO_INCREMENTAL=0
./autogen.sh
profile=debug        # or release
format=dwarf         # or codeview
opts=()
if [[ $profile == debug ]]; then opt=-O0; opts+=(--enable-debug); else opt=-O2; fi
ldflags=
if [[ $format == dwarf ]]; then
    dbg=-gdwarf-4
else
    dbg=-gcodeview
    ldflags=-Wl,--pdb=suricata.pdb
fi
CFLAGS="$opt $dbg" ./configure --build=x86_64-w64-mingw32 \
    --enable-unittests --disable-gccmarch-native --disable-shared \
    --disable-dependency-tracking "${opts[@]}"
make -C rust -j6
# For CodeView, see compiler workaround below before running this line.
make -C src -j7 LDFLAGS="$ldflags"
```

The experiment reused the same Rust static library and generated headers within each profile. The native PDB build changes the C compiler's debug format and the linker options. Rust still targets Windows GNU. Rebuilding Rust in each copy places its source paths in that copy.

## Produce separate artifacts

The first converter is [upstream v0.54](https://github.com/rainers/cv2pdb/releases/tag/v0.54), ZIP SHA-256 `b2fc075b0b57fbf6d989bf380d91ba443bec0110b6a3e5a8d4b95a078903e02c`. The second is the x64 build of [revision 2cba0e1](https://github.com/rainers/cv2pdb/tree/2cba0e1bd4236b4b2b8bf02591e2167ea8537b69). Build it from its source root in a VS developer prompt with `msbuild src\cv2pdb.vcxproj /p:Configuration=Release /p:Platform=x64`. The output is `bin\Release_x64\cv2pdb.exe`. Both use Visual Studio's PDB writer. The embedded basename allows the EXE and PDB to move together.

The v0.54 archive also contains a file named `cv2pdb.exe`. Use the explicit paths below to keep the two builds separate. Extract the release into `tools/cv` and the pinned source under `tools/head`. The commands assume the original build directories are `debug` and `release`, with the mixed CodeView builds in `debugcv` and `releasecv`, all under the same root. Run in MINGW64 after building the variants.

```bash
root=/c/Temp/leafpdb
revision=2cba0e1bd4236b4b2b8bf02591e2167ea8537b69
stock="$root/tools/cv/cv2pdb64.exe"
pinned="$root/tools/head/cv2pdb-$revision/bin/Release_x64/cv2pdb.exe"
for profile in debug release; do
    original="$root/$profile/src/suricata.exe"
    native="$root/${profile}cv/src"
    out="$root/out/$profile"
    mkdir -p "$out"/{stripdebug,stripall,split,stock,converted,native}
    strip --strip-debug -o "$out/stripdebug/suricata.exe" "$original"
    strip --strip-all -o "$out/stripall/suricata.exe" "$original"
    objcopy --only-keep-debug "$original" "$out/split/suricata.debug"
    strip --strip-all -o "$out/split/suricata.exe" "$original"
    (cd "$out/split" && objcopy --add-gnu-debuglink=suricata.debug suricata.exe)
    (cd "$out/stock" && "$stock" -C -psuricata.pdb "$original" suricata.exe suricata.pdb)
    (cd "$out/converted" && "$pinned" -C -psuricata.pdb "$original" suricata.exe suricata.pdb)
    cp "$native/suricata.pdb" "$out/native/"
    strip --strip-all -o "$out/native/suricata.exe" "$native/suricata.exe"
done
```

The converter consumes the DWARF information, so run it on the original. Keep its rewritten EXE paired with its own PDB. A PE section named `.debug` may hold the CodeView reference. Check for actual DWARF sections such as `.debug_info` and `.debug_line` separately. Inspect `objdump -p suricata.exe` for RSDS, `objdump -h suricata.exe` for sections, and `llvm-pdbutil dump -summary -modules suricata.pdb` for PDB contents. A successful exit and matching GUID alone are insufficient. On a GCC C smoke test, v0.54 emitted an 11,264-byte PDB with zero modules. The pinned revision produced 225,280 bytes and CDB stopped at the requested line.

## Why the v0.54 release produced an empty PDB

A MinGW64 program containing only `int main(void) { return 0; }`, compiled with `gcc -g` and the normal runtime, reproduced the failure. Both the published x64 converter and a fresh build of v0.54 exited successfully with an 11,264-byte PDB and zero modules. Windows logged a stack overflow (0xc00000fd) in `mspdbcore.dll` inside `mspdbsrv.exe`. The converter ignores the return value of `pdb->Commit()`. Verify the PDB contents even when conversion exits successfully.

Bisection found the boundary between `a182d4f` and `366798c`. Applying [c6dfaa3](https://github.com/rainers/cv2pdb/commit/c6dfaa3b42d518a28cfb7793dc29c721717b2017) alone to v0.54 fixed the small reproducer. The old code only recognized some direct back references. The fix emits forward references to named aggregates so the writer can merge recursive types without following a cycle through their fields.

The repeated `could not find equivalent entry for typePtr` warnings had a separate cause. The original lookup logged a warning for each rejected candidate, even if another candidate matched. There were 17,776 warnings in the debug conversion and 108,076 in release. The minimal failure produced none. The backport stops at a match, checks missing scope names and emits forward references for declaration-only types. It retains warnings for genuinely unresolved lookups.

### Rebuild the patched v0.54 converter

From a fresh directory outside any Git checkout, clone the full upstream history with `git clone https://github.com/rainers/cv2pdb.git cv2pdb-history`. Run the following Python 3 snippet in the same directory from a Visual Studio 2022 developer prompt. It builds a separate x64 binary and leaves the clone and published release intact.

~~~python
from pathlib import Path
import io
import subprocess as sp
import zipfile

git = ["git", "-C", "cv2pdb-history"]
dest = Path("cv2pdb-0.54-patched")
dest.mkdir()
archive = sp.check_output(git + ["archive", "--format=zip", "9b971ca1eff569cb997bd0b09ff7b711ba62c829"])
with zipfile.ZipFile(io.BytesIO(archive)) as source:
    source.extractall(dest)
for commit in [
    "7cc80b0a7ede328f1f291215d4115cf8c05b755b",  # type lookup
    "fe53832254ade0bf8c72a661eb3263b3ebe24983",  # PE debug section alignment
    "c6dfaa3b42d518a28cfb7793dc29c721717b2017",  # recursive types
    "39e5bc9740b42dc7c94a8f65cab63e0b187c612f",  # opaque types
    "56a24552dae38c137fd7a4a53c5af945eedd0885",  # 4096-byte PDB pages
]:
    patch = sp.check_output(git + ["diff", "-U1", commit + "^", commit, "--", "src"])
    sp.run(["git", "apply", "-"], cwd=dest, input=patch, check=True)
sp.run(["msbuild", "src/cv2pdb.vcxproj", "/p:Configuration=Release", "/p:Platform=x64"],
       cwd=dest, check=True)
~~~

Use `cv2pdb-0.54-patched\bin\Release_x64\cv2pdb.exe` in place of the stock converter, writing into a fresh output directory. The PE alignment fix keeps the rewritten debug section aligned. The page-size fix lets LLVM read the larger debug PDBs. With only the three type fixes, LLVM reported ?Too many directory blocks? on the debug profile.

For a quick regression check, compile the one-line program above as `mini.exe`, then run the following in a developer prompt with LLVM available.

~~~bat
cv2pdb-0.54-patched\bin\Release_x64\cv2pdb.exe -C -pmini-fixed.pdb mini.exe mini-fixed.exe mini-fixed.pdb
llvm-pdbutil dump -summary -modules -l mini-fixed.pdb
~~~

Require a module and line records for the C source. The backport fixes the observed conversions. It does not add the upstream revision's other improvements to optimized local variables. The third-party converter's own MSVC build still emits compiler warnings, primarily narrowing conversions.

### Backport verification

The final five changes produced matching GUIDs and ages, 4096-byte pages, a nonempty module list and zero converter warnings on all six inputs. These were the original debug and release DWARF 4 binaries, the original -O3 DWARF 5 binary and the three rebuilt profiles below. All six converted programs passed configuration validation, offline replay and 2,619 unit tests each.

| Rebuilt profile | PDB bytes | Visual Studio and CDB during DNS replay |
|---|---:|---|
| Debug, DWARF 4 | 74,272,768 | C and Rust breakpoints hit |
| -O2, DWARF 5 | 41,807,872 | C and Rust breakpoints hit |
| -O3, DWARF 5 | 42,545,152 | C and Rust breakpoints hit |

The five GCC -O3 warnings were independent of the converter. Two concerned the space for the exception-policy suffix in app-layer counter names. Three came from deliberately truncating the prefix in ShortenString. The fixes reserve suffix space, terminate the normalized protocol name and copy the intended string segments explicitly. Both changed files compiled with -Werror=format-truncation in all three rebuilt profiles. The Rust libraries were unchanged.

## Windows DLLs and cross-module debugging

**Produce one symbol file per loaded image.** For the DLL tests, the converter was the x64 build of `2cba0e1`. The two static archives contributed their C and Rust debug records to `libsuricata.dll`. The import library `libsuricata.dll.a` was only used at link time. The EXE has its own `suricata.pdb`, and the engine has `libsuricata.pdb`. Convert before signing. Signing, live capture and Windows service startup were outside this test.

The stock shared target in `src/Makefile.am` builds a Unix .so. These experiments used explicit MinGW links with the real Suricata main.o and the existing unit-test-enabled C and Rust archives. They do not add a Windows DLL build target or define a stable public ABI.

### Two ways to link the engine

The Windows service code in `src/win32-service.c` calls main. In the first configuration the host exports main and the DLL imports it from suricata.exe. This worked for debug, -O2 and -O3 with the matching host. Loading the DLL without that host failed for the original, split DWARF and PDB versions. In the second configuration the DLL links a private copy of main.o to satisfy that reference. A separate Python process loaded each -O2 DLL with ctypes and resolved SuricataPreInit without a sibling EXE. The full engine tests still used the real Suricata host.

To reproduce the second configuration in MINGW64, run the following from the build root after the static build. Use a fresh output directory for each profile. Set `profile=debug` for the debug Rust archive.

~~~bash
profile=release
mkdir -p engine/base engine/pdb engine/split
cd engine/base || exit 1
cat > engine.def <<'EOF'
LIBRARY libsuricata.dll
EXPORTS
GlobalsDestroy
SCEnableDefaultSignalHandlers
SCFinalizeRunMode
SCLoadYamlConfig
SCParseCommandLine
SCStartInternalRunMode
SuricataInit
SuricataMainLoop
SuricataPostInit
SuricataPreInit
SuricataShutdown
WindowsInitService
EOF
gcc -shared -o libsuricata.dll engine.def -Wl,--out-implib,libsuricata.dll.a \
    ../../src/main.o -Wl,--start-group ../../src/libsuricata_c.a \
    "../../rust/target/$profile/libsuricata_rust.a" -Wl,--end-group \
    -lws2_32 -liphlpapi -lwbemuuid -lOle32 -lOleAut32 -lUuid -luserenv \
    -lshell32 -ladvapi32 -lgcc_eh -lbcrypt -lntdll -ljansson -lpthread -lyaml -lpcre2-8 -lz -lpcap
gcc ../../src/main.o libsuricata.dll.a -o suricata.exe

# Use the absolute pinned converter path set in the artifact section.
for image in suricata.exe libsuricata.dll; do
    pdb="${image%.*}.pdb"
    (cd ../pdb && "$pinned" -C "-p$pdb" "../base/$image" "$image" "$pdb")
    (cd ../split && objcopy --only-keep-debug "../base/$image" "$image.debug" &&
        strip --strip-all -o "$image" "../base/$image" &&
        objcopy "--add-gnu-debuglink=$image.debug" "$image")
done
~~~

To reproduce the first configuration, create `host.def` with `LIBRARY suricata.exe`, `EXPORTS` and `main` on separate lines. Run `dlltool -d host.def -l host.a`. Omit main.o from the shared link and add host.a after the archive group. On the EXE link add a separate export file containing only `EXPORTS` and `main` on separate lines. Using the LIBRARY directive on the EXE link marks it as a DLL and causes Windows error 193.

### Verification

The 15 pairs comprised five configurations with three variants each (embedded DWARF, split DWARF, converted PDB). The configurations were the three host-dependent profiles, standalone -O2, and the host-dependent -O2 build with rebuilt Jansson and PCRE2. Debug used DWARF 4, optimized builds used DWARF 5. All 15 passed --build-info, -T, offline DNS replay and 2,619 unit tests each. The four normalized EVE events matched the original EXE baseline. For each image the .text hash and the complete LLVM import and export listings matched before and after each transformation. Each PDB matched the PE GUID and age and had module records. The engine exported 166 symbols including those exported directly by linked code.

| Tested -O2 image | Converted bytes | PDB bytes |
|---|---:|---:|
| suricata.exe | 18,432 | 126,976 |
| libsuricata.dll | 14,484,992 | 98,652,160 |
| libjansson-4.dll (separate dependency test) | 147,968 | 618,496 |
| libpcre2-8-0.dll (separate dependency test) | 704,512 | 2,650,112 |

Visual Studio and CDB used only the converted images and PDBs. GDB used the separate .debug files. All three showed main in the EXE calling SuricataPreInit in the DLL, then hit PcapFileCallbackLoop and the Rust DNS parse_request on the packet worker. In optimized builds the initialization line could resolve to the inlined SCInstanceInit. As a negative control, omitting libsuricata.pdb while keeping suricata.pdb left CDB with only export symbols for the DLL. It still stopped at SuricataPreInit but showed no source line for that frame.

For CDB use the offline arguments in the verification section with the DLL pair and set module-qualified breakpoints before continuing.

~~~text
.reload /f suricata.exe
.reload /f libsuricata.dll
lm m *suricata*
bp /1 suricata!main
bp /1 libsuricata!SuricataPreInit
bp /1 libsuricata!PcapFileCallbackLoop
bp /1 libsuricata!suricata::dns::dns::parse_request
~~~

Run `g` and `k 12` for each stop, then `g` to finish. In GDB use `start` before setting DLL breakpoints so the library is loaded.

### Dependency symbols

The installed MSYS2 Jansson, PCRE2, libpcap, libyaml and winpthreads DLLs all returned ?no debug entries found?. For the two dependency tests, Jansson 2.14.1 and PCRE2 10.46 (with its pinned SLJIT submodule) were rebuilt locally with CMake, GCC -O2 -gdwarf-5 and shared libraries enabled. PCRE2 had JIT and Unicode enabled. Each rebuilt image was staged under its expected import name beside a copy of the test host. The PDBs apply only to those rebuilt images. No installed DLL was replaced.

All three debuggers stopped in pcre2_compile_8 and json_object. The default DNS replay did not call json_object. Enabling stats, setting its interval to 1 and adding stats to the EVE types produced a fifth event and showed the call from libsuricata's JsonStatsLogger into Jansson. Local test scripts, DLLs and debugger transcripts are under `C:\Temp\leafpdb\dllstudy`.

## Why the native link needed a workaround

GCC 15.2 crashed compiling several Suricata C files with -gcodeview, including alert-debuglog.c. Applying -g1 everywhere yielded assembler errors elsewhere. The completed builds retried individual failed compilations. Use the following Bash wrapper as mixedgcc.sh outside the source tree, with the path adjusted in the make command.

~~~bash
#!/usr/bin/bash
args=()
for arg in "$@"; do
    case "$arg" in -ggdb|-gcodeview) ;; *) args+=("$arg");; esac
done
gcc "${args[@]}" -gcodeview && exit 0
gcc "${args[@]}" -gcodeview -g1 && exit 0
exec gcc "${args[@]}" -gdwarf-4
~~~

~~~bash
make -C src -j7 -k CC="bash ../../mixedgcc.sh" LDFLAGS="-Wl,--pdb=suricata.pdb"
~~~

Full CodeView / reduced CodeView / DWARF object counts were 524 / 33 / 3 for debug and 523 / 23 / 14 for release. Release also reported ten unresolved .debug$S references in tm-threads.o and app-layer-smtp.o. LLVM reported DBI file info substream alignment errors for both native PDBs. Both Windows debuggers hit PcapFileCallbackLoop at line 105 by function name in release only. Neither hit the Rust line.

### DWARF relink control

Relinking the original DWARF objects with GNU ld's `--pdb` generated a PDB and kept the large DWARF image. These MINGW64 commands reproduce the control without overwriting the original builds.

```bash
root=/c/Temp/leafpdb
for profile in debug release; do
    (
        set -e
        dest="$root/${profile}ld"
        mkdir -p "$dest/src"
        cp "$root/$profile/suricata.yaml" "$dest/"
        cd "$root/$profile/src"
        gcc "-Wl,--pdb=../../${profile}ld/src/suricata.pdb" -o "$dest/src/suricata.exe" main.o \
            "-Wl,--start-group,libsuricata_c.a,../rust/target/$profile/libsuricata_rust.a,--end-group" \
            -lws2_32 -liphlpapi -lwbemuuid -lOle32 -lOleAut32 -lUuid -luserenv \
            -lshell32 -ladvapi32 -lgcc_eh -lbcrypt -lntdll -lpcap -ljansson \
            -lpthread -lyaml -lpcre2-8 -lz -LC:/msys64/mingw64/lib -lpcap
    )
done
```

## Offline verification

All 18 EXEs passed --build-info, configuration validation, offline replay and the complete built-in suite (2 harness checks and 2,619 tests, zero failures per EXE). Each derivative matched its baseline's build information. The restricted sandbox stalled during Windows CryptoAPI initialization. Final tests ran outside the sandbox. WinDivert, Npcap and NFQueue were disabled. No live traffic was used.

From a fresh output directory per EXE in PowerShell, set $exe to its full path and run the following. The local fixture generator is C:\Temp\leafpdb\test\fixture.py. Run it from its directory with python3.13 -B fixture.py. For use elsewhere, update the three absolute config paths.

~~~powershell
$env:Path = "C:\msys64\mingw64\bin;" + $env:Path
$fixtureDir = 'C:\Temp\leafpdb\test'
& $exe --build-info
& $exe -T -c $fixtureDir\dns.yaml -S $fixtureDir\dns.rules -l .
& $exe -c $fixtureDir\dns.yaml -S $fixtureDir\dns.rules -l . -r $fixtureDir\dns.pcap --runmode single
& $exe -u -l .
~~~

The synthetic capture contains an example.test DNS A query and reply (192.0.2.10), 72 and 88 bytes. Every run logged alert SID 1000001, DNS request, DNS reply and one flow. Removing only each event's top-level flow_id and serializing the ordered list with Python json.dumps(events, sort_keys=True, indent=2).encode() gave SHA-256 98f53e7fa7db8793a3685837319586a52e61db3c6b7275b5b5815dbeb431e948 for all 18.

### Replay in the debuggers

Use the same offline arguments above. For Visual Studio use a C++ project with Windows Local Debugger, Native Only, command set to the absolute converted EXE, and the original source tree available. Set breakpoints in src/source-pcap-file-helper.c at 115 and rust/src/dns/dns.rs at 943. The local automation uses the VS 17 DTE debugger. From C:\Temp\leafpdb\vs run the following with a fresh tag for each run.

~~~powershell
powershell.exe -NoProfile -STA -File .\suricata.ps1 debug converted -Tag repeat-debug
powershell.exe -NoProfile -STA -File .\suricata.ps1 release converted -Tag repeat-release
~~~

For CDB, start a fresh run for each location. Use the same PowerShell session with `$fixtureDir` set above and point `$exe` at the converted binary.

~~~powershell
$cdb = 'C:\Program Files (x86)\Windows Kits\10\Debuggers\x64\cdb.exe'
& $cdb -sins -y (Split-Path $exe) -lines -G $exe -c $fixtureDir\dns.yaml -S $fixtureDir\dns.rules -l . -r $fixtureDir\dns.pcap --runmode single
~~~

At the initial break, run the following commands. For debug Rust use `` `suricata!dns.rs:944` `` instead of the C expression.

~~~text
.reload /f suricata.exe
lmv m suricata
bp /1 `suricata!source-pcap-file-helper.c:115`
g
k 12
ln @rip
g
~~~

For optimized code CDB returned multiple addresses for each source expression. Use one of its reported matches in the same session. Here the C breakpoint was suricata!PcapFileCallbackLoop+0xd. Rust line 943 matched parse_request+0xb6 and +0xb9. The first resolved to module RVA 0x4fcf26, so bp /1 suricata+0x4fcf26 stopped at line 945. Re-resolve on every rebuild.

For GDB, keep `suricata.debug` beside the split EXE. In MINGW64, select `debug` or `release` and launch the offline replay.

~~~bash
root=/c/Temp/leafpdb
profile=debug
cd "$root/test" || exit 1
mkdir -p "gdb/$profile"
gdb -nx --args "$root/out/$profile/split/suricata.exe" -c dns.yaml -r dns.pcap -S dns.rules --runmode single -l "gdb/$profile"
~~~

Enter these commands at the GDB prompt.

~~~text
break source-pcap-file-helper.c:115
break dns.rs:943
run
bt 8
continue
bt 8
disable
continue
~~~

### Evidence and fixture

Temporary builds and logs live under C:\Temp\leafpdb. See out for pairs, vs/matrix.csv for Visual Studio hits, the top-level debugger transcripts, and test/<variant>/summary.json for functional evidence. From test, python3.13 -B verify.py rechecks hashes and test outcomes. These files are local scratch data and can disappear if the temporary directory is cleaned.

For a self-contained replay, save this Python snippet in a fresh test directory and replace the config paths if needed. It recreates the exact fixture.

~~~python
from pathlib import Path
from base64 import b64decode
Path('dns.pcap').write_bytes(b64decode('1MOyoQIABAAAAAAAAAAAAP//AAABAAAAAPFTZQAAAABIAAAASAAAAAIAAAAANQIAAAAAAQgARQAAOgABAABAEfZ7wAACAcAAAjXPCQA1ACZhcRI0AQAAAQAAAAAAAAdleGFtcGxlBHRlc3QAAAEAAQDxU2UQJwAAWAAAAFgAAAACAAAAAAECAAAAADUIAEUAAEoAAgAAQBH2asAAAjXAAAIBADXPCQA2XnYSNIGAAAEAAQAAAAAHZXhhbXBsZQR0ZXN0AAABAAHADAABAAEAAAA8AATAAAIK'))
Path('dns.rules').write_text('alert dns any any -> any any (msg:"Offline DNS"; dns.query; content:"example.test"; sid:1000001; rev:1;)\n')
Path('dns.yaml').write_text('''%YAML 1.1
---
classification-file: C:/Temp/leafpdb/debug/etc/classification.config
reference-config-file: C:/Temp/leafpdb/debug/etc/reference.config
threshold-file: C:/Temp/leafpdb/debug/threshold.config
stats:
  enabled: no
outputs:
  - eve-log:
      enabled: yes
      filetype: regular
      filename: eve.json
      types:
        - alert
        - dns:
            version: 3
        - flow
app-layer:
  protocols:
    dns:
      udp:
        enabled: yes
        detection-ports:
          dp: 53
''')
~~~
