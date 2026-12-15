# Experimental LLVM PDBs for x64 MinGW Suricata

Use [llvm-pdb.py](llvm-pdb.py) to try Windows source breakpoints and call stacks
on a **trusted, unsigned, unstripped** GCC build with DWARF. This is a research
tool outside the build and packaging process. Keep the original DWARF image.
The PDB omits local variables, type definitions, parameters and inline call
chains. It can expose source paths and internal names.

## Run on Windows

Use Python 3.9+ and put the x64 LLVM bin directory on PATH. The test used
Python 3.13 and LLVM 19.1.5 from Visual Studio 2022. Check that clang,
lld-link, llvm-objdump, llvm-objcopy and llvm-pdbutil resolve to that toolchain.
Build C with `-O2 -gdwarf-5` and retain Rust debug information.

Run these PowerShell commands from the source checkout. Adjust the input paths
to the intact images. Use an empty destination for each layout.

```powershell
$tool = "scripts/llvm-pdb.py"
python $tool build/src/suricata.exe symbols/single --source-root .
llvm-pdbutil dump -summary symbols/single/suricata.pdb

# For a separately linked host and engine, convert each module once.
python $tool build-dll/suricata.exe symbols/engine --source-root .
python $tool build-dll/libsuricata.dll symbols/engine --source-root .
```

The optional source root limits file checksums to local sources under that
directory. Use the same source revision and paths as the build. Each invocation
produces a stripped copy with the original filename and a matching PDB beside
it. Existing outputs, signed images and existing PE debug directories are
rejected. Keep runtime dependencies available on PATH.

## What to verify

1. Check `llvm-readobj --sections --coff-debug-directory` on each output.
   Expect a CodeView RSDS record naming its PDB and no DWARF sections.
2. Run the original and the converted copies with separate log directories.
   For a unit-test build, run `suricata.exe -u`. Validate the configuration
   with `-T`, then replay the same offline DNS capture using
   `-c dns.yaml -S dns.rules -r dns.pcap --runmode single -l logs`.
   Compare decoded EVE events after removing run-specific flow IDs.
3. In Visual Studio, launch the converted EXE under the native debugger with
   those replay arguments. Check the Modules window for the local PDB paths.
   Break in `src/source-pcap-file-helper.c` and `rust/src/dns/dns.rs`. Check
   the source location and stack at both stops.
4. In CDB, start with `-sins -lines -y <output-directory>` and the same EXE
   and arguments. Run the following at the initial break. For the DLL layout
   substitute `libsuricata` for the module before each exclamation mark.

```text
.reload /f
bp /1 suricata!PcapFileCallbackLoop
bp /1 suricata!suricata::dns::dns::parse_request
g
k 12
g
k 12
g
```

On Suricata revision `e16087fab`, GCC 11.5.0 and Rust 1.89.0, both layouts
passed 2,619 tests each and matched the original normalized DNS events.
Visual Studio and CDB stopped in C and Rust. Visual Studio resolved the
packet callback at line 115 and the optimized DNS parser at line 945.
The single EXE's PDB was 14,180,352 bytes.

## How it works and where it can fail

The script parses llvm-objdump disassembly labels and source annotations.
It estimates procedure ends from adjacent labels. It emits CodeView procedure
records and line tables in assembly with the same offsets in a placeholder
code section. Clang assembles it and LLD writes the PDB. The temporary layout
image is never executed or distributed. llvm-objcopy strips a copy of the
original and reserves a section for LLD's PDB reference. The script checks
the reference and compares retained section addresses, sizes and raw bytes.

The first section must be `.text` at RVA 0x1000. Only that section is mapped.
The PDB describes a synthetic link, so its remaining section metadata does
not describe the real image. Aliases, optimized code, unusual paths and
changes to LLVM text output can produce missing or misleading lines or
function boundaries. Breakpoint checks cover the tested paths only.
Use a full DWARF reader and the actual image layout before relying on this
approach for general symbol conversion.
