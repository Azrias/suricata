#!/usr/bin/env python3
"""Experimental x64 MinGW DWARF to line-only PDB bridge. See llvm-pdb.md."""

import argparse
import hashlib
import json
import os
import re
import shutil
import struct
import subprocess
import tempfile
from pathlib import Path
from typing import NamedTuple


class Section(NamedTuple):
    size: int
    rva: int
    raw_size: int
    offset: int


def require(condition, message):
    if not condition:
        raise ValueError(message)


class Image:
    """Read the PE32+ fields needed for unsigned x64 MinGW images."""

    def __init__(self, data):
        require(data[:2] == b"MZ", "Missing DOS header")
        pe = struct.unpack_from("<I", data, 60)[0]
        signature, machine, count = struct.unpack_from("<4sHH", data, pe)
        require(signature == b"PE\0\0" and machine == 0x8664, "Expected x64 PE")
        self.header = pe + 24
        length = struct.unpack_from("<H", data, pe + 20)[0]
        require(length >= 168 and self.u16(data, 0) == 0x20B, "Expected PE32+")
        require(struct.unpack_from("<I", data, self.header + 108)[0] >= 7,
                "Missing data directories")
        self.base = struct.unpack_from("<Q", data, self.header + 24)[0]
        self.debug = self.header + 112 + 6 * 8
        self.sections = {}
        for i in range(count):
            pos = self.header + length + 40 * i
            name = bytes(data[pos:pos + 8]).rstrip(b"\0")
            section = Section(*struct.unpack_from("<IIII", data, pos + 8))
            require(name not in self.sections, "Duplicate section name")
            require(section.offset + section.raw_size <= len(data), "Truncated section")
            self.sections[name] = section
        require(b".text" in self.sections, "Missing .text")
        self.text = self.sections[b".text"]

    def u16(self, data, offset):
        return struct.unpack_from("<H", data, self.header + offset)[0]

    def codeview(self, data):
        rva, size = struct.unpack_from("<II", data, self.debug)
        for section in self.sections.values():
            delta = rva - section.rva
            if 0 <= delta and delta + size <= section.raw_size:
                for i in range(0, size, 28):
                    kind, length, _, ptr = struct.unpack_from(
                        "<IIII", data, section.offset + delta + i + 12)
                    if kind == 2 and data[ptr:ptr + 4] == b"RSDS":
                        return data[ptr:ptr + length]
        raise ValueError("Missing CodeView record")


def mappings(source, image):
    """Estimate procedure ranges from adjacent disassembly labels."""
    cmd = ["llvm-objdump", "-d", "-l", "-C", "--no-show-raw-insn", "-j", ".text", source]
    base = image.base + image.text.rva
    functions = []
    pending = None
    with subprocess.Popen(cmd, stdout=subprocess.PIPE) as proc:
        for line in proc.stdout:
            if line.startswith(b"; "):
                match = re.match(rb"; (.+):([0-9]+)\s*$", line)
                if match:
                    pending = os.path.normpath(match[1].decode()), int(match[2])
            elif line.endswith((b">:\n", b">:\r\n")):
                address, name = line.strip()[:-2].split(b" <", 1)
                name = re.sub(r"::h[0-9a-f]{16}$", "", name.decode())
                functions.append((int(address, 16) - base, name, []))
                pending = None
            elif pending and functions and b":" in line:
                address = int(line.split(b":", 1)[0], 16) - base
                functions[-1][2].append((address, *pending))
                pending = None
    if proc.returncode:
        raise subprocess.CalledProcessError(proc.returncode, cmd)

    files = {}
    records = []
    ends = [item[0] for item in functions[1:]] + [image.text.size]
    for (start, name, lines), end in zip(functions, ends):
        if not (0 <= start < end <= image.text.size and len(name) < 3500):
            continue
        rows = []
        for address, path, number in lines:
            if start <= address < end and 0 < number < 0x1000000:
                rows.append((address, files.setdefault(path, len(files) + 1), number))
        if rows:
            records.append((start, end, name, rows))
    require(records, "No usable source lines. Supply the original unstripped image.")
    return files, records


def assembly(stream, size, files, records, root):
    def emit(line):
        print(line, file=stream)

    # Recreate offsets only. The temporary layout image must never be executed.
    emit(".text\n.globl anchor\nanchor:")
    for path, index in files.items():
        checksum = ""
        file = Path(path)
        if root and file.is_absolute() and file.is_relative_to(root):
            if file.resolve().is_relative_to(root) and file.is_file():
                digest = hashlib.md5(file.read_bytes(), usedforsecurity=False).hexdigest()
                checksum = f' "{digest}" 1'
        emit(f".cv_file {index} " + json.dumps(path, ensure_ascii=False) + checksum)

    pos = 0
    for i, (start, end, _, rows) in enumerate(records):
        emit(f".space {start - pos}\nF{i}:\n.cv_func_id {i}")
        pos = start
        for address, file_id, line in rows:
            if address > pos:
                emit(f".space {address - pos}")
            emit(f".cv_loc {i} {file_id} {line} 0")
            pos = address
        emit(f".space {end - pos}\nE{i}:")
        pos = end

    emit(f'.space {size - pos}\n.section .debug$S,"dr"\n.long 4')
    for i, (start, end, name, _) in enumerate(records):
        # DEBUG_S_SYMBOLS, S_GPROC32 with no type index, then S_END.
        emit(f".long 0xf1, Z{i}-A{i}\nA{i}:\n.short B{i}-A{i}-2,0x1110")
        emit(f".long 0,0,0,{end - start},0,0,0")
        emit(f".secrel32 F{i}\n.secidx F{i}\n.byte 0")
        emit(".asciz " + json.dumps(name, ensure_ascii=False))
        emit(f".p2align 2,0\nB{i}:\n.short 2,6\nZ{i}:")
        emit(f".cv_linetable {i}, F{i}, E{i}")
    emit(".cv_filechecksums\n.cv_stringtable")


def convert(source, dest, root, work):
    def run(*cmd):
        subprocess.run(cmd, check=True, cwd=work)

    original = source.read_bytes()
    image = Image(original)
    require(not any(original[image.header + 144:image.header + 152]), "Signed image")
    require(not any(original[image.debug:image.debug + 8]), "Existing debug directory")
    require(next(iter(image.sections)) == b".text" and image.text.rva == 4096,
            "Expected .text as section one at RVA 0x1000")
    require(b".pdbref" not in image.sections, "Existing .pdbref")
    pdb = source.with_suffix(".pdb").name
    outputs = [dest / source.name, dest / pdb]
    require(not any(p.exists() for p in outputs), "Output already exists")

    files, records = mappings(source, image)
    print(f"{source.name}: {len(records)} procedures, {len(files)} source paths")
    with (work / "bridge.s").open("w", encoding="utf-8") as stream:
        assembly(stream, image.text.size, files, records, root)
    run("clang", "--target=x86_64-pc-windows-msvc", "-c", "bridge.s", "-o", "bridge.obj")
    run("lld-link", "/debug:full", "/nodefaultlib", "/entry:anchor", "/subsystem:console",
        "/out:layout.exe", "/pdb:" + pdb, "/pdbaltpath:" + pdb, "bridge.obj")
    layout = (work / "layout.exe").read_bytes()
    linked = Image(layout)
    require(linked.text.rva == image.text.rva and linked.text.size >= image.text.size,
            "Unexpected LLD code layout")
    rsds = linked.codeview(layout)
    require(rsds[24:] == pdb.encode() + b"\0", "Unexpected PDB reference")

    # Reserve one IMAGE_DEBUG_DIRECTORY followed by the exact record from LLD.
    (work / "ref.bin").write_bytes(bytes(28) + rsds)
    run("llvm-objcopy", "--strip-all", "--add-section=.pdbref=ref.bin",
        "--set-section-flags=.pdbref=alloc,load,readonly,data", source, "result.bin")
    data = bytearray((work / "result.bin").read_bytes())
    result = Image(data)
    ref = result.sections[b".pdbref"]
    struct.pack_into("<II", data, result.debug, ref.rva, 28)
    struct.pack_into("<IIHHIIII", data, ref.offset, 0, 0, 0, 0, 2, len(rsds),
                     ref.rva + 28, ref.offset + 28)
    struct.pack_into("<I", data, result.header + 64, 0)  # Clear stale PE checksum.
    require(result.codeview(data) == rsds, "PDB record mismatch")
    require(not any(k.startswith((b".debug", b"/")) for k in result.sections),
            "Unexpected debug or long section name")
    for name, old in image.sections.items():
        if name.startswith((b"/", b".debug")):
            continue
        new = result.sections[name]
        require(old[:3] == new[:3], f"Changed layout for {name!r}")
        # LLVM fills code alignment padding with INT3. Preserve MinGW's padding too.
        if name == b".text" and old.raw_size > old.size:
            data[new.offset + new.size:new.offset + new.raw_size] = original[
                old.offset + old.size:old.offset + old.raw_size]
        require(original[old.offset:old.offset + old.raw_size] ==
                data[new.offset:new.offset + new.raw_size], f"Changed section {name!r}")

    dest.mkdir(parents=True, exist_ok=True)
    with outputs[1].open("xb") as target, (work / pdb).open("rb") as symbols:
        shutil.copyfileobj(symbols, target)
    with outputs[0].open("xb") as target:
        target.write(data)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image", type=Path)
    parser.add_argument("output_dir", type=Path)
    parser.add_argument("--source-root", type=Path, help="Record checksums under this tree")
    args = parser.parse_args()
    source = args.image.resolve()
    if source.suffix.lower() not in (".exe", ".dll"):
        parser.error("Expected an EXE or DLL")
    try:
        with tempfile.TemporaryDirectory() as work:
            convert(source, args.output_dir.resolve(),
                    args.source_root.resolve() if args.source_root else None, Path(work))
    except (OSError, ValueError, KeyError, struct.error, subprocess.CalledProcessError) as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    main()
