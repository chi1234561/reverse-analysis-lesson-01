"""Read-only ELF64 inspection for reverse-analysis lesson 01. Python 3.9+."""
import argparse
import hashlib
import json
import struct
import sys
from pathlib import Path

SAMPLE_NAME = "lesson01-arm64.elf"
EXPECTED_SHA256 = "e2e6397953f449001cec6c02a01ca8c452602a1b67a61a2faa8caaf8ac96dd5f"


def inspect(path):
    # Read the file as data; never load or execute its code.
    data = path.read_bytes()
    if len(data) < 64 or data[:4] != b"\x7fELF":
        raise ValueError("Input is not an ELF file with a complete header")
    if data[4] != 2:
        raise ValueError("This lesson inspector supports ELF64 only")
    if data[5] not in (1, 2):
        raise ValueError("Invalid ELF byte-order identifier")
    endian = "<" if data[5] == 1 else ">"

    def block(offset, size):
        if offset < 0 or size < 0 or offset > len(data) or size > len(data) - offset:
            raise ValueError("An ELF structure exceeds the file bounds")
        return data[offset:offset + size]

    def unpack(fmt, offset):
        full = endian + fmt
        return struct.unpack(full, block(offset, struct.calcsize(full)))

    def cstring(blob, offset):
        if not 0 <= offset < len(blob):
            return ""
        end = blob.find(b"\0", offset)
        return blob[offset:end if end >= 0 else len(blob)].decode("utf-8", "replace")

    header = unpack("HHIQQQIHHHHHH", 16)
    etype, machine, version, entry, phoff, shoff, flags, ehsize, phsize, phnum, shsize, shnum, shstr = header
    if version != 1 or ehsize < 64:
        raise ValueError("Unsupported or truncated ELF header")

    def section(index):
        if shsize < 64:
            raise ValueError("ELF64 section header is too short")
        values = unpack("IIQQQQIIQQ", shoff + index * shsize)
        names = ("name_index", "type", "flags", "address", "offset", "size", "link", "info", "alignment", "entry_size")
        return dict(zip(names, values))

    # Support ELF extended section/program counts when present.
    first = section(0) if shoff else None
    if first is not None:
        if shnum == 0:
            shnum = first["size"]
        if shstr == 0xffff:
            shstr = first["link"]
        if phnum == 0xffff:
            phnum = first["info"]
    if max(phnum, shnum) > 65536:
        raise ValueError("Header count exceeds the inspector limit")
    if shnum and not shoff:
        raise ValueError("Missing section table")
    if phnum and (not phoff or phsize < 56):
        raise ValueError("Missing or truncated program table")

    sections = [section(i) for i in range(shnum)]
    if sections and not 0 <= shstr < len(sections):
        raise ValueError("Invalid section-name string-table index")
    strings = block(sections[shstr]["offset"], sections[shstr]["size"]) if sections else b""
    for item in sections:
        item["name"] = cstring(strings, item["name_index"])
        # SHT_NOBITS describes memory only; it need not occupy bytes in the file.
        if item["type"] != 8:
            block(item["offset"], item["size"])

    segments = []
    interpreter = None
    for i in range(phnum):
        values = unpack("IIQQQQQQ", phoff + i * phsize)
        item = dict(zip(("type", "flags", "offset", "virtual_address", "physical_address", "file_size", "memory_size", "alignment"), values))
        payload = block(item["offset"], item["file_size"])
        if item["type"] == 3:
            interpreter = payload.rstrip(b"\0").decode("utf-8", "replace")
        segments.append(item)

    dependencies = []
    pie_flag = False
    for item in sections:
        if item["type"] != 6:  # SHT_DYNAMIC
            continue
        if not 0 <= item["link"] < len(sections):
            raise ValueError("Invalid dynamic string-table index")
        linked = sections[item["link"]]
        dynstrings = block(linked["offset"], linked["size"])
        step = item["entry_size"] or 16
        if step < 16 or item["size"] % step:
            raise ValueError("Invalid dynamic-entry size")
        for offset in range(item["offset"], item["offset"] + item["size"], step):
            tag, value = unpack("qQ", offset)
            if tag == 0:
                break
            if tag == 1:  # DT_NEEDED
                dependencies.append(cstring(dynstrings, value))
            if tag == 0x6ffffffb:  # DT_FLAGS_1 / DF_1_PIE
                pie_flag = bool(value & 0x08000000)

    return {
        "filename": path.name,
        "size_bytes": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        "format": "ELF64",
        "magic_hex": data[:4].hex(),
        "byte_order": "little" if endian == "<" else "big",
        "machine_id": machine,
        "architecture": {183: "AArch64", 62: "x86-64"}.get(machine, "other"),
        "elf_type_id": etype,
        "elf_type": {1: "ET_REL", 2: "ET_EXEC", 3: "ET_DYN", 4: "ET_CORE"}.get(etype, "other"),
        "entry_address": hex(entry),
        "program_header_count": phnum,
        "section_header_count": shnum,
        "interpreter": interpreter,
        "dt_needed": dependencies,
        "df_1_pie": pie_flag,
        "sections": sections,
        "segments": segments,
        "sample_executed": False,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("file", nargs="?", type=Path, default=Path(__file__).parent / SAMPLE_NAME)
    parser.add_argument("--verify", action="store_true", help="Check the lesson sample SHA-256")
    parser.add_argument("--output", type=Path, help="Save the inspection result as UTF-8 JSON")
    args = parser.parse_args()
    try:
        if args.output and args.output.resolve() == args.file.resolve():
            raise ValueError("The output path must not overwrite the input sample")
        result = inspect(args.file)
        if args.verify:
            result["sha256_matches_lesson_sample"] = result["sha256"] == EXPECTED_SHA256
            if not result["sha256_matches_lesson_sample"]:
                raise ValueError("SHA-256 does not match the original lesson sample")
        output = json.dumps(result, ensure_ascii=True, indent=2) + "\n"
        if args.output:
            args.output.write_text(output, encoding="utf-8")
        print(output, end="")
    except (OSError, ValueError, struct.error) as error:
        print("ERROR: " + str(error), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
