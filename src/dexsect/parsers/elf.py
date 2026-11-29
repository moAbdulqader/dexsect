import struct
from pathlib import Path
from typing import Any, Dict, List, Set


ELF_MAGIC = b"\x7fELF"
ELF_MACHINES = {
    3: "x86 (32-bit)",
    40: "ARM (armeabi-v7a)",
    62: "x86_64 (64-bit)",
    183: "AArch64 (arm64-v8a)",
    243: "RISC-V",
}
ELF_TYPES = {
    1: "ET_REL (Relocatable)",
    2: "ET_EXEC (Executable)",
    3: "ET_DYN (Shared Object)",
}

SHT_SYMTAB = 2
SHT_DYNAMIC = 6
SHT_DYNSYM = 11
DT_NEEDED = 1
DT_SONAME = 14


def demangle_jni_name(sym: str) -> str:
    if sym in ("JNI_OnLoad", "JNI_OnUnload"):
        return sym
    if not sym.startswith("Java_"):
        return sym
    body = sym[5:]
    overload = ""
    if "__" in body:
        body, overload = body.split("__", 1)

    ph = "\x00"
    body = body.replace("_1", ph).replace("_2", ";").replace("_3", "[")
    parts = [p.replace(ph, "_") for p in body.split("_")]
    if len(parts) >= 2:
        return f"{'.'.join(parts[:-1])}.{parts[-1]}({overload})"
    return sym


def _read_cstr(buf: bytes, offset: int) -> str:
    if offset < 0 or offset >= len(buf):
        return ""
    end = buf.find(b"\x00", offset)
    if end == -1:
        end = len(buf)
    return buf[offset:end].decode("utf-8", errors="replace")


def parse_elf(so_path: Path) -> Dict[str, Any]:
    info: Dict[str, Any] = {
        "valid_elf": False,
        "bits": None,
        "endian": None,
        "machine": "Unknown",
        "elf_type": "Unknown",
        "section_headers_present": False,
        "soname": None,
        "needed_libs": [],
        "jni_exports": [],
        "exported_functions": [],
        "imported_functions": [],
        "size_bytes": 0,
    }
    try:
        info["size_bytes"] = so_path.stat().st_size
        data = so_path.read_bytes()
    except OSError:
        return info

    if len(data) < 52 or data[:4] != ELF_MAGIC:
        return info

    ei_class, ei_data = data[4], data[5]
    if ei_class not in (1, 2) or ei_data not in (1, 2):
        return info

    is_64 = ei_class == 2
    endian = "<" if ei_data == 1 else ">"
    info["valid_elf"] = True
    info["bits"] = 64 if is_64 else 32
    info["endian"] = "little" if ei_data == 1 else "big"

    try:
        if is_64:
            if len(data) < 64:
                return info
            e_type, e_machine, _, _, _, e_shoff, _, _, _, _, e_shentsize, e_shnum, _ = struct.unpack(
                endian + "HHIQQQIHHHHHH", data[16:64]
            )
        else:
            e_type, e_machine, _, _, _, e_shoff, _, _, _, _, e_shentsize, e_shnum, _ = struct.unpack(
                endian + "HHIIIIIHHHHHH", data[16:52]
            )
    except struct.error:
        return info

    info["elf_type"] = ELF_TYPES.get(e_type, f"Type({e_type})")
    info["machine"] = ELF_MACHINES.get(e_machine, f"Machine({e_machine})")
    if e_shoff == 0 or e_shnum == 0 or e_shentsize == 0:
        return info

    shdr_fmt = endian + ("IIQQQQIIQQ" if is_64 else "IIIIIIIIII")
    shdr_sz = struct.calcsize(shdr_fmt)
    if e_shentsize < shdr_sz:
        return info

    sections = []
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        if off + shdr_sz > len(data):
            break
        f = struct.unpack(shdr_fmt, data[off : off + shdr_sz])
        sections.append({
            "sh_type": f[1],
            "sh_offset": f[4],
            "sh_size": f[5],
            "sh_link": f[6],
            "sh_entsize": f[9],
        })

    if not sections:
        return info

    info["section_headers_present"] = True
    exported: Set[str] = set()
    imported: Set[str] = set()
    needed: List[str] = []

    def _sec(idx: int) -> bytes:
        if idx < 0 or idx >= len(sections):
            return b""
        s = sections[idx]
        if s["sh_offset"] + s["sh_size"] > len(data):
            return b""
        return data[s["sh_offset"] : s["sh_offset"] + s["sh_size"]]

    sym_fmt = endian + ("IBBHQQ" if is_64 else "IIIBBH")
    sym_sz = struct.calcsize(sym_fmt)

    for sec in sections:
        if sec["sh_type"] in (SHT_DYNSYM, SHT_SYMTAB):
            strtab = _sec(sec["sh_link"])
            if not strtab:
                continue
            es = sec["sh_entsize"] or sym_sz
            if es < sym_sz:
                continue
            for j in range(sec["sh_size"] // es):
                cur = sec["sh_offset"] + j * es
                if cur + sym_sz > len(data):
                    break
                if is_64:
                    st_name, st_info, _, st_shndx, _, _ = struct.unpack(sym_fmt, data[cur : cur + sym_sz])
                else:
                    st_name, _, _, st_info, _, st_shndx = struct.unpack(sym_fmt, data[cur : cur + sym_sz])
                name = _read_cstr(strtab, st_name)
                if not name:
                    continue
                st_bind, st_type = st_info >> 4, st_info & 0xF
                if st_type in (0, 2) and st_bind in (1, 2):
                    if st_shndx == 0:
                        imported.add(name)
                    else:
                        exported.add(name)

        elif sec["sh_type"] == SHT_DYNAMIC:
            strtab = _sec(sec["sh_link"])
            if not strtab:
                continue
            dyn_fmt = endian + ("qQ" if is_64 else "iI")
            dyn_sz = struct.calcsize(dyn_fmt)
            es = sec["sh_entsize"] or dyn_sz
            for j in range(sec["sh_size"] // es):
                cur = sec["sh_offset"] + j * es
                if cur + dyn_sz > len(data):
                    break
                d_tag, d_val = struct.unpack(dyn_fmt, data[cur : cur + dyn_sz])
                if d_tag == 0:
                    break
                if d_tag == DT_NEEDED:
                    lib = _read_cstr(strtab, d_val)
                    if lib and lib not in needed:
                        needed.append(lib)
                elif d_tag == DT_SONAME:
                    info["soname"] = _read_cstr(strtab, d_val)

    info["needed_libs"] = needed
    info["jni_exports"] = [
        {"symbol": sym, "demangled": demangle_jni_name(sym)}
        for sym in sorted(exported)
        if sym.startswith("Java_") or sym in ("JNI_OnLoad", "JNI_OnUnload")
    ]
    info["exported_functions"] = sorted(exported)
    info["imported_functions"] = sorted(imported)
    return info
