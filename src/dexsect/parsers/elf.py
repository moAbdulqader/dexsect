import mmap
import re
import struct
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple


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
SHT_NOTE = 7
SHT_DYNSYM = 11

PT_LOAD = 1
PT_DYNAMIC = 2
PT_NOTE = 4
PT_GNU_STACK = 0x6474E551
PT_GNU_RELRO = 0x6474E552
PF_X = 0x1

DT_NULL = 0
DT_NEEDED = 1
DT_HASH = 4
DT_STRTAB = 5
DT_SYMTAB = 6
DT_STRSZ = 10
DT_SYMENT = 11
DT_SONAME = 14
DT_RPATH = 15
DT_BIND_NOW = 24
DT_RUNPATH = 29
DT_FLAGS = 30
DT_FLAGS_1 = 0x6FFFFFFB
DT_GNU_HASH = 0x6FFFFEF5
DF_BIND_NOW = 0x8
DF_1_NOW = 0x1
NT_GNU_BUILD_ID = 3

JNI_UNI_RE = re.compile(r"_0([0-9a-fA-F]{4})")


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

    def _uni_sub(m: re.Match) -> str:
        ch = chr(int(m.group(1), 16))
        return ph if ch == "_" else ch

    body = JNI_UNI_RE.sub(_uni_sub, body)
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


def _extract_build_id(note_bytes: bytes, endian: str) -> Optional[str]:
    pos = 0
    while pos + 12 <= len(note_bytes):
        namesz, descsz, ntype = struct.unpack_from(endian + "III", note_bytes, pos)
        pos += 12
        name_aligned = (namesz + 3) & ~3
        desc_aligned = (descsz + 3) & ~3
        if pos + name_aligned + desc_aligned > len(note_bytes):
            break
        name = note_bytes[pos : pos + namesz].rstrip(b"\x00")
        desc = note_bytes[pos + name_aligned : pos + name_aligned + descsz]
        pos += name_aligned + desc_aligned
        if ntype == NT_GNU_BUILD_ID and name == b"GNU" and desc:
            return desc.hex()
    return None


def _parse_phdrs(
    data: Any, is_64: bool, endian: str, e_phoff: int, e_phentsize: int, e_phnum: int
) -> Tuple[List[Tuple[int, int, int]], List[Dict[str, int]], Dict[str, Any], Optional[str]]:
    loads: List[Tuple[int, int, int]] = []
    dynamics: List[Dict[str, int]] = []
    hardening: Dict[str, Any] = {"nx": None, "relro": False}
    build_id: Optional[str] = None

    ph_fmt = endian + ("IIQQQQQQ" if is_64 else "IIIIIIII")
    ph_sz = struct.calcsize(ph_fmt)
    if e_phoff == 0 or e_phentsize < ph_sz:
        return loads, dynamics, hardening, build_id

    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        if off + ph_sz > len(data):
            break
        fields = struct.unpack(ph_fmt, data[off : off + ph_sz])
        if is_64:
            p_type, p_flags, p_offset, p_vaddr, _p_paddr, p_filesz, _p_memsz, _p_align = fields
        else:
            p_type, p_offset, p_vaddr, _p_paddr, p_filesz, _p_memsz, p_flags, _p_align = fields

        if p_type == PT_LOAD:
            loads.append((p_vaddr, p_filesz, p_offset))
        elif p_type == PT_DYNAMIC:
            dynamics.append({"offset": p_offset, "filesz": p_filesz})
        elif p_type == PT_NOTE and p_offset + p_filesz <= len(data):
            bid = _extract_build_id(data[p_offset : p_offset + p_filesz], endian)
            if bid:
                build_id = bid
        elif p_type == PT_GNU_STACK:
            hardening["nx"] = not bool(p_flags & PF_X)
        elif p_type == PT_GNU_RELRO:
            hardening["relro"] = True
    return loads, dynamics, hardening, build_id


def _vaddr_to_offset(loads: List[Tuple[int, int, int]], vaddr: int) -> Optional[int]:
    for p_vaddr, p_filesz, p_offset in loads:
        if p_vaddr <= vaddr < p_vaddr + p_filesz:
            return p_offset + (vaddr - p_vaddr)
    return None


def _gnu_hash_sym_count(data: Any, offset: int, is_64: bool, endian: str) -> int:
    try:
        if offset + 16 > len(data):
            return 0
        nbuckets, symoffset, bloom_size, _bloom_shift = struct.unpack_from(endian + "IIII", data, offset)
        bloom_bytes = bloom_size * (8 if is_64 else 4)
        buckets_off = offset + 16 + bloom_bytes
        if buckets_off + nbuckets * 4 > len(data):
            return 0
        buckets = struct.unpack_from(endian + f"{nbuckets}I", data, buckets_off)
        max_sym = max(buckets) if buckets else 0
        if max_sym < symoffset:
            return symoffset
        chains_off = buckets_off + nbuckets * 4
        idx = max_sym
        while True:
            cur_off = chains_off + (idx - symoffset) * 4
            if cur_off + 4 > len(data) or idx > 200000:
                break
            val = struct.unpack_from(endian + "I", data, cur_off)[0]
            idx += 1
            if val & 1:
                break
        return idx
    except Exception:
        return 0


def _parse_elf_data(data: Any, info: Dict[str, Any]) -> Dict[str, Any]:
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
            e_type, e_machine, _, _, e_phoff, e_shoff, _, _, e_phentsize, e_phnum, e_shentsize, e_shnum, _ = struct.unpack(
                endian + "HHIQQQIHHHHHH", data[16:64]
            )
        else:
            e_type, e_machine, _, _, e_phoff, e_shoff, _, _, e_phentsize, e_phnum, e_shentsize, e_shnum, _ = struct.unpack(
                endian + "HHIIIIIHHHHHH", data[16:52]
            )
    except struct.error:
        return info

    info["elf_type"] = ELF_TYPES.get(e_type, f"Type({e_type})")
    info["machine"] = ELF_MACHINES.get(e_machine, f"Machine({e_machine})")
    info["pie"] = (e_type == 3)

    loads, dynamics, hard, bid = _parse_phdrs(data, is_64, endian, e_phoff, e_phentsize, e_phnum)
    info["nx"] = hard["nx"]
    info["relro"] = hard["relro"]
    info["build_id"] = bid

    exported: Set[str] = set()
    imported: Set[str] = set()
    canary_objects: Set[str] = set()
    needed: List[str] = []
    rpaths: List[str] = []
    has_bind_now = False

    sym_fmt = endian + ("IBBHQQ" if is_64 else "IIIBBH")
    sym_sz = struct.calcsize(sym_fmt)
    dyn_fmt = endian + ("qQ" if is_64 else "iI")
    dyn_sz = struct.calcsize(dyn_fmt)

    # 1. Try Section Headers when present
    if e_shoff > 0 and e_shnum > 0 and e_shentsize > 0:
        shdr_fmt = endian + ("IIQQQQIIQQ" if is_64 else "IIIIIIIIII")
        shdr_sz = struct.calcsize(shdr_fmt)
        if e_shentsize >= shdr_sz:
            sections = []
            for i in range(e_shnum):
                off = e_shoff + i * e_shentsize
                if off + shdr_sz > len(data):
                    break
                f = struct.unpack(shdr_fmt, data[off : off + shdr_sz])
                sections.append({
                    "sh_type": f[1], "sh_offset": f[4], "sh_size": f[5],
                    "sh_link": f[6], "sh_entsize": f[9],
                })

            if sections:
                info["section_headers_present"] = True
                has_symtab = any(s["sh_type"] == SHT_SYMTAB for s in sections)
                info["stripped"] = not has_symtab

                def _sec(idx: int) -> bytes:
                    if idx < 0 or idx >= len(sections):
                        return b""
                    s = sections[idx]
                    if s["sh_offset"] + s["sh_size"] > len(data):
                        return b""
                    return data[s["sh_offset"] : s["sh_offset"] + s["sh_size"]]

                for sec_idx, sec in enumerate(sections):
                    if sec["sh_type"] in (SHT_DYNSYM, SHT_SYMTAB):
                        strtab = _sec(sec["sh_link"])
                        if not strtab:
                            continue
                        es = sec["sh_entsize"] or sym_sz
                        if es < sym_sz:
                            continue
                        for j in range(min(sec["sh_size"] // es, 200000)):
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
                            if st_type == 1 and name == "__stack_chk_guard":
                                canary_objects.add(name)
                            elif st_type in (0, 2) and st_bind in (1, 2):
                                (imported if st_shndx == 0 else exported).add(name)

                    elif sec["sh_type"] == SHT_DYNAMIC:
                        strtab = _sec(sec["sh_link"])
                        es = sec["sh_entsize"] or dyn_sz
                        if es < dyn_sz:
                            continue
                        for j in range(min(sec["sh_size"] // es, 100000)):
                            cur = sec["sh_offset"] + j * dyn_sz
                            if cur + dyn_sz > len(data):
                                break
                            d_tag, d_val = struct.unpack(dyn_fmt, data[cur : cur + dyn_sz])
                            if d_tag == DT_NULL:
                                break
                            if d_tag == DT_BIND_NOW or (d_tag == DT_FLAGS and (d_val & DF_BIND_NOW)) or (d_tag == DT_FLAGS_1 and (d_val & DF_1_NOW)):
                                has_bind_now = True
                            if not strtab:
                                continue
                            if d_tag == DT_NEEDED:
                                lib = _read_cstr(strtab, d_val)
                                if lib and lib not in needed:
                                    needed.append(lib)
                            elif d_tag == DT_SONAME:
                                info["soname"] = _read_cstr(strtab, d_val)
                            elif d_tag in (DT_RPATH, DT_RUNPATH):
                                rp = _read_cstr(strtab, d_val)
                                if rp and rp not in rpaths:
                                    rpaths.append(rp)
                    elif sec["sh_type"] == SHT_NOTE and not info["build_id"]:
                        nb = _sec(sec_idx)
                        bid2 = _extract_build_id(nb, endian)
                        if bid2:
                            info["build_id"] = bid2

    # 2. PT_DYNAMIC Program Header Fallback (handles stripped and partial-stripped .so)
    if dynamics and loads and (not info["section_headers_present"] or (not needed and not exported) or (info["relro"] and not has_bind_now)):
        for dyn_seg in dynamics:
            d_off = dyn_seg["offset"]
            d_sz = dyn_seg["filesz"]
            if d_off + d_sz > len(data):
                continue
            dyn_vals: Dict[int, int] = {}
            needed_offsets: List[int] = []
            rpath_offsets: List[int] = []

            for j in range(d_sz // dyn_sz):
                cur = d_off + j * dyn_sz
                if cur + dyn_sz > len(data):
                    break
                d_tag, d_val = struct.unpack(dyn_fmt, data[cur : cur + dyn_sz])
                if d_tag == DT_NULL:
                    break
                if d_tag == DT_BIND_NOW or (d_tag == DT_FLAGS and (d_val & DF_BIND_NOW)) or (d_tag == DT_FLAGS_1 and (d_val & DF_1_NOW)):
                    has_bind_now = True
                if d_tag == DT_NEEDED:
                    needed_offsets.append(d_val)
                elif d_tag in (DT_RPATH, DT_RUNPATH):
                    rpath_offsets.append(d_val)
                else:
                    dyn_vals[d_tag] = d_val

            strtab: bytes = b""
            strtab_off = _vaddr_to_offset(loads, dyn_vals[DT_STRTAB]) if DT_STRTAB in dyn_vals else None
            strsz = dyn_vals.get(DT_STRSZ, 0)
            if strtab_off is not None and strsz > 0 and strtab_off + strsz <= len(data):
                strtab = data[strtab_off : strtab_off + strsz]
                for noff in needed_offsets:
                    lib = _read_cstr(strtab, noff)
                    if lib and lib not in needed:
                        needed.append(lib)
                for roff in rpath_offsets:
                    rp = _read_cstr(strtab, roff)
                    if rp and rp not in rpaths:
                        rpaths.append(rp)
                if DT_SONAME in dyn_vals and not info["soname"]:
                    info["soname"] = _read_cstr(strtab, dyn_vals[DT_SONAME])

                symtab_off = _vaddr_to_offset(loads, dyn_vals[DT_SYMTAB]) if DT_SYMTAB in dyn_vals else None
                syment = dyn_vals.get(DT_SYMENT, sym_sz)
                if symtab_off is not None and syment >= sym_sz and strtab:
                    sym_count = 0
                    if DT_HASH in dyn_vals:
                        h_off = _vaddr_to_offset(loads, dyn_vals[DT_HASH])
                        if h_off is not None and h_off + 8 <= len(data):
                            sym_count = struct.unpack_from(endian + "I", data, h_off + 4)[0]
                    if sym_count == 0 and DT_GNU_HASH in dyn_vals:
                        gh_off = _vaddr_to_offset(loads, dyn_vals[DT_GNU_HASH])
                        if gh_off is not None:
                            sym_count = _gnu_hash_sym_count(data, gh_off, is_64, endian)
                    if sym_count == 0 and strtab_off is not None and strtab_off > symtab_off:
                        sym_count = (strtab_off - symtab_off) // syment

                    sym_count = min(sym_count, 100000)
                    for j in range(sym_count):
                        cur = symtab_off + j * syment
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
                        if st_type == 1 and name == "__stack_chk_guard":
                            canary_objects.add(name)
                        elif st_type in (0, 2) and st_bind in (1, 2):
                            (imported if st_shndx == 0 else exported).add(name)

    info["rpath"] = rpaths
    info["needed_libs"] = needed
    info["relro_level"] = ("full" if has_bind_now else "partial") if info["relro"] else "none"
    info["stack_canary"] = bool(canary_objects) or any(
        sym in ("__stack_chk_fail", "__stack_chk_guard") or sym.startswith("__stack_chk_fail@")
        for sym in imported
    )
    info["jni_exports"] = [
        {"symbol": sym, "demangled": demangle_jni_name(sym)}
        for sym in sorted(exported)
        if sym.startswith("Java_") or sym in ("JNI_OnLoad", "JNI_OnUnload")
    ]
    info["exported_functions"] = sorted(exported)
    info["imported_functions"] = sorted(imported)
    return info


def parse_elf(so_path: Path) -> Dict[str, Any]:
    info: Dict[str, Any] = {
        "valid_elf": False,
        "bits": None,
        "endian": None,
        "machine": "Unknown",
        "elf_type": "Unknown",
        "section_headers_present": False,
        "stripped": True,
        "pie": None,
        "nx": None,
        "relro": False,
        "relro_level": "none",
        "stack_canary": False,
        "build_id": None,
        "soname": None,
        "rpath": [],
        "needed_libs": [],
        "jni_exports": [],
        "exported_functions": [],
        "imported_functions": [],
        "size_bytes": 0,
    }
    if so_path.is_symlink():
        return info

    data_mm = None
    f_obj = None
    try:
        sz = so_path.stat().st_size
        info["size_bytes"] = sz
        if sz < 52:
            return info
        f_obj = so_path.open("rb")
        if sz >= 1024:
            data_mm = mmap.mmap(f_obj.fileno(), 0, access=mmap.ACCESS_READ)
            return _parse_elf_data(data_mm, info)
        return _parse_elf_data(f_obj.read(), info)
    except (OSError, ValueError):
        return info
    finally:
        if data_mm is not None:
            try:
                data_mm.close()
            except Exception:
                pass
        if f_obj is not None:
            try:
                f_obj.close()
            except Exception:
                pass
