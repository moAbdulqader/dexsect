import re
import struct
from pathlib import Path
from typing import Dict, List, Tuple
from xml.sax.saxutils import escape


RES_XML_TYPE = 0x0003
RES_STRING_POOL_TYPE = 0x0001
RES_XML_RESOURCE_MAP_TYPE = 0x0180
RES_XML_START_NAMESPACE_TYPE = 0x0100
RES_XML_END_NAMESPACE_TYPE = 0x0101
RES_XML_START_ELEMENT_TYPE = 0x0102
RES_XML_END_ELEMENT_TYPE = 0x0103
RES_XML_CDATA_TYPE = 0x0104

UTF8_FLAG = 1 << 8
ANDROID_NS_URI = "http://schemas.android.com/apk/res/android"
MAX_XML_DEPTH = 64

# Verified AOSP android.R.attr resource IDs for AAPT2 empty-string attributes
ANDROID_ATTR_IDS: Dict[int, str] = {
    0x01010000: "theme",
    0x01010001: "label",
    0x01010002: "icon",
    0x01010003: "name",
    0x01010004: "manageSpaceActivity",
    0x01010005: "allowClearUserData",
    0x01010006: "permission",
    0x01010007: "readPermission",
    0x01010008: "writePermission",
    0x01010009: "protectionLevel",
    0x0101000A: "permissionGroup",
    0x0101000B: "sharedUserId",
    0x0101000C: "hasCode",
    0x0101000D: "persistent",
    0x0101000E: "enabled",
    0x0101000F: "debuggable",
    0x01010010: "exported",
    0x01010011: "process",
    0x01010012: "taskAffinity",
    0x01010013: "multiprocess",
    0x01010017: "excludeFromRecents",
    0x01010018: "authorities",
    0x01010019: "syncable",
    0x0101001A: "initOrder",
    0x0101001B: "grantUriPermissions",
    0x0101001C: "priority",
    0x0101001D: "launchMode",
    0x0101001E: "screenOrientation",
    0x0101001F: "configChanges",
    0x01010020: "description",
    0x01010021: "targetPackage",
    0x01010024: "value",
    0x01010025: "resource",
    0x01010026: "mimeType",
    0x01010027: "scheme",
    0x01010028: "host",
    0x01010029: "port",
    0x0101002A: "path",
    0x0101002B: "pathPrefix",
    0x0101002C: "pathPattern",
    0x0101002F: "targetClass",
    0x01010202: "targetActivity",
    0x0101020C: "minSdkVersion",
    0x0101021B: "versionCode",
    0x0101021C: "versionName",
    0x0101022B: "windowSoftInputMode",
    0x01010261: "sharedUserLabel",
    0x01010270: "targetSdkVersion",
    0x01010271: "maxSdkVersion",
    0x01010272: "testOnly",
    0x01010280: "allowBackup",
    0x01010281: "glEsVersion",
    0x0101028E: "required",
    0x010102B7: "installLocation",
    0x010102D3: "hardwareAccelerated",
    0x0101035A: "largeHeap",
    0x010103A7: "parentActivityName",
    0x010103A9: "isolatedProcess",
    0x010103AF: "supportsRtl",
    0x010104EB: "fullBackupContent",
    0x010104EC: "usesCleartextTraffic",
    0x010104EE: "autoVerify",
    0x01010527: "networkSecurityConfig",
    0x0101052C: "roundIcon",
    0x01010572: "compileSdkVersion",
    0x01010573: "compileSdkVersionCodename",
    0x0101057A: "appComponentFactory",
    0x01010597: "useAppZygote",
    0x01010599: "foregroundServiceType",
    0x0101059E: "useEmbeddedDex",
    0x0101063E: "dataExtractionRules",
    0x01010644: "usesPermissionFlags",
}

DIM_UNITS = ("px", "dp", "sp", "pt", "in", "mm")
FRAC_UNITS = ("%", "%p")
RADIX_MULTS = (1.0, 1.0 / (1 << 7), 1.0 / (1 << 15), 1.0 / (1 << 23))
XML_CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\ud800-\udfff\ufffe\uffff]")
XML_NAME_SAFE_RE = re.compile(r"[^a-zA-Z0-9_.-]")


def is_binary_axml(data: bytes) -> bool:
    return len(data) >= 8 and struct.unpack_from("<H", data, 0)[0] == RES_XML_TYPE


def _clean_xml_text(txt: str) -> str:
    return XML_CTRL_RE.sub("", txt)


def _clean_xml_name(name: str, fallback: str) -> str:
    cleaned = XML_NAME_SAFE_RE.sub("_", name).strip()
    if not cleaned or cleaned[0].isdigit() or cleaned[0] in (".", "-"):
        return fallback
    return cleaned


def _read_len8(buf: bytes, off: int, end: int) -> Tuple[int, int]:
    if off >= end:
        return 0, end
    val = buf[off]
    if val & 0x80:
        if off + 1 >= end:
            return 0, end
        return ((val & 0x7F) << 8) | buf[off + 1], off + 2
    return val, off + 1


def _read_len16(buf: bytes, off: int, end: int) -> Tuple[int, int]:
    if off + 2 > end:
        return 0, end
    val = struct.unpack_from("<H", buf, off)[0]
    if val & 0x8000:
        if off + 4 > end:
            return 0, end
        hi = val & 0x7FFF
        lo = struct.unpack_from("<H", buf, off + 2)[0]
        return (hi << 16) | lo, off + 4
    return val, off + 2


def _parse_string_pool(data: bytes, chunk_off: int, chunk_end: int) -> List[str]:
    if chunk_off + 28 > chunk_end:
        return []
    _ctype, _hsize, _csize = struct.unpack_from("<HHI", data, chunk_off)
    str_count, _sty_count, flags, strings_start, _styles_start = struct.unpack_from("<IIIII", data, chunk_off + 8)
    if strings_start < 28 or chunk_off + strings_start > chunk_end:
        return []
    is_utf8 = bool(flags & UTF8_FLAG)
    offsets_base = chunk_off + 28
    pool_base = chunk_off + strings_start
    max_strs = min(str_count, max(0, (pool_base - offsets_base) // 4))

    strings: List[str] = []
    for i in range(max_strs):
        if offsets_base + i * 4 + 4 > chunk_end:
            break
        rel = struct.unpack_from("<I", data, offsets_base + i * 4)[0]
        pos = pool_base + rel
        if pos < pool_base or pos >= chunk_end:
            strings.append("")
            continue
        try:
            if is_utf8:
                _, pos = _read_len8(data, pos, chunk_end)
                byte_len, pos = _read_len8(data, pos, chunk_end)
                slice_end = min(chunk_end, pos + byte_len)
                strings.append(data[pos:slice_end].decode("utf-8", errors="replace"))
            else:
                char_len, pos = _read_len16(data, pos, chunk_end)
                slice_end = min(chunk_end, pos + char_len * 2)
                strings.append(data[pos:slice_end].decode("utf-16-le", errors="replace"))
        except Exception:
            strings.append("")
    return strings


def _decode_complex(raw_data: int, is_fraction: bool) -> str:
    signed = struct.unpack("<i", struct.pack("<I", raw_data))[0]
    mantissa = signed >> 8
    radix = (raw_data >> 4) & 0x3
    val = mantissa * RADIX_MULTS[radix]
    if is_fraction:
        val *= 100.0
        unit = FRAC_UNITS[raw_data & 0xF] if (raw_data & 0xF) < len(FRAC_UNITS) else "%"
    else:
        unit = DIM_UNITS[raw_data & 0xF] if (raw_data & 0xF) < len(DIM_UNITS) else "px"
    return f"{val:g}{unit}"


def _format_attr_value(val_type: int, raw_data: int, raw_str_idx: int, strings: List[str]) -> str:
    if 0 <= raw_str_idx < len(strings) and (val_type == 0x03 or strings[raw_str_idx] != ""):
        return _clean_xml_text(strings[raw_str_idx])
    if val_type == 0x03:
        return _clean_xml_text(strings[raw_data]) if 0 <= raw_data < len(strings) else ""
    if val_type == 0x01:
        return f"@0x{raw_data:08x}"
    if val_type == 0x02:
        return f"?0x{raw_data:08x}"
    if val_type == 0x04:
        return f"{struct.unpack('<f', struct.pack('<I', raw_data))[0]:g}"
    if val_type == 0x05:
        return _decode_complex(raw_data, is_fraction=False)
    if val_type == 0x06:
        return _decode_complex(raw_data, is_fraction=True)
    if val_type == 0x10:
        return str(struct.unpack("<i", struct.pack("<I", raw_data))[0])
    if val_type == 0x11:
        return f"0x{raw_data:x}"
    if val_type == 0x12:
        return "true" if raw_data != 0 else "false"
    if 0x1C <= val_type <= 0x1F:
        return f"#{raw_data:08x}"
    return f"0x{raw_data:x}"


def decode_axml_bytes(data: bytes) -> str:
    if data.startswith(b"\xef\xbb\xbf"):
        data = data[3:]
    stripped = data.lstrip()
    if stripped.startswith(b"<"):
        return _clean_xml_text(data.decode("utf-8", errors="replace"))

    if not is_binary_axml(data):
        raise ValueError("Input is neither plain XML nor valid Android Binary XML (AXML).")

    _ctype, hdr_size, total_size = struct.unpack_from("<HHI", data, 0)
    limit = min(len(data), total_size)
    if hdr_size < 8 or hdr_size > limit:
        raise ValueError("Invalid AXML root header size.")
    pos = hdr_size

    strings: List[str] = []
    res_map: List[int] = []
    ns_uri_stack: Dict[str, List[str]] = {}
    pending_ns: List[Tuple[str, str]] = []
    out_lines: List[str] = ['<?xml version="1.0" encoding="utf-8"?>']
    depth = 0
    emitted_root = False
    has_android_xmlns = False

    def _s(idx: int) -> str:
        return _clean_xml_text(strings[idx]) if 0 <= idx < len(strings) else ""

    def _ns_pref(uri: str) -> str:
        lst = ns_uri_stack.get(uri)
        return lst[-1] if lst else ""

    def _resolve_attr_name(name_idx: int, ns_idx: int, idx_pos: int) -> str:
        raw_name = _s(name_idx).strip()
        ns_uri = _s(ns_idx)
        pref = _ns_pref(ns_uri)
        if not raw_name and 0 <= name_idx < len(res_map):
            rid = res_map[name_idx]
            raw_name = ANDROID_ATTR_IDS.get(rid, f"attr_0x{rid:08x}")
            if not pref and (rid >> 24) == 0x01:
                pref = "android"
        raw_name = _clean_xml_name(raw_name, f"attr_{idx_pos}")
        return f"{pref}:{raw_name}" if pref else raw_name

    while pos + 8 <= limit:
        ctype, chdr, csize = struct.unpack_from("<HHI", data, pos)
        chunk_end = pos + csize
        if csize < 8 or chunk_end > limit:
            break

        if ctype == RES_STRING_POOL_TYPE:
            if csize >= 28:
                strings = _parse_string_pool(data, pos, chunk_end)
        elif ctype == RES_XML_RESOURCE_MAP_TYPE:
            if chdr >= 8 and csize >= chdr:
                cnt = (csize - chdr) // 4
                res_map = list(struct.unpack_from(f"<{cnt}I", data, pos + chdr))
        elif ctype == RES_XML_START_NAMESPACE_TYPE:
            if csize >= 24:
                pref_idx, uri_idx = struct.unpack_from("<ii", data, pos + 16)
                pref, uri = _clean_xml_name(_s(pref_idx), "ns") if _s(pref_idx) else "", _s(uri_idx)
                if uri:
                    ns_uri_stack.setdefault(uri, []).append(pref)
                    pending_ns.append((pref, uri))
                    if uri == ANDROID_NS_URI and pref == "android":
                        has_android_xmlns = True
        elif ctype == RES_XML_END_NAMESPACE_TYPE:
            if csize >= 24:
                _pref_idx, uri_idx = struct.unpack_from("<ii", data, pos + 16)
                uri = _s(uri_idx)
                if uri and ns_uri_stack.get(uri):
                    ns_uri_stack[uri].pop()
                    if not ns_uri_stack[uri]:
                        del ns_uri_stack[uri]
        elif ctype == RES_XML_START_ELEMENT_TYPE:
            if csize < 36:
                pos = chunk_end
                continue
            ns_idx, name_idx, attr_start, attr_size, attr_count, _, _, _ = struct.unpack_from(
                "<iiHHHHHH", data, pos + 16
            )
            tag_name = _clean_xml_name(_s(name_idx), "node")
            ns_uri = _s(ns_idx)
            tag_pref = _ns_pref(ns_uri) if ns_uri else ""
            if tag_pref:
                tag_name = f"{tag_pref}:{tag_name}"

            attrs: List[str] = []
            seen_attr_names = set()
            for p_pref, p_uri in pending_ns:
                ak = f"xmlns:{p_pref}" if p_pref else "xmlns"
                if ak not in seen_attr_names:
                    seen_attr_names.add(ak)
                    attrs.append(f'{ak}="{escape(_clean_xml_text(p_uri))}"')
            pending_ns.clear()

            attr_pos = pos + 16 + attr_start
            step = max(20, attr_size)
            needs_android_ns = False
            if attr_pos >= pos + 36:
                for i in range(attr_count):
                    cur = attr_pos + i * step
                    if cur + 20 > chunk_end:
                        break
                    a_ns, a_name, a_raw, _tsize, _res0, a_type, a_data = struct.unpack_from("<iiiHBBI", data, cur)
                    aname = _resolve_attr_name(a_name, a_ns, i)
                    if aname.startswith("android:") and not has_android_xmlns:
                        needs_android_ns = True
                    if aname in seen_attr_names:
                        continue
                    seen_attr_names.add(aname)
                    aval = _format_attr_value(a_type, a_data, a_raw, strings)
                    attrs.append(f'{aname}="{escape(aval)}"')

            if needs_android_ns and not has_android_xmlns and "xmlns:android" not in seen_attr_names:
                attrs.insert(0, f'xmlns:android="{ANDROID_NS_URI}"')
                if not emitted_root:
                    has_android_xmlns = True
            emitted_root = True

            indent = "  " * min(depth, MAX_XML_DEPTH)
            out_lines.append(f"{indent}<{tag_name} {' '.join(attrs)}>" if attrs else f"{indent}<{tag_name}>")
            depth += 1
        elif ctype == RES_XML_END_ELEMENT_TYPE:
            if csize >= 24:
                depth = max(0, depth - 1)
                ns_idx, name_idx = struct.unpack_from("<ii", data, pos + 16)
                tag_name = _clean_xml_name(_s(name_idx), "node")
                ns_uri = _s(ns_idx)
                tag_pref = _ns_pref(ns_uri) if ns_uri else ""
                if tag_pref:
                    tag_name = f"{tag_pref}:{tag_name}"
                out_lines.append(f"{'  ' * min(depth, MAX_XML_DEPTH)}</{tag_name}>")
        elif ctype == RES_XML_CDATA_TYPE:
            if csize >= 20:
                raw_idx = struct.unpack_from("<i", data, pos + 16)[0]
                txt = _clean_xml_text(_s(raw_idx)).strip()
                if txt:
                    out_lines.append(f"{'  ' * min(depth, MAX_XML_DEPTH)}{escape(txt)}")

        pos = chunk_end

    return "\n".join(out_lines) + "\n"


def decode_axml_file(path: Path, max_bytes: int = 32 * 1024 * 1024) -> str:
    sz = path.stat().st_size
    if sz > max_bytes:
        raise ValueError(f"XML file exceeds safe size limit ({sz} > {max_bytes} bytes): {path}")
    return decode_axml_bytes(path.read_bytes())
