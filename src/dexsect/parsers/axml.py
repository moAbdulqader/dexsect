import struct
from pathlib import Path
from typing import Dict, List, Tuple
from xml.sax.saxutils import escape


RES_XML_TYPE = 0x0003
RES_STRING_POOL_TYPE = 0x0001
RES_XML_START_NAMESPACE_TYPE = 0x0100
RES_XML_END_NAMESPACE_TYPE = 0x0101
RES_XML_START_ELEMENT_TYPE = 0x0102
RES_XML_END_ELEMENT_TYPE = 0x0103
RES_XML_CDATA_TYPE = 0x0104

UTF8_FLAG = 1 << 8


def is_binary_axml(data: bytes) -> bool:
    return len(data) >= 8 and struct.unpack_from("<H", data, 0)[0] == RES_XML_TYPE


def _read_len8(buf: bytes, off: int) -> Tuple[int, int]:
    val = buf[off]
    if val & 0x80:
        return ((val & 0x7F) << 8) | buf[off + 1], off + 2
    return val, off + 1


def _read_len16(buf: bytes, off: int) -> Tuple[int, int]:
    val = struct.unpack_from("<H", buf, off)[0]
    if val & 0x8000:
        hi = val & 0x7FFF
        lo = struct.unpack_from("<H", buf, off + 2)[0]
        return (hi << 16) | lo, off + 4
    return val, off + 2


def _parse_string_pool(data: bytes, chunk_off: int) -> List[str]:
    _ctype, _hsize, _csize = struct.unpack_from("<HHI", data, chunk_off)
    str_count, _sty_count, flags, strings_start, _styles_start = struct.unpack_from("<IIIII", data, chunk_off + 8)
    is_utf8 = bool(flags & UTF8_FLAG)
    offsets_base = chunk_off + 28
    pool_base = chunk_off + strings_start

    strings: List[str] = []
    for i in range(str_count):
        rel = struct.unpack_from("<I", data, offsets_base + i * 4)[0]
        pos = pool_base + rel
        try:
            if is_utf8:
                _, pos = _read_len8(data, pos)
                byte_len, pos = _read_len8(data, pos)
                strings.append(data[pos : pos + byte_len].decode("utf-8", errors="replace"))
            else:
                char_len, pos = _read_len16(data, pos)
                strings.append(data[pos : pos + char_len * 2].decode("utf-16-le", errors="replace"))
        except Exception:
            strings.append("")
    return strings


def _format_attr_value(val_type: int, raw_data: int, raw_str_idx: int, strings: List[str]) -> str:
    if 0 <= raw_str_idx < len(strings):
        return strings[raw_str_idx]
    if val_type == 0x03:
        return strings[raw_data] if 0 <= raw_data < len(strings) else ""
    if val_type == 0x01:
        return f"@0x{raw_data:08x}"
    if val_type == 0x02:
        return f"?0x{raw_data:08x}"
    if val_type == 0x10:
        return str(struct.unpack("<i", struct.pack("<I", raw_data))[0])
    if val_type == 0x11:
        return f"0x{raw_data:x}"
    if val_type == 0x12:
        return "true" if raw_data != 0 else "false"
    if val_type == 0x04:
        return str(struct.unpack("<f", struct.pack("<I", raw_data))[0])
    return f"0x{raw_data:x}"


def decode_axml_bytes(data: bytes) -> str:
    stripped = data.lstrip()
    if stripped.startswith(b"<"):
        return data.decode("utf-8", errors="replace")

    if not is_binary_axml(data):
        raise ValueError("Input is neither plain XML nor valid Android Binary XML (AXML).")

    _ctype, hdr_size, total_size = struct.unpack_from("<HHI", data, 0)
    pos = hdr_size
    limit = min(len(data), total_size)

    strings: List[str] = []
    ns_uri_to_prefix: Dict[str, str] = {}
    pending_ns: List[Tuple[str, str]] = []
    out_lines: List[str] = ['<?xml version="1.0" encoding="utf-8"?>']
    depth = 0

    def _s(idx: int) -> str:
        return strings[idx] if 0 <= idx < len(strings) else ""

    while pos + 8 <= limit:
        ctype, _chdr, csize = struct.unpack_from("<HHI", data, pos)
        if csize < 8 or pos + csize > limit:
            break

        if ctype == RES_STRING_POOL_TYPE:
            strings = _parse_string_pool(data, pos)
        elif ctype == RES_XML_START_NAMESPACE_TYPE:
            pref_idx, uri_idx = struct.unpack_from("<ii", data, pos + 16)
            pref, uri = _s(pref_idx), _s(uri_idx)
            if uri:
                ns_uri_to_prefix[uri] = pref
                pending_ns.append((pref, uri))
        elif ctype == RES_XML_END_NAMESPACE_TYPE:
            pass
        elif ctype == RES_XML_START_ELEMENT_TYPE:
            ns_idx, name_idx, attr_start, attr_size, attr_count, _, _, _ = struct.unpack_from(
                "<iiHHHHHH", data, pos + 16
            )
            tag_name = _s(name_idx)
            ns_uri = _s(ns_idx)
            if ns_uri and ns_uri in ns_uri_to_prefix and ns_uri_to_prefix[ns_uri]:
                tag_name = f"{ns_uri_to_prefix[ns_uri]}:{tag_name}"

            attrs: List[str] = []
            for p_pref, p_uri in pending_ns:
                attrs.append(f'xmlns:{p_pref}="{escape(p_uri)}"' if p_pref else f'xmlns="{escape(p_uri)}"')
            pending_ns.clear()

            attr_pos = pos + 16 + attr_start
            for i in range(attr_count):
                cur = attr_pos + i * attr_size
                if cur + 20 > pos + csize:
                    break
                a_ns, a_name, a_raw, _tsize, _res0, a_type, a_data = struct.unpack_from("<iiiHBBI", data, cur)
                aname = _s(a_name)
                ans = _s(a_ns)
                if ans and ans in ns_uri_to_prefix and ns_uri_to_prefix[ans]:
                    aname = f"{ns_uri_to_prefix[ans]}:{aname}"
                aval = _format_attr_value(a_type, a_data, a_raw, strings)
                attrs.append(f'{aname}="{escape(aval)}"')

            indent = "  " * depth
            out_lines.append(f"{indent}<{tag_name} {' '.join(attrs)}>" if attrs else f"{indent}<{tag_name}>")
            depth += 1
        elif ctype == RES_XML_END_ELEMENT_TYPE:
            depth = max(0, depth - 1)
            ns_idx, name_idx = struct.unpack_from("<ii", data, pos + 16)
            tag_name = _s(name_idx)
            ns_uri = _s(ns_idx)
            if ns_uri and ns_uri in ns_uri_to_prefix and ns_uri_to_prefix[ns_uri]:
                tag_name = f"{ns_uri_to_prefix[ns_uri]}:{tag_name}"
            out_lines.append(f"{'  ' * depth}</{tag_name}>")
        elif ctype == RES_XML_CDATA_TYPE:
            raw_idx = struct.unpack_from("<i", data, pos + 16)[0]
            txt = _s(raw_idx).strip()
            if txt:
                out_lines.append(f"{'  ' * depth}{escape(txt)}")

        pos += csize

    return "\n".join(out_lines) + "\n"


def decode_axml_file(path: Path) -> str:
    return decode_axml_bytes(path.read_bytes())
