import hashlib
import os
import re
import struct
import zipfile
from pathlib import Path
from typing import Any, List, Optional, Set, Tuple, Union


ASCII_STR_RE = re.compile(rb"[\x20-\x7e]{5,}")
UTF8_WIDE_RE = re.compile(rb"(?:[\x20-\x7e]|[\xc2-\xf4][\x80-\xbf]{1,3}){5,}")
UTF16LE_STR_RE = re.compile(rb"(?:[\x20-\x7e]\x00){6,}")
UTF16LE_TAIL_RE = re.compile(rb"(?:[\x20-\x7e]\x00)+[\x20-\x7e]?$")
JAVA_XMX_RE = re.compile(r"^\d+[kKmMgG]?$")
CSV_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r", "\n")
JS_REGEX_PREV_WORDS = {"return", "case", "throw", "typeof", "void", "delete", "in", "of", "else"}


def safe_slug(name: str, max_len: int = 56, fallback: str = "item") -> str:
    cleaned = re.sub(r"[^a-zA-Z0-9._-]+", "_", name).strip("._-")
    return cleaned[:max_len] if cleaned else fallback


def normalize_java_xmx(raw: Optional[str]) -> Optional[str]:
    if raw is None:
        return None
    s = str(raw).strip()
    if not s:
        return None
    if not JAVA_XMX_RE.match(s):
        raise ValueError(f"Invalid java_xmx value: {raw!r}. Expected format like '1024m' or '2g'.")
    return s


def sanitize_csv_cell(val: Any) -> Any:
    if val is None or isinstance(val, (int, float)):
        return val
    s = str(val)
    stripped = s.lstrip()
    if s.startswith(CSV_FORMULA_PREFIXES) or stripped.startswith(("=", "+", "-", "@")):
        return "'" + s
    return s


def safe_read_zip_bytes(
    zf: zipfile.ZipFile,
    member: Union[str, zipfile.ZipInfo],
    max_bytes: int = 64 * 1024 * 1024,
) -> bytes:
    info = zf.getinfo(member) if isinstance(member, str) else member
    if info.file_size > max_bytes:
        raise ValueError(
            f"ZIP entry '{info.filename}' exceeds safe size limit ({info.file_size} > {max_bytes} bytes)"
        )
    chunks: List[bytes] = []
    total = 0
    with zf.open(info, "r") as src:
        while True:
            chunk = src.read(256 * 1024)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise ValueError(
                    f"ZIP entry '{info.filename}' exceeded uncompressed limit ({max_bytes} bytes)"
                )
            chunks.append(chunk)
    return b"".join(chunks)


def safe_copy_zip_member(
    zf: zipfile.ZipFile,
    member: Union[str, zipfile.ZipInfo],
    dest_path: Path,
    max_bytes: int = 512 * 1024 * 1024,
) -> int:
    info = zf.getinfo(member) if isinstance(member, str) else member
    if info.file_size > max_bytes:
        raise ValueError(
            f"ZIP entry '{info.filename}' exceeds safe size limit ({info.file_size} > {max_bytes} bytes)"
        )
    total = 0
    dest_path.parent.mkdir(parents=True, exist_ok=True)
    try:
        with zf.open(info, "r") as src, dest_path.open("wb") as dst:
            while True:
                chunk = src.read(256 * 1024)
                if not chunk:
                    break
                total += len(chunk)
                if total > max_bytes:
                    raise ValueError(
                        f"ZIP entry '{info.filename}' exceeded uncompressed limit ({max_bytes} bytes)"
                    )
                dst.write(chunk)
    except Exception:
        try:
            if dest_path.exists():
                dest_path.unlink()
        except OSError:
            pass
        raise
    return total


def collect_java_roots(java_dir: Path) -> List[Path]:
    """Collect main sources/ and embedded_dex/*/sources directories safely."""
    roots: List[Path] = []
    if java_dir.is_symlink() or not java_dir.is_dir():
        return roots
    src_sub = java_dir / "sources"
    emb_dir = java_dir / "embedded_dex"
    if src_sub.is_dir() and not src_sub.is_symlink():
        roots.append(src_sub)
    elif not (emb_dir.is_dir() and not emb_dir.is_symlink()):
        roots.append(java_dir)
    if emb_dir.is_dir() and not emb_dir.is_symlink():
        for sub in sorted(emb_dir.iterdir()):
            if sub.is_symlink() or not sub.is_dir():
                continue
            sub_src = sub / "sources"
            roots.append(sub_src if (sub_src.is_dir() and not sub_src.is_symlink()) else sub)
    return roots


def extract_dex_strings(data: bytes, max_strings: int = 120000) -> List[str]:
    """Extract clean string pool entries from raw DEX bytes (skipping ULEB128 length prefixes)."""
    if len(data) >= 112 and data[:4] == b"dex\n":
        try:
            str_sz = struct.unpack_from("<I", data, 56)[0]
            str_off = struct.unpack_from("<I", data, 60)[0]
            max_scan = min(str_sz, max(max_strings * 4, 250_000))
            if 0 < str_sz <= 2_000_000 and str_off >= 112 and str_off + str_sz * 4 <= len(data):
                out: List[str] = []
                seen: Set[str] = set()
                seen_offs: Set[int] = set()
                n = len(data)
                for i in range(max_scan):
                    if len(out) >= max_strings:
                        break
                    item_off = struct.unpack_from("<I", data, str_off + i * 4)[0]
                    if item_off < 112 or item_off >= n or item_off in seen_offs:
                        continue
                    seen_offs.add(item_off)
                    p = item_off
                    uleb_ok = False
                    for _ in range(5):
                        if p >= n:
                            break
                        b = data[p]
                        p += 1
                        if not (b & 0x80):
                            uleb_ok = True
                            break
                    if not uleb_ok or p >= n:
                        continue
                    end = data.find(b"\x00", p, min(n, p + 4096))
                    if end == -1 or end - p < 5:
                        continue
                    s = data[p:end].decode("utf-8", errors="ignore").strip()
                    if len(s) >= 5 and s not in seen:
                        seen.add(s)
                        out.append(s)
                if out:
                    return out
        except Exception:
            pass
    scan_slice = data if len(data) <= 64 * 1024 * 1024 else data[: 64 * 1024 * 1024]
    out_fb: List[str] = []
    for m in ASCII_STR_RE.finditer(scan_slice):
        out_fb.append(m.group(0).decode("ascii", errors="ignore"))
        if len(out_fb) >= max_strings:
            break
    return out_fb


def compute_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while True:
            chunk = f.read(1024 * 512)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def format_duration(seconds: float) -> str:
    secs = max(0, int(seconds))
    h, rem = divmod(secs, 3600)
    m, s = divmod(rem, 60)
    return f"{h:02d}:{m:02d}:{s:02d}"


def format_bytes(num_bytes: int) -> str:
    val = float(num_bytes)
    for unit in ("B", "KB", "MB", "GB"):
        if val < 1024.0 or unit == "GB":
            return f"{val:.1f} {unit}" if unit != "B" else f"{int(val)} B"
        val /= 1024.0
    return f"{num_bytes} B"


def count_tree(root: Path) -> Tuple[int, int]:
    if not root.is_dir():
        return 0, 0
    count = 0
    total_bytes = 0
    stack = [root]
    while stack:
        cur = stack.pop()
        try:
            with os.scandir(cur) as it:
                for entry in it:
                    try:
                        if entry.is_dir(follow_symlinks=False):
                            stack.append(Path(entry.path))
                        elif entry.is_file(follow_symlinks=False):
                            count += 1
                            total_bytes += entry.stat(follow_symlinks=False).st_size
                    except OSError:
                        continue
        except OSError:
            continue
    return count, total_bytes


def _is_plausible_text_string(v: str) -> bool:
    if len(v) < 5:
        return False
    if v.isascii():
        return True
    for c in v:
        o = ord(c)
        if 0x7F <= o <= 0x9F or 0xE000 <= o <= 0xF8FF or o == 0xFFFD:
            return False
    ascii_useful = sum(1 for c in v if c.isascii() and (c.isalnum() or c in ":/._-@"))
    if ascii_useful >= 3:
        return True
    alpha_cnt = sum(1 for c in v if c.isalpha() or c.isspace())
    return (alpha_cnt / len(v)) >= 0.7


def extract_strings_chunked(file_path: Path, max_strings: int = 60000) -> List[str]:
    """Extract ASCII, valid UTF-8, and UTF-16LE wide strings in bounded 4MB chunks."""
    results: List[str] = []
    seen: Set[str] = set()
    chunk_size = 4 * 1024 * 1024
    tail = b""

    def _add(val: str) -> None:
        v = val.strip()
        if len(results) < max_strings and v not in seen and _is_plausible_text_string(v):
            seen.add(v)
            results.append(v)

    try:
        if file_path.is_symlink():
            return results
        with file_path.open("rb") as f:
            while len(results) < max_strings:
                chunk = f.read(chunk_size)
                if not chunk:
                    break
                buf = tail + chunk
                matches = UTF8_WIDE_RE.findall(buf)
                tail = b""

                if len(chunk) == chunk_size:
                    if (0x20 <= chunk[-1] <= 0x7E or chunk[-1] >= 0x80) and matches and buf.endswith(matches[-1]):
                        cand = matches.pop()
                        if len(cand) <= 512:
                            tail = cand
                        else:
                            matches.append(cand)
                    else:
                        u16_tail = UTF16LE_TAIL_RE.search(buf[-512:])
                        if u16_tail and len(u16_tail.group(0)) <= 512:
                            tail = u16_tail.group(0)

                for m in matches:
                    try:
                        _add(m.decode("utf-8", errors="ignore"))
                    except Exception:
                        pass
                    if len(results) >= max_strings:
                        break

                if len(results) < max_strings:
                    scan_u16_buf = buf[: len(buf) - len(tail)] if (tail and UTF16LE_TAIL_RE.match(tail)) else buf
                    for wm in UTF16LE_STR_RE.findall(scan_u16_buf):
                        _add(wm.decode("utf-16-le", errors="ignore"))
                        if len(results) >= max_strings:
                            break

            if tail and len(results) < max_strings:
                u16_left = UTF16LE_STR_RE.findall(tail)
                if u16_left:
                    for wm in u16_left:
                        _add(wm.decode("utf-16-le", errors="ignore"))
                else:
                    for m in UTF8_WIDE_RE.findall(tail):
                        _add(m.decode("utf-8", errors="ignore"))
    except OSError:
        pass
    return results


def pure_js_beautify(js_text: str, max_bytes: int = 8 * 1024 * 1024) -> str:
    if len(js_text) > max_bytes:
        return js_text
    out: List[str] = []
    indent = 0
    in_str: Optional[str] = None
    in_regex = False
    regex_in_class = False
    in_line_comment = False
    in_block_comment = False
    escaped = False
    last_sig = ""
    word_buf: List[str] = []
    last_word = ""
    n = len(js_text)
    i = 0

    while i < n:
        ch = js_text[i]
        nxt = js_text[i + 1] if i + 1 < n else ""

        if in_line_comment:
            out.append(ch)
            if ch == "\n":
                in_line_comment = False
                if indent > 0:
                    out.append("  " * indent)
            i += 1
            continue

        if in_block_comment:
            out.append(ch)
            if ch == "*" and nxt == "/":
                out.append("/")
                in_block_comment = False
                i += 2
                continue
            i += 1
            continue

        if in_regex:
            out.append(ch)
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == "[" and not regex_in_class:
                regex_in_class = True
            elif ch == "]" and regex_in_class:
                regex_in_class = False
            elif ch == "/" and not regex_in_class:
                in_regex = False
                last_sig = "/"
            elif ch == "\n":
                in_regex = False
                regex_in_class = False
            i += 1
            continue

        if in_str is not None:
            out.append(ch)
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == in_str:
                in_str = None
                last_sig = ch
            i += 1
            continue

        if ch == "/" and nxt == "/":
            in_line_comment = True
            out.append("//")
            i += 2
            continue
        if ch == "/" and nxt == "*":
            in_block_comment = True
            out.append("/*")
            i += 2
            continue
        if ch == "/" and (last_sig == "" or last_sig in "=(,[!&|?:;{}~^+-*%<>" or last_word in JS_REGEX_PREV_WORDS):
            in_regex = True
            regex_in_class = False
            out.append("/")
            word_buf.clear()
            i += 1
            continue

        if ch.isalnum() or ch in ("_", "$"):
            word_buf.append(ch)
            last_sig = ch
            last_word = ""
        else:
            if word_buf:
                last_word = "".join(word_buf)
                word_buf.clear()
            if not ch.isspace():
                last_sig = ch
                last_word = ""

        if ch in ("'", '"', "`"):
            in_str = ch
            out.append(ch)
        elif ch == "{":
            indent += 1
            out.append(" {\n" + ("  " * indent))
        elif ch == "}":
            indent = max(0, indent - 1)
            out.append("\n" + ("  " * indent) + "}\n" + ("  " * indent))
        elif ch == ";":
            out.append(";\n" + ("  " * indent))
        else:
            out.append(ch)
        i += 1
    return "".join(out)
