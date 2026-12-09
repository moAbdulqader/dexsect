import hashlib
import os
import re
from pathlib import Path
from typing import List, Optional, Set, Tuple


ASCII_STR_RE = re.compile(rb"[\x20-\x7e]{5,}")
UTF8_WIDE_RE = re.compile(rb"(?:[\x20-\x7e]|[\xc2-\xf4][\x80-\xbf]{1,3}){5,}")
UTF16LE_STR_RE = re.compile(rb"(?:[\x20-\x7e]\x00){6,}")
UTF16LE_TAIL_RE = re.compile(rb"(?:[\x20-\x7e]\x00)+[\x20-\x7e]?$")


def safe_slug(name: str, max_len: int = 56, fallback: str = "item") -> str:
    cleaned = re.sub(r"[^a-zA-Z0-9._-]+", "_", name).strip("._-")
    return cleaned[:max_len] if cleaned else fallback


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


def extract_strings_chunked(file_path: Path, max_strings: int = 60000) -> List[str]:
    """Extract ASCII, multi-byte UTF-8, and UTF-16LE wide strings in bounded 4MB chunks."""
    results: List[str] = []
    seen: Set[str] = set()
    chunk_size = 4 * 1024 * 1024
    tail = b""

    def _add(val: str) -> None:
        v = val.strip()
        if len(v) >= 5 and v not in seen and len(results) < max_strings:
            seen.add(v)
            results.append(v)

    try:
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
    in_line_comment = False
    in_block_comment = False
    escaped = False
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

        if in_str is not None:
            out.append(ch)
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == in_str:
                in_str = None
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
