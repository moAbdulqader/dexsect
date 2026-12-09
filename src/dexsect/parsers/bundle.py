import io
import json
import re
import shutil
import tempfile
import xml.etree.ElementTree as ET
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import List, Optional, Tuple

from .axml import decode_axml_bytes


SUPPORTED_BUNDLE_EXTS = {".xapk", ".apks", ".apkm", ".zip"}
LANG_SPLIT_RE = re.compile(r"(?:^|[._-])config\.([a-z]{2,3})(?:[_-][a-zA-Z0-9]+)?\.apk$", re.IGNORECASE)
ANDROID_NS = "{http://schemas.android.com/apk/res/android}"
MAX_SINGLE_APK_BYTES = 2 * 1024 * 1024 * 1024     # 2 GB
MAX_BUNDLE_TOTAL_BYTES = 4 * 1024 * 1024 * 1024   # 4 GB
IN_MEM_PEEK_LIMIT = 32 * 1024 * 1024              # 32 MB


@dataclass
class BundleUnit:
    apk_path: Path
    role: str  # MAIN or SPLIT
    display_name: str


def is_zip_archive(path: Path) -> bool:
    try:
        with path.open("rb") as f:
            return f.read(4) == b"PK\x03\x04"
    except OSError:
        return False


def detect_archive_kind(input_path: Path) -> str:
    ext = input_path.suffix.lower()
    if ext == ".apk":
        return "SINGLE_APK"
    if ext in SUPPORTED_BUNDLE_EXTS:
        return f"BUNDLE_{ext.lstrip('.').upper()}"
    return "UNKNOWN"


def _read_manifest_pkg_ver(manifest_bytes: bytes) -> Tuple[str, str]:
    try:
        xml_txt = decode_axml_bytes(manifest_bytes)
        root = ET.fromstring(xml_txt)
        pkg = root.attrib.get("package", "").strip()
        ver = (root.attrib.get(f"{ANDROID_NS}versionName") or root.attrib.get("versionName") or "").strip()
        return pkg, ver
    except Exception:
        return "", ""


def _score_base_apk_candidate(apk_path: Path) -> Tuple[int, int, int]:
    """Score APK candidate: (has_manifest_and_dex, has_application_tag, file_size)."""
    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            names = zf.namelist()
            has_manifest = "AndroidManifest.xml" in names
            dex_cnt = sum(1 for n in names if n.lower().endswith(".dex") and "/" not in n)
            has_app = 0
            if has_manifest:
                try:
                    txt = decode_axml_bytes(zf.read("AndroidManifest.xml"))
                    if "<application" in txt:
                        has_app = 1
                except Exception:
                    pass
            return (1 if (has_manifest and dex_cnt > 0) else 0, has_app + dex_cnt, apk_path.stat().st_size)
    except Exception:
        return (0, 0, 0)


def peek_package_identity(input_path: Path) -> Tuple[str, str]:
    """Quickly extract (package_name, version_name) from an APK or bundle before unpacking."""
    if not input_path.is_file() or not is_zip_archive(input_path):
        return input_path.stem, ""
    try:
        with zipfile.ZipFile(input_path, "r") as zf:
            names = zf.namelist()
            if "AndroidManifest.xml" in names:
                pkg, ver = _read_manifest_pkg_ver(zf.read("AndroidManifest.xml"))
                if pkg:
                    return pkg, ver

            if "manifest.json" in names:
                try:
                    meta = json.loads(zf.read("manifest.json").decode("utf-8", errors="replace"))
                    pkg = str(meta.get("package_name") or "").strip()
                    ver = str(meta.get("version_name") or "").strip()
                    if pkg:
                        return pkg, ver
                except Exception:
                    pass

            apk_entries = [n for n in names if n.lower().endswith(".apk") and not n.endswith("/")]
            base_name = next((n for n in apk_entries if Path(n).name.lower() in ("base.apk", "base-master.apk")), None)
            if not base_name and apk_entries:
                base_name = max(apk_entries, key=lambda n: zf.getinfo(n).file_size)
            if base_name:
                binfo = zf.getinfo(base_name)
                if binfo.file_size <= IN_MEM_PEEK_LIMIT:
                    with zipfile.ZipFile(io.BytesIO(zf.read(base_name)), "r") as bzf:
                        if "AndroidManifest.xml" in bzf.namelist():
                            pkg, ver = _read_manifest_pkg_ver(bzf.read("AndroidManifest.xml"))
                            if pkg:
                                return pkg, ver
                else:
                    with tempfile.TemporaryFile() as tf:
                        with zf.open(base_name, "r") as src_f:
                            shutil.copyfileobj(src_f, tf, length=1024 * 512)
                        tf.seek(0)
                        with zipfile.ZipFile(tf, "r") as bzf:
                            if "AndroidManifest.xml" in bzf.namelist():
                                pkg, ver = _read_manifest_pkg_ver(bzf.read("AndroidManifest.xml"))
                                if pkg:
                                    return pkg, ver
    except Exception:
        pass
    return input_path.stem, ""


def _diagnose_bad_zip(path: Path) -> str:
    try:
        size = path.stat().st_size
        with path.open("rb") as f:
            head = f.read(4)
            f.seek(max(0, size - 65558))
            tail = f.read(65558)
        if head == b"PK\x03\x04" and b"PK\x05\x06" not in tail:
            return (
                f"Corrupted or truncated ZIP/APK archive (missing End-of-Central-Directory trailer; "
                f"file size={size} bytes). Re-download the complete file: {path.name}"
            )
    except OSError:
        pass
    return f"Invalid or corrupted ZIP/APK archive: {path}"


def extract_apk_units(
    input_path: Path,
    extract_dir: Path,
    skip_lang_splits: bool = False,
) -> Tuple[str, List[BundleUnit], Optional[dict]]:
    if not is_zip_archive(input_path):
        raise ValueError(f"Not a valid ZIP/APK archive: {input_path}")

    try:
        zf_ctx = zipfile.ZipFile(input_path, "r")
    except zipfile.BadZipFile:
        raise ValueError(_diagnose_bad_zip(input_path))

    ext = input_path.suffix.lower()
    if ext == ".apk":
        zf_ctx.close()
        return (
            "SINGLE_APK",
            [BundleUnit(apk_path=input_path, role="MAIN", display_name=input_path.stem)],
            None,
        )

    extract_dir.mkdir(parents=True, exist_ok=True)
    extract_root_res = extract_dir.resolve()
    metadata = None

    with zf_ctx as zf:
        names = zf.namelist()
        if "manifest.json" in names:
            try:
                metadata = json.loads(zf.read("manifest.json").decode("utf-8", errors="replace"))
            except Exception:
                metadata = None

        apk_members = [n for n in names if n.lower().endswith(".apk") and not n.endswith("/")]
        if not apk_members:
            raise ValueError(f"No .apk entries found in archive: {input_path}")

        extracted: List[Path] = []
        total_written = 0
        for member in sorted(apk_members):
            safe_rel = Path(member.lstrip("/\\"))
            if safe_rel.is_absolute() or safe_rel.drive or ".." in safe_rel.parts:
                continue
            target = (extract_dir / safe_rel).resolve()
            if not target.is_relative_to(extract_root_res):
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            if not target.exists():
                written_member = 0
                with zf.open(member) as src, target.open("wb") as dst:
                    while True:
                        chunk = src.read(1024 * 256)
                        if not chunk:
                            break
                        written_member += len(chunk)
                        total_written += len(chunk)
                        if written_member > MAX_SINGLE_APK_BYTES or total_written > MAX_BUNDLE_TOTAL_BYTES:
                            raise ValueError(f"Bundle exceeded safe uncompressed size limit ({member})")
                        dst.write(chunk)
            extracted.append(target)

    main_apk: Optional[Path] = None
    if metadata and isinstance(metadata.get("split_apks"), list):
        for item in metadata["split_apks"]:
            if isinstance(item, dict) and item.get("id") == "base":
                fname = item.get("file")
                main_apk = next((p for p in extracted if p.name == fname), None)
                if main_apk:
                    break
    if not main_apk:
        main_apk = next((p for p in extracted if p.name.lower() in ("base.apk", "base-master.apk")), None)
    if not main_apk and metadata and metadata.get("package_name"):
        pkg_apk = f"{metadata['package_name']}.apk".lower()
        main_apk = next((p for p in extracted if p.name.lower() == pkg_apk), None)
    if not main_apk:
        main_apk = max(extracted, key=_score_base_apk_candidate)

    units: List[BundleUnit] = [
        BundleUnit(apk_path=main_apk, role="MAIN", display_name=main_apk.stem)
    ]
    for p in extracted:
        if p == main_apk:
            continue
        if skip_lang_splits and LANG_SPLIT_RE.search(p.name):
            continue
        units.append(BundleUnit(apk_path=p, role="SPLIT", display_name=p.stem))

    return detect_archive_kind(input_path), units, metadata
