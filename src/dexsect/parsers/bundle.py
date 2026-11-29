import json
import re
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import List, Optional, Tuple


SUPPORTED_BUNDLE_EXTS = {".xapk", ".apks", ".apkm", ".zip"}
LANG_SPLIT_RE = re.compile(r"(?:^|[._-])config\.([a-z]{2})(?:[_-][a-zA-Z0-9]+)?\.apk$", re.IGNORECASE)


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


def extract_apk_units(
    input_path: Path,
    extract_dir: Path,
    skip_lang_splits: bool = False,
) -> Tuple[str, List[BundleUnit], Optional[dict]]:
    if not is_zip_archive(input_path):
        raise ValueError(f"Not a valid ZIP/APK archive: {input_path}")

    ext = input_path.suffix.lower()
    if ext == ".apk":
        return (
            "SINGLE_APK",
            [BundleUnit(apk_path=input_path, role="MAIN", display_name=input_path.stem)],
            None,
        )

    extract_dir.mkdir(parents=True, exist_ok=True)
    metadata = None

    with zipfile.ZipFile(input_path, "r") as zf:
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
        for member in sorted(apk_members):
            safe_rel = Path(member.lstrip("/\\"))
            if ".." in safe_rel.parts:
                continue
            target = extract_dir / safe_rel
            target.parent.mkdir(parents=True, exist_ok=True)
            if not target.exists():
                with zf.open(member) as src, target.open("wb") as dst:
                    while True:
                        chunk = src.read(1024 * 256)
                        if not chunk:
                            break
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
        main_apk = next((p for p in extracted if p.name.lower() == "base.apk"), None)
    if not main_apk and metadata and metadata.get("package_name"):
        pkg_apk = f"{metadata['package_name']}.apk".lower()
        main_apk = next((p for p in extracted if p.name.lower() == pkg_apk), None)
    if not main_apk:
        main_apk = max(extracted, key=lambda p: p.stat().st_size)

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
