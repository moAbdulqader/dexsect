import os
import re
import struct
import time
import zipfile
from pathlib import Path
from typing import Any, Dict, List

from ..core.context import ArtifactUnit, PipelineContext
from ..core.utils import safe_read_zip_bytes
from ..storage.findings_db import FindingItem, FindingsDB
from .base import BaseInspector, InspectorResult


MAX_META_ENTRY_BYTES = 2 * 1024 * 1024  # 2 MB
SMALI_SENSITIVE_RE = re.compile(
    r"(Ldalvik/system/(?:DexClassLoader|PathClassLoader|InMemoryDexClassLoader)|"
    r"Ljava/lang/Runtime;->exec|"
    r"Ljavax/crypto/Cipher;->getInstance|"
    r"Ljava/security/MessageDigest;->getInstance|"
    r"Ljava/lang/System;->load(?:Library)?)"
)


class DexInspector(BaseInspector):
    name = "dex"
    description = "Extract DEX binary header metadata, build tooling metadata, and Smali invocation stats"
    domains = ["DEX & Smali", "Application Identity"]
    catalog_ids = ["DEX-001", "DEX-002", "DEX-003", "DEX-004", "APP-020"]
    owned_layers = ["apk_zip", "dex", "smali"]

    def run(
        self,
        ctx: PipelineContext,
        db: FindingsDB,
        units: List[ArtifactUnit],
        profile: str,
    ) -> InspectorResult:
        t0 = time.time()
        findings: List[FindingItem] = []
        summary: Dict[str, Any] = {}

        for unit in units:
            src = Path(unit.source_path) if unit.source_path else None
            dec = Path(unit.decode_dir) if unit.decode_dir else None
            dex_info_list = []

            try:
                if src and not src.is_symlink() and src.is_file() and zipfile.is_zipfile(src):
                    with zipfile.ZipFile(src, "r") as zf:
                        for zi in sorted(zf.infolist(), key=lambda z: z.filename):
                            if zi.filename == "META-INF/com/android/build/gradle/app-metadata.properties" or (zi.filename.startswith("META-INF/") and zi.filename.endswith(".version")) or zi.filename == "kotlin-tooling-metadata.json":
                                try:
                                    raw_meta = safe_read_zip_bytes(zf, zi, max_bytes=MAX_META_ENTRY_BYTES).decode("utf-8", errors="ignore").strip()
                                except ValueError:
                                    raw_meta = ""
                                if raw_meta:
                                    findings.append(FindingItem(
                                        catalog_id="APP-020", domain="Application Identity", subdomain="Build Tooling",
                                        unit_id=unit.unit_id, layer="apk_zip", title=f"BuildMeta: {Path(zi.filename).name}",
                                        value=raw_meta[:400].replace("\n", " | "), file_path=zi.filename,
                                    ))
                            if not zi.filename.lower().endswith(".dex") or zi.filename.endswith("/"):
                                continue
                            with zf.open(zi) as f:
                                hdr = f.read(112)
                            ver = ""
                            counts = {}
                            sub_tag = "DEX Header" if "/" not in zi.filename else "Embedded DEX"
                            if len(hdr) >= 104 and hdr[:4] == b"dex\n":
                                ver = hdr[4:7].decode("ascii", errors="ignore")
                                str_sz, typ_sz, _prt_sz, fld_sz, mth_sz, cls_sz = (
                                    struct.unpack_from("<I", hdr, 56)[0],
                                    struct.unpack_from("<I", hdr, 64)[0],
                                    struct.unpack_from("<I", hdr, 72)[0],
                                    struct.unpack_from("<I", hdr, 80)[0],
                                    struct.unpack_from("<I", hdr, 88)[0],
                                    struct.unpack_from("<I", hdr, 96)[0],
                                )
                                counts = {
                                    "strings": str_sz,
                                    "types": typ_sz,
                                    "fields": fld_sz,
                                    "methods": mth_sz,
                                    "classes": cls_sz,
                                }
                                findings.append(FindingItem(
                                    catalog_id="DEX-002", domain="DEX & Smali", subdomain=sub_tag,
                                    unit_id=unit.unit_id, layer="dex", title=f"Header Counts ({zi.filename})",
                                    value=f"classes={cls_sz}, methods={mth_sz}, fields={fld_sz}, strings={str_sz}",
                                    file_path=zi.filename, extra=counts,
                                ))
                            dex_info_list.append({"name": zi.filename, "size": zi.file_size, "version": ver, **counts})
                            findings.append(FindingItem(
                                catalog_id="DEX-001", domain="DEX & Smali", subdomain=sub_tag,
                                unit_id=unit.unit_id, layer="dex", title=zi.filename,
                                value=f"version={ver or 'unknown'}, size={zi.file_size}",
                                file_path=zi.filename, extra={"size": zi.file_size, "version": ver},
                            ))
            except (zipfile.BadZipFile, OSError):
                pass

            smali_roots: List[str] = []
            smali_files = 0
            java_missing = (unit.metrics.get("java_files", 0) == 0)
            smali_hit_cap = 0
            if dec and dec.is_dir():
                for d in sorted(dec.iterdir()):
                    if not d.is_symlink() and d.is_dir() and d.name.startswith("smali"):
                        smali_roots.append(d.name)
                        for root, dirs, files in os.walk(d):
                            dirs[:] = [sd for sd in sorted(dirs) if not (Path(root) / sd).is_symlink()]
                            for fn in sorted(files):
                                if not fn.endswith(".smali"):
                                    continue
                                smali_files += 1
                                if (profile == "deep" or java_missing) and smali_hit_cap < 500:
                                    fp = Path(root) / fn
                                    if fp.is_symlink():
                                        continue
                                    try:
                                        txt = fp.read_text(encoding="utf-8", errors="ignore")
                                        for ln, line in enumerate(txt.splitlines(), start=1):
                                            if "invoke-" in line:
                                                m = SMALI_SENSITIVE_RE.search(line)
                                                if m:
                                                    smali_hit_cap += 1
                                                    findings.append(FindingItem(
                                                        catalog_id="DEX-004", domain="DEX & Smali", subdomain="Smali",
                                                        unit_id=unit.unit_id, layer="smali", title="Sensitive Smali Invoke",
                                                        value=m.group(1), file_path=str(fp), line_no=ln,
                                                    ))
                                                    if smali_hit_cap >= 500:
                                                        break
                                    except OSError:
                                        continue

                if smali_roots:
                    findings.append(FindingItem(
                        catalog_id="DEX-003", domain="DEX & Smali", subdomain="Smali",
                        unit_id=unit.unit_id, layer="smali", title="Smali Structure",
                        value=f"roots={len(smali_roots)} ({', '.join(smali_roots)}), smali_files={smali_files}",
                        extra={"roots": smali_roots, "smali_files": smali_files},
                    ))

            summary[unit.unit_id] = {
                "dex_files": dex_info_list,
                "smali_roots": smali_roots,
                "smali_files": smali_files,
                "smali_hits_truncated": smali_hit_cap >= 500,
            }

        cov_ev = [
            {"unit_id": uid_k, "phase_or_inspector": self.name, "reason_code": "SMALI_HIT_CAP", "cap_limit": 500, "actual_count": 500, "dropped_count": 0, "mode": profile}
            for uid_k, meta_k in summary.items() if meta_k.get("smali_hits_truncated")
        ]
        if cov_ev and hasattr(db, "record_coverage_events"):
            db.record_coverage_events(cov_ev)
        inserted = db.insert_findings(findings)
        return InspectorResult(
            name=self.name,
            status="COMPLETED",
            duration_sec=round(time.time() - t0, 3),
            findings_count=inserted,
            summary=summary,
        )
