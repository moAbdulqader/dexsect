import time
import zipfile
from pathlib import Path
from typing import Any, Dict, List, Set

from ..core.context import ArtifactUnit, PipelineContext
from ..core.utils import safe_read_zip_bytes
from ..parsers.cert import (
    extract_v2_v3_certs as _extract_v2_v3_certs,
    parse_cert_bytes,
    parse_cert_pure_python as _parse_cert_pure_python,
    parse_certs_with_openssl as _parse_certs_with_openssl,
)
from ..storage.findings_db import FindingItem, FindingsDB
from .base import BaseInspector, InspectorResult


MAX_CERT_ENTRY_BYTES = 8 * 1024 * 1024  # 8 MB

# Re-exported aliases preserved for backwards compatibility
__all__ = [
    "SigningInspector",
    "_parse_cert_pure_python",
    "_parse_certs_with_openssl",
    "_extract_v2_v3_certs",
]


class SigningInspector(BaseInspector):
    name = "signing"
    description = "Inspect APK signing certificates (v1/v2/v3/v3.1), fingerprints, and signature schemes"
    domains = ["Signing & Integrity"]
    catalog_ids = ["SIG-001", "SIG-002", "SIG-003", "SIG-004", "SIG-005", "SIG-006", "SIG-007"]
    owned_layers = ["apk_zip"]

    def _emit_single_cert(
        self,
        uid: str,
        label: str,
        cinfo: Dict[str, str],
        findings: List[FindingItem],
        parsed_certs: List[Dict[str, str]],
        seen_fps: Set[str],
    ) -> bool:
        fp = cinfo.get("sha256") or cinfo.get("serial") or cinfo.get("subject")
        if fp and fp in seen_fps:
            return False
        if fp:
            seen_fps.add(fp)

        cinfo["cert_file"] = label
        parsed_certs.append(cinfo)
        if cinfo.get("subject"):
            findings.append(FindingItem(
                catalog_id="SIG-002", domain="Signing & Integrity", subdomain="Certificates",
                unit_id=uid, layer="apk_zip", title="Certificate Subject",
                value=cinfo["subject"], file_path=label, extra={"issuer": cinfo.get("issuer", "")},
            ))
        if cinfo.get("issuer"):
            findings.append(FindingItem(
                catalog_id="SIG-002", domain="Signing & Integrity", subdomain="Certificates",
                unit_id=uid, layer="apk_zip", title="Certificate Issuer",
                value=cinfo["issuer"], file_path=label,
            ))
        if cinfo.get("serial") or cinfo.get("valid_from"):
            val = f"serial={cinfo.get('serial')} | {cinfo.get('valid_from')} -> {cinfo.get('valid_until')}"
            findings.append(FindingItem(
                catalog_id="SIG-003", domain="Signing & Integrity", subdomain="Certificates",
                unit_id=uid, layer="apk_zip", title="Serial & Validity",
                value=val, file_path=label, extra=cinfo,
            ))
        if cinfo.get("sha256"):
            findings.append(FindingItem(
                catalog_id="SIG-004", domain="Signing & Integrity", subdomain="Certificates",
                unit_id=uid, layer="apk_zip", title="SHA256 Fingerprint",
                value=cinfo["sha256"], file_path=label, extra={"sha1": cinfo.get("sha1", "")},
            ))
        if cinfo.get("sig_alg") or cinfo.get("key_info"):
            findings.append(FindingItem(
                catalog_id="SIG-005", domain="Signing & Integrity", subdomain="Certificates",
                unit_id=uid, layer="apk_zip", title="Algorithm & Key",
                value=f"{cinfo.get('sig_alg', '')} | {cinfo.get('key_info', '')}".strip(" |"),
                file_path=label,
            ))
        subj_low = (cinfo.get("subject", "") + " " + cinfo.get("issuer", "")).lower()
        is_debug_cert = ("android debug" in subj_low) or ("testkey" in subj_low)
        findings.append(FindingItem(
            catalog_id="SIG-006", domain="Signing & Integrity", subdomain="Certificates",
            unit_id=uid, layer="apk_zip", title="Debug/TestKey Match",
            value="true" if is_debug_cert else "false", file_path=label,
        ))
        return True

    def _emit_cert_findings(
        self,
        uid: str,
        label: str,
        cert_bytes: bytes,
        findings: List[FindingItem],
        parsed_certs: List[Dict[str, str]],
        seen_fps: Set[str],
    ) -> bool:
        any_emitted = False
        for cinfo in parse_cert_bytes(cert_bytes):
            if self._emit_single_cert(uid, label, cinfo, findings, parsed_certs, seen_fps):
                any_emitted = True
        return any_emitted

    def run(
        self,
        ctx: PipelineContext,
        db: FindingsDB,
        units: List[ArtifactUnit],
        profile: str,
    ) -> InspectorResult:
        t0 = time.time()
        findings: List[FindingItem] = []
        summary_units: Dict[str, Any] = {}

        for unit in units:
            src = Path(unit.source_path) if unit.source_path else None
            try:
                if not src or src.is_symlink() or not src.is_file() or not zipfile.is_zipfile(src):
                    continue
            except OSError:
                continue

            v1_certs: List[str] = []
            parsed_certs: List[Dict[str, str]] = []
            seen_fps: Set[str] = set()

            try:
                with zipfile.ZipFile(src, "r") as zf:
                    for nm in sorted(zf.namelist()):
                        low = nm.lower()
                        if nm.startswith("META-INF/") and low.endswith((".rsa", ".dsa", ".ec")):
                            v1_certs.append(nm)
                            findings.append(FindingItem(
                                catalog_id="SIG-001", domain="Signing & Integrity", subdomain="Certificates",
                                unit_id=unit.unit_id, layer="apk_zip", title="Signature File (v1)",
                                value=nm, file_path=str(src),
                            ))
                            try:
                                cert_bytes = safe_read_zip_bytes(zf, nm, max_bytes=MAX_CERT_ENTRY_BYTES)
                                self._emit_cert_findings(unit.unit_id, nm, cert_bytes, findings, parsed_certs, seen_fps)
                            except ValueError:
                                continue
            except (zipfile.BadZipFile, OSError):
                continue

            v23_schemes, v23_certs = _extract_v2_v3_certs(src)
            for idx, (label, der_bytes) in enumerate(v23_certs, start=1):
                lbl = f"{label}_cert{idx}"
                emitted = self._emit_cert_findings(unit.unit_id, lbl, der_bytes, findings, parsed_certs, seen_fps)
                if emitted or not v1_certs:
                    findings.append(FindingItem(
                        catalog_id="SIG-001", domain="Signing & Integrity", subdomain="Certificates",
                        unit_id=unit.unit_id, layer="apk_zip", title=f"Signature ({label})",
                        value=lbl, file_path=str(src),
                    ))

            scheme_desc = f"v1_jar={bool(v1_certs)}, v2_v3_schemes={sorted(set(v23_schemes))}, verification=presence_only"
            findings.append(FindingItem(
                catalog_id="SIG-007", domain="Signing & Integrity", subdomain="Integrity",
                unit_id=unit.unit_id, layer="apk_zip", title="Signature Schemes",
                value=scheme_desc, file_path=str(src),
                extra={"v1": bool(v1_certs), "v2_v3": sorted(set(v23_schemes)), "verification_status": "presence_only"},
            ))
            summary_units[unit.unit_id] = {
                "v1_cert_files": v1_certs,
                "v2_v3_schemes": sorted(set(v23_schemes)),
                "certificates": parsed_certs,
            }

        inserted = db.insert_findings(findings)
        return InspectorResult(
            name=self.name,
            status="COMPLETED",
            duration_sec=round(time.time() - t0, 3),
            findings_count=inserted,
            summary=summary_units,
        )
