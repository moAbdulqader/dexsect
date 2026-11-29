import os
import re
import shutil
import subprocess
import tempfile
import time
import zipfile
from pathlib import Path
from typing import Any, Dict, List, Optional

from ..core.context import ArtifactUnit, PipelineContext
from ..storage.findings_db import FindingItem, FindingsDB
from .base import BaseInspector, InspectorResult


APK_SIG_BLOCK_MAGIC = b"APK Sig Block 42"


def _parse_cert_with_keytool(cert_bytes: bytes) -> Optional[Dict[str, str]]:
    keytool = shutil.which("keytool")
    if not keytool:
        return None
    tmp_path = None
    try:
        fd, tmp_path = tempfile.mkstemp(suffix=".rsa")
        os.write(fd, cert_bytes)
        os.close(fd)
        proc = subprocess.run(
            [keytool, "-printcert", "-file", tmp_path],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            errors="replace",
            timeout=15,
        )
        txt = proc.stdout
        if proc.returncode != 0 or "Owner:" not in txt:
            return None

        def _rx(pattern: str) -> str:
            m = re.search(pattern, txt, re.MULTILINE)
            return m.group(1).strip() if m else ""

        return {
            "subject": _rx(r"^\s*Owner:\s*(.+)$"),
            "issuer": _rx(r"^\s*Issuer:\s*(.+)$"),
            "serial": _rx(r"^\s*Serial number:\s*(.+)$"),
            "valid_from": _rx(r"^\s*Valid from:\s*(.+?)\s+until:"),
            "valid_until": _rx(r"until:\s*(.+)$"),
            "sha1": _rx(r"^\s*SHA1:\s*([0-9A-Fa-f:]+)"),
            "sha256": _rx(r"^\s*SHA256:\s*([0-9A-Fa-f:]+)"),
            "sig_alg": _rx(r"^\s*Signature algorithm name:\s*(.+)$"),
            "key_info": _rx(r"^\s*Subject Public Key Algorithm:\s*(.+)$"),
        }
    except Exception:
        return None
    finally:
        if tmp_path and os.path.exists(tmp_path):
            try:
                os.unlink(tmp_path)
            except OSError:
                pass


def _parse_cert_with_openssl(cert_bytes: bytes) -> Optional[Dict[str, str]]:
    openssl = shutil.which("openssl")
    if not openssl:
        return None
    try:
        p1 = subprocess.run(
            [openssl, "pkcs7", "-inform", "DER", "-print_certs"],
            input=cert_bytes,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=15,
        )
        if p1.returncode != 0 or not p1.stdout:
            return None
        p2 = subprocess.run(
            [openssl, "x509", "-noout", "-subject", "-issuer", "-serial", "-dates", "-fingerprint", "-sha256"],
            input=p1.stdout,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            errors="replace",
            timeout=15,
        )
        if p2.returncode != 0:
            return None
        txt = p2.stdout

        def _rx(pat: str) -> str:
            m = re.search(pat, txt, re.MULTILINE)
            return m.group(1).strip() if m else ""

        return {
            "subject": _rx(r"^subject=(.+)$"),
            "issuer": _rx(r"^issuer=(.+)$"),
            "serial": _rx(r"^serial=(.+)$"),
            "valid_from": _rx(r"^notBefore=(.+)$"),
            "valid_until": _rx(r"^notAfter=(.+)$"),
            "sha1": "",
            "sha256": _rx(r"Fingerprint=(.+)$"),
            "sig_alg": "",
            "key_info": "",
        }
    except Exception:
        return None


def _has_apk_sig_block_v2(apk_path: Path) -> bool:
    try:
        size = apk_path.stat().st_size
        read_len = min(size, 256 * 1024)
        with apk_path.open("rb") as f:
            f.seek(max(0, size - read_len))
            tail = f.read(read_len)
        return APK_SIG_BLOCK_MAGIC in tail
    except OSError:
        return False


class SigningInspector(BaseInspector):
    name = "signing"
    description = "Inspect APK signing certificates, fingerprints, and signature schemes"
    domains = ["Signing & Integrity"]
    catalog_ids = ["SIG-001", "SIG-002", "SIG-003", "SIG-004", "SIG-005", "SIG-006", "SIG-007"]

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
            if not src or not src.is_file() or not zipfile.is_zipfile(src):
                continue

            has_v2 = _has_apk_sig_block_v2(src)
            v1_certs: List[str] = []
            parsed_certs: List[Dict[str, str]] = []

            with zipfile.ZipFile(src, "r") as zf:
                for nm in sorted(zf.namelist()):
                    low = nm.lower()
                    if nm.startswith("META-INF/") and low.endswith((".rsa", ".dsa", ".ec")):
                        v1_certs.append(nm)
                        findings.append(FindingItem(
                            catalog_id="SIG-001", domain="Signing & Integrity", subdomain="Certificates",
                            unit_id=unit.unit_id, layer="apk_zip", title="Signature File",
                            value=nm, file_path=str(src),
                        ))
                        cert_bytes = zf.read(nm)
                        cinfo = _parse_cert_with_keytool(cert_bytes) or _parse_cert_with_openssl(cert_bytes)
                        if cinfo:
                            cinfo["cert_file"] = nm
                            parsed_certs.append(cinfo)
                            if cinfo.get("subject"):
                                findings.append(FindingItem(
                                    catalog_id="SIG-002", domain="Signing & Integrity", subdomain="Certificates",
                                    unit_id=unit.unit_id, layer="apk_zip", title="Certificate Subject",
                                    value=cinfo["subject"], file_path=nm, extra={"issuer": cinfo.get("issuer", "")},
                                ))
                            if cinfo.get("issuer"):
                                findings.append(FindingItem(
                                    catalog_id="SIG-002", domain="Signing & Integrity", subdomain="Certificates",
                                    unit_id=unit.unit_id, layer="apk_zip", title="Certificate Issuer",
                                    value=cinfo["issuer"], file_path=nm,
                                ))
                            if cinfo.get("serial") or cinfo.get("valid_from"):
                                val = f"serial={cinfo.get('serial')} | {cinfo.get('valid_from')} -> {cinfo.get('valid_until')}"
                                findings.append(FindingItem(
                                    catalog_id="SIG-003", domain="Signing & Integrity", subdomain="Certificates",
                                    unit_id=unit.unit_id, layer="apk_zip", title="Serial & Validity",
                                    value=val, file_path=nm, extra=cinfo,
                                ))
                            if cinfo.get("sha256"):
                                findings.append(FindingItem(
                                    catalog_id="SIG-004", domain="Signing & Integrity", subdomain="Certificates",
                                    unit_id=unit.unit_id, layer="apk_zip", title="SHA256 Fingerprint",
                                    value=cinfo["sha256"], file_path=nm, extra={"sha1": cinfo.get("sha1", "")},
                                ))
                            if cinfo.get("sig_alg") or cinfo.get("key_info"):
                                findings.append(FindingItem(
                                    catalog_id="SIG-005", domain="Signing & Integrity", subdomain="Certificates",
                                    unit_id=unit.unit_id, layer="apk_zip", title="Algorithm & Key",
                                    value=f"{cinfo.get('sig_alg', '')} | {cinfo.get('key_info', '')}".strip(" |"),
                                    file_path=nm,
                                ))
                            subj_low = (cinfo.get("subject", "") + " " + cinfo.get("issuer", "")).lower()
                            is_debug_cert = ("android debug" in subj_low) or ("testkey" in subj_low)
                            findings.append(FindingItem(
                                catalog_id="SIG-006", domain="Signing & Integrity", subdomain="Certificates",
                                unit_id=unit.unit_id, layer="apk_zip", title="Debug/TestKey Match",
                                value="true" if is_debug_cert else "false", file_path=nm,
                            ))

            scheme_desc = f"v1_jar={bool(v1_certs)}, apk_sig_block_v2_or_v3={has_v2}"
            findings.append(FindingItem(
                catalog_id="SIG-007", domain="Signing & Integrity", subdomain="Integrity",
                unit_id=unit.unit_id, layer="apk_zip", title="Signature Schemes",
                value=scheme_desc, file_path=str(src),
                extra={"v1": bool(v1_certs), "v2_v3_block": has_v2},
            ))
            summary_units[unit.unit_id] = {
                "v1_cert_files": v1_certs,
                "has_sig_block_v2_v3": has_v2,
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
