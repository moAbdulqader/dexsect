import os
import re
import shutil
import struct
import subprocess
import tempfile
import time
import zipfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from ..core.context import ArtifactUnit, PipelineContext
from ..storage.findings_db import FindingItem, FindingsDB
from .base import BaseInspector, InspectorResult


APK_SIG_BLOCK_MAGIC = b"APK Sig Block 42"
APK_SIG_V2_ID = 0x7109871A
APK_SIG_V3_ID = 0xF05368C0
APK_SIG_V31_ID = 0x1B93AD61


def _parse_cert_with_keytool(cert_bytes: bytes) -> Optional[Dict[str, str]]:
    keytool = shutil.which("keytool")
    if not keytool:
        return None
    tmp_path = None
    try:
        fd, tmp_path = tempfile.mkstemp(suffix=".der")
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
        # Try DER directly first (v2/v3 certs), then PKCS7 DER (v1 .RSA)
        for fmt_cmd in (
            [openssl, "x509", "-inform", "DER", "-noout", "-subject", "-issuer", "-serial", "-dates", "-fingerprint", "-sha256"],
            None,
        ):
            if fmt_cmd:
                p = subprocess.run(fmt_cmd, input=cert_bytes, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, errors="replace", timeout=15)
                if p.returncode == 0 and "subject=" in p.stdout:
                    txt = p.stdout
                    break
            else:
                p1 = subprocess.run([openssl, "pkcs7", "-inform", "DER", "-print_certs"], input=cert_bytes, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=15)
                if p1.returncode != 0 or not p1.stdout:
                    return None
                p2 = subprocess.run(
                    [openssl, "x509", "-noout", "-subject", "-issuer", "-serial", "-dates", "-fingerprint", "-sha256"],
                    input=p1.stdout, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, errors="replace", timeout=15,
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


def _extract_v2_v3_certs(apk_path: Path) -> Tuple[List[str], List[Tuple[str, bytes]]]:
    """Parse APK Signing Block v2/v3 directly from binary ZIP layout and return DER certificates."""
    schemes: List[str] = []
    certs: List[Tuple[str, bytes]] = []
    try:
        size = apk_path.stat().st_size
        with apk_path.open("rb") as f:
            tail_len = min(size, 65536 + 22)
            f.seek(size - tail_len)
            tail = f.read(tail_len)
            eocd_pos = tail.rfind(b"PK\x05\x06")
            if eocd_pos == -1 or eocd_pos + 20 > len(tail):
                return schemes, certs
            cd_offset = struct.unpack_from("<I", tail, eocd_pos + 16)[0]
            if cd_offset < 32 or cd_offset > size:
                return schemes, certs

            f.seek(cd_offset - 24)
            footer = f.read(24)
            if len(footer) != 24 or footer[8:] != APK_SIG_BLOCK_MAGIC:
                return schemes, certs
            block_size = struct.unpack_from("<Q", footer, 0)[0]
            block_start = cd_offset - 8 - block_size
            if block_start < 0 or block_size > 16 * 1024 * 1024:
                return schemes, certs

            f.seek(block_start + 8)
            pairs_bytes = f.read(block_size - 24)

        pos = 0
        while pos + 12 <= len(pairs_bytes):
            pair_len = struct.unpack_from("<Q", pairs_bytes, pos)[0]
            pos += 8
            if pair_len < 4 or pos + pair_len > len(pairs_bytes):
                break
            pair_id = struct.unpack_from("<I", pairs_bytes, pos)[0]
            val = pairs_bytes[pos + 4 : pos + pair_len]
            pos += pair_len

            if pair_id in (APK_SIG_V2_ID, APK_SIG_V3_ID, APK_SIG_V31_ID):
                scheme_name = "v2" if pair_id == APK_SIG_V2_ID else ("v3" if pair_id == APK_SIG_V3_ID else "v3.1")
                schemes.append(scheme_name)
                if len(val) < 4:
                    continue
                signers_len = struct.unpack_from("<I", val, 0)[0]
                sp = 4
                end_s = min(len(val), 4 + signers_len)
                while sp + 4 <= end_s:
                    s_len = struct.unpack_from("<I", val, sp)[0]
                    sp += 4
                    signer = val[sp : sp + s_len]
                    sp += s_len
                    if len(signer) < 4:
                        continue
                    sd_len = struct.unpack_from("<I", signer, 0)[0]
                    sd = signer[4 : 4 + sd_len]
                    if len(sd) < 8:
                        continue
                    dig_len = struct.unpack_from("<I", sd, 0)[0]
                    cp = 4 + dig_len
                    if cp + 4 > len(sd):
                        continue
                    certs_len = struct.unpack_from("<I", sd, cp)[0]
                    cp += 4
                    end_c = min(len(sd), cp + certs_len)
                    while cp + 4 <= end_c:
                        c_len = struct.unpack_from("<I", sd, cp)[0]
                        cp += 4
                        c_der = sd[cp : cp + c_len]
                        cp += c_len
                        if c_der:
                            certs.append((f"APK_Sig_{scheme_name}", c_der))
    except Exception:
        pass
    return schemes, certs


class SigningInspector(BaseInspector):
    name = "signing"
    description = "Inspect APK signing certificates (v1/v2/v3), fingerprints, and signature schemes"
    domains = ["Signing & Integrity"]
    catalog_ids = ["SIG-001", "SIG-002", "SIG-003", "SIG-004", "SIG-005", "SIG-006", "SIG-007"]

    def _emit_cert_findings(
        self, uid: str, label: str, cert_bytes: bytes, findings: List[FindingItem], parsed_certs: List[Dict[str, str]]
    ) -> None:
        cinfo = _parse_cert_with_keytool(cert_bytes) or _parse_cert_with_openssl(cert_bytes)
        if not cinfo:
            return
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

            v1_certs: List[str] = []
            parsed_certs: List[Dict[str, str]] = []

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
                        self._emit_cert_findings(unit.unit_id, nm, zf.read(nm), findings, parsed_certs)

            v23_schemes, v23_certs = _extract_v2_v3_certs(src)
            if not v1_certs and v23_certs:
                for idx, (label, der_bytes) in enumerate(v23_certs, start=1):
                    lbl = f"{label}_cert{idx}"
                    findings.append(FindingItem(
                        catalog_id="SIG-001", domain="Signing & Integrity", subdomain="Certificates",
                        unit_id=unit.unit_id, layer="apk_zip", title=f"Signature ({label})",
                        value=lbl, file_path=str(src),
                    ))
                    self._emit_cert_findings(unit.unit_id, lbl, der_bytes, findings, parsed_certs)

            scheme_desc = f"v1_jar={bool(v1_certs)}, v2_v3_schemes={sorted(set(v23_schemes))}"
            findings.append(FindingItem(
                catalog_id="SIG-007", domain="Signing & Integrity", subdomain="Integrity",
                unit_id=unit.unit_id, layer="apk_zip", title="Signature Schemes",
                value=scheme_desc, file_path=str(src),
                extra={"v1": bool(v1_certs), "v2_v3": sorted(set(v23_schemes))},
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
