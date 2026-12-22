"""Pure-Python ASN.1 DER X.509 certificate & APK Signing Block (v2/v3/v3.1) parser."""

import base64
import hashlib
import os
import re
import shutil
import struct
import subprocess
import tempfile
from pathlib import Path
from typing import Dict, List, Optional, Tuple


APK_SIG_BLOCK_MAGIC = b"APK Sig Block 42"
APK_SIG_V2_ID = 0x7109871A
APK_SIG_V3_ID = 0xF05368C0
APK_SIG_V31_ID = 0x1B93AD61
PEM_CERT_RE = re.compile(r"-----BEGIN CERTIFICATE-----\s*(.*?)\s*-----END CERTIFICATE-----", re.DOTALL)

OID_NAMES = {
    (2, 5, 4, 3): "CN",
    (2, 5, 4, 6): "C",
    (2, 5, 4, 7): "L",
    (2, 5, 4, 8): "ST",
    (2, 5, 4, 10): "O",
    (2, 5, 4, 11): "OU",
    (1, 2, 840, 113549, 1, 9, 1): "EMAIL",
}


def _read_tlv(buf: bytes, off: int):
    if off >= len(buf):
        return None, b"", off
    tag = buf[off]
    off += 1
    if off >= len(buf):
        return None, b"", off
    lb = buf[off]
    off += 1
    if lb & 0x80:
        num = lb & 0x7F
        if num == 0 or off + num > len(buf):
            return None, b"", off
        length = int.from_bytes(buf[off : off + num], "big")
        off += num
    else:
        length = lb
    if off + length > len(buf):
        return None, b"", len(buf)
    return tag, buf[off : off + length], off + length


def _decode_oid(raw: bytes) -> tuple:
    if not raw:
        return ()
    out = [raw[0] // 40, raw[0] % 40]
    val = 0
    for b in raw[1:]:
        val = (val << 7) | (b & 0x7F)
        if not (b & 0x80):
            out.append(val)
            val = 0
    return tuple(out)


def _parse_rdn_seq(seq_bytes: bytes) -> str:
    parts = []
    pos = 0
    while pos < len(seq_bytes):
        tag, rdn_set, pos = _read_tlv(seq_bytes, pos)
        if tag is None:
            break
        spos = 0
        while spos < len(rdn_set):
            t2, atv, spos = _read_tlv(rdn_set, spos)
            if t2 != 0x30:
                continue
            ot, ob, p2 = _read_tlv(atv, 0)
            _vt, vb, _ = _read_tlv(atv, p2)
            if ot == 0x06 and vb:
                key = OID_NAMES.get(_decode_oid(ob), ".".join(map(str, _decode_oid(ob))))
                parts.append(f"{key}={vb.decode('utf-8', errors='replace')}")
    return ", ".join(parts)


def parse_cert_pure_python(cert_bytes: bytes) -> Optional[Dict[str, str]]:
    """Minimal pure-Python ASN.1 DER X.509 parser (raw DER and PKCS#7-wrapped DER)."""
    def _try_x509(buf: bytes) -> Optional[Dict[str, str]]:
        t, cert_body, cert_end = _read_tlv(buf, 0)
        if t != 0x30 or cert_end <= 0:
            return None
        t_tbs, tbs, _ = _read_tlv(cert_body, 0)
        if t_tbs != 0x30:
            return None
        pos = 0
        t0, _v0, nxt = _read_tlv(tbs, pos)
        if t0 == 0xA0:
            pos = nxt
        t_ser, ser_b, pos = _read_tlv(tbs, pos)
        if t_ser != 0x02:
            return None
        _t_alg, _alg_b, pos = _read_tlv(tbs, pos)
        t_iss, iss_b, pos = _read_tlv(tbs, pos)
        t_val, val_b, pos = _read_tlv(tbs, pos)
        t_sub, sub_b, pos = _read_tlv(tbs, pos)
        if t_iss != 0x30 or t_val != 0x30 or t_sub != 0x30:
            return None
        vpos = 0
        _, nb_b, vpos = _read_tlv(val_b, vpos)
        _, na_b, _ = _read_tlv(val_b, vpos)
        cert_der = buf[:cert_end]
        return {
            "subject": _parse_rdn_seq(sub_b),
            "issuer": _parse_rdn_seq(iss_b),
            "serial": ser_b.hex(),
            "valid_from": nb_b.decode("ascii", errors="ignore"),
            "valid_until": na_b.decode("ascii", errors="ignore"),
            "sha1": ":".join(f"{b:02X}" for b in hashlib.sha1(cert_der).digest()),
            "sha256": ":".join(f"{b:02X}" for b in hashlib.sha256(cert_der).digest()),
            "sig_alg": "",
            "key_info": "",
            "verification_status": "presence_only",
        }

    direct = _try_x509(cert_bytes)
    if direct and (direct["subject"] or direct["issuer"]):
        return direct
    idx = cert_bytes.find(b"\xa0\x03\x02\x01\x02")
    if idx > 4:
        for back in range(max(0, idx - 12), idx):
            if cert_bytes[back] == 0x30:
                res = _try_x509(cert_bytes[back:])
                if res and (res["subject"] or res["issuer"]):
                    return res
    return None


def parse_cert_with_keytool(cert_bytes: bytes) -> Optional[Dict[str, str]]:
    keytool = shutil.which("keytool")
    if not keytool:
        return None
    tmp_path = None
    try:
        fd, tmp_path = tempfile.mkstemp(suffix=".der")
        os.write(fd, cert_bytes)
        os.close(fd)
        proc = subprocess.run(
            [keytool, "-J-Duser.language=en", "-J-Duser.country=US", "-printcert", "-file", tmp_path],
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
            "verification_status": "presence_only",
        }
    except Exception:
        return None
    finally:
        if tmp_path and os.path.exists(tmp_path):
            try:
                os.unlink(tmp_path)
            except OSError:
                pass


def _parse_der_x509_with_openssl(openssl: str, der_bytes: bytes) -> Optional[Dict[str, str]]:
    p = subprocess.run(
        [openssl, "x509", "-inform", "DER", "-noout", "-subject", "-issuer", "-serial", "-dates", "-text"],
        input=der_bytes, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=15,
    )
    if p.returncode != 0:
        return None
    txt = p.stdout.decode("utf-8", errors="replace")
    if "subject=" not in txt:
        return None

    def _rx(pat: str) -> str:
        m = re.search(pat, txt, re.MULTILINE)
        return m.group(1).strip() if m else ""

    pub_alg = _rx(r"^\s*Public Key Algorithm:\s*(.+)$")
    pub_sz = _rx(r"^\s*Public-Key:\s*\((.+?)\)")
    key_info = f"{pub_alg} ({pub_sz})".strip() if (pub_alg and pub_sz) else (pub_alg or pub_sz)
    return {
        "subject": _rx(r"^subject=(.+)$"),
        "issuer": _rx(r"^issuer=(.+)$"),
        "serial": _rx(r"^serial=(.+)$"),
        "valid_from": _rx(r"^notBefore=(.+)$"),
        "valid_until": _rx(r"^notAfter=(.+)$"),
        "sha1": ":".join(f"{b:02X}" for b in hashlib.sha1(der_bytes).digest()),
        "sha256": ":".join(f"{b:02X}" for b in hashlib.sha256(der_bytes).digest()),
        "sig_alg": _rx(r"^\s*Signature Algorithm:\s*(.+)$"),
        "key_info": key_info,
        "verification_status": "presence_only",
    }


def parse_certs_with_openssl(cert_bytes: bytes) -> List[Dict[str, str]]:
    openssl = shutil.which("openssl")
    if not openssl:
        return []
    out: List[Dict[str, str]] = []
    try:
        direct = _parse_der_x509_with_openssl(openssl, cert_bytes)
        if direct:
            return [direct]
        p1 = subprocess.run(
            [openssl, "pkcs7", "-inform", "DER", "-print_certs"],
            input=cert_bytes, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=15,
        )
        if p1.returncode != 0 or not p1.stdout:
            return []
        pem_txt = p1.stdout.decode("utf-8", errors="replace")
        for b64_blk in PEM_CERT_RE.findall(pem_txt):
            try:
                der = base64.b64decode(b64_blk)
            except Exception:
                continue
            info = _parse_der_x509_with_openssl(openssl, der)
            if info:
                out.append(info)
    except Exception:
        return []
    return out


def parse_cert_bytes(cert_bytes: bytes) -> List[Dict[str, str]]:
    """Parse X.509 cert bytes via keytool -> openssl -> pure-Python ASN.1 DER fallback."""
    kt = parse_cert_with_keytool(cert_bytes)
    if kt:
        return [kt]
    os_certs = parse_certs_with_openssl(cert_bytes)
    if os_certs:
        return os_certs
    py_c = parse_cert_pure_python(cert_bytes)
    return [py_c] if py_c else []


def extract_v2_v3_certs(apk_path: Path) -> Tuple[List[str], List[Tuple[str, bytes]]]:
    """Parse APK Signing Block v2/v3/v3.1 directly from ZIP layout and return DER certificates."""
    schemes: List[str] = []
    certs: List[Tuple[str, bytes]] = []
    try:
        if apk_path.is_symlink() or not apk_path.is_file():
            return schemes, certs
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
            if block_start < 0 or block_size < 24 or block_size > 16 * 1024 * 1024:
                return schemes, certs

            f.seek(block_start)
            hdr_raw = f.read(8)
            if len(hdr_raw) != 8 or struct.unpack_from("<Q", hdr_raw, 0)[0] != block_size:
                return schemes, certs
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
