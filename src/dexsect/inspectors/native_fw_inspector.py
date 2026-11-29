import json
import struct
import time
from pathlib import Path
from typing import Any, Dict, List, Set

from ..core.context import ArtifactUnit, PipelineContext
from ..parsers.elf import ELF_MAGIC, parse_elf
from ..storage.findings_db import FindingItem, FindingsDB
from .base import BaseInspector, InspectorResult


PT_GNU_STACK = 0x6474E551
PT_GNU_RELRO = 0x6474E552
PF_X = 0x1


def _inspect_elf_hardening(so_path: Path) -> Dict[str, Any]:
    out = {"nx": None, "relro": False, "pie": None, "stripped": None}
    try:
        data = so_path.read_bytes()
        if len(data) < 64 or data[:4] != ELF_MAGIC:
            return out
        ei_class, ei_data = data[4], data[5]
        is_64 = ei_class == 2
        endian = "<" if ei_data == 1 else ">"

        if is_64:
            e_type, _, _, _, e_phoff, e_shoff, _, _, e_phentsize, e_phnum, _, e_shnum, _ = struct.unpack(
                endian + "HHIQQQIHHHHHH", data[16:64]
            )
            ph_fmt = endian + "IIQQQQQQ"
        else:
            e_type, _, _, _, e_phoff, e_shoff, _, _, e_phentsize, e_phnum, _, e_shnum, _ = struct.unpack(
                endian + "HHIIIIIHHHHHH", data[16:52]
            )
            ph_fmt = endian + "IIIIIIII"

        out["pie"] = (e_type == 3)  # ET_DYN
        out["stripped"] = (e_shoff == 0 or e_shnum == 0)

        ph_sz = struct.calcsize(ph_fmt)
        if e_phoff > 0 and e_phentsize >= ph_sz:
            for i in range(e_phnum):
                off = e_phoff + i * e_phentsize
                if off + ph_sz > len(data):
                    break
                fields = struct.unpack(ph_fmt, data[off : off + ph_sz])
                p_type = fields[0]
                p_flags = fields[1] if is_64 else fields[6]
                if p_type == PT_GNU_STACK:
                    out["nx"] = not bool(p_flags & PF_X)
                elif p_type == PT_GNU_RELRO:
                    out["relro"] = True
    except Exception:
        pass
    return out


class NativeFwInspector(BaseInspector):
    name = "native_fw"
    description = "Inspect ELF hardening, JNI cross-refs, and unpacked framework artifacts"
    domains = ["Native Libraries", "Frameworks"]
    catalog_ids = [
        "NAT-001", "NAT-002", "NAT-003", "NAT-004", "NAT-005",
        "FLT-001", "RN-001", "UNT-001", "WEB-001", "XAM-001",
    ]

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

        # Load Java native declarations (COD-003) for JNI cross-reference
        java_native_methods: Dict[str, Set[str]] = {}
        for r in db.query_findings(catalog_ids=["COD-003"]):
            cls = r.get("class_name") or ""
            mth = r.get("method_name") or ""
            if cls and mth:
                java_native_methods.setdefault(r["unit_id"], set()).add(f"{cls}.{mth}")

        for unit in units:
            dec = Path(unit.decode_dir) if unit.decode_dir else None
            native_dir = Path(unit.native_dir) if unit.native_dir else None
            fw_dir = Path(unit.frameworks_dir) if unit.frameworks_dir else None

            # 1. Native ELF inspection
            so_candidates: List[Path] = []
            if unit.custom_so_paths:
                so_candidates.extend(Path(p) for p in unit.custom_so_paths if Path(p).is_file())
            elif dec and (dec / "lib").is_dir():
                so_candidates.extend(sorted((dec / "lib").rglob("*.so")))

            jni_matched = 0
            for so_p in so_candidates:
                rel = so_p.relative_to(dec).as_posix() if (dec and so_p.is_relative_to(dec)) else so_p.name
                abi = so_p.parent.name
                elf = parse_elf(so_p)
                hard = _inspect_elf_hardening(so_p)

                findings.append(FindingItem(
                    catalog_id="NAT-001", domain="Native Libraries", subdomain="ELF",
                    unit_id=unit.unit_id, layer="native", title=so_p.name,
                    value=f"{rel} (abi={abi}, size={elf['size_bytes']})", file_path=str(so_p),
                ))
                findings.append(FindingItem(
                    catalog_id="NAT-002", domain="Native Libraries", subdomain="ELF",
                    unit_id=unit.unit_id, layer="native", title=f"ELF Header ({so_p.name})",
                    value=f"{elf['machine']} | {elf['elf_type']} | needed={elf['needed_libs']}",
                    file_path=str(so_p), extra={"needed": elf["needed_libs"], "soname": elf["soname"]},
                ))
                findings.append(FindingItem(
                    catalog_id="NAT-003", domain="Native Libraries", subdomain="Hardening",
                    unit_id=unit.unit_id, layer="native", title=f"ELF Hardening ({so_p.name})",
                    value=f"NX={hard['nx']}, RELRO={hard['relro']}, PIE={hard['pie']}, stripped={hard['stripped']}",
                    file_path=str(so_p), extra=hard,
                ))

                if profile == "deep":
                    for sym in elf["exported_functions"][:500]:
                        findings.append(FindingItem(
                            catalog_id="NAT-004", domain="Native Libraries", subdomain="Symbols",
                            unit_id=unit.unit_id, layer="native", title=f"Export ({so_p.name})",
                            value=sym, file_path=str(so_p),
                        ))

                declared_set = java_native_methods.get(unit.unit_id, set())
                for j in elf["jni_exports"]:
                    dem = j["demangled"]
                    base_sig = dem.split("(", 1)[0]
                    java_match = base_sig in declared_set
                    if java_match:
                        jni_matched += 1
                    findings.append(FindingItem(
                        catalog_id="NAT-005", domain="Native Libraries", subdomain="JNI",
                        unit_id=unit.unit_id, layer="native", title=f"JNI ({so_p.name})",
                        value=f"{dem}  [raw={j['symbol']}, java_match={java_match}]",
                        file_path=str(so_p), extra={"raw": j["symbol"], "java_match": java_match},
                    ))

            # 2. Frameworks inspection from Stage 4 outputs + plan
            for fw in unit.framework_plan:
                ftype = fw.get("framework")
                if ftype == "Flutter":
                    pkgs = []
                    if fw_dir and (fw_dir / "flutter" / "dart_packages.txt").is_file():
                        pkgs = (fw_dir / "flutter" / "dart_packages.txt").read_text(encoding="utf-8", errors="ignore").splitlines()
                    findings.append(FindingItem(
                        catalog_id="FLT-001", domain="Frameworks", subdomain="Flutter",
                        unit_id=unit.unit_id, layer="framework", title="Flutter Metadata",
                        value=f"mode={fw.get('mode')}, dart_packages={len(pkgs)}",
                        extra={"packages_sample": pkgs[:30]},
                    ))
                elif ftype == "ReactNative":
                    for b in fw.get("bundles", []):
                        findings.append(FindingItem(
                            catalog_id="RN-001", domain="Frameworks", subdomain="React Native",
                            unit_id=unit.unit_id, layer="framework", title=b.get("rel_path", "bundle"),
                            value=f"format={b.get('format')}, hermes_version={b.get('hermes_version')}",
                            file_path=b.get("path", ""), extra=b,
                        ))
                elif ftype in ("Unity_IL2CPP", "Unity_Mono"):
                    findings.append(FindingItem(
                        catalog_id="UNT-001", domain="Frameworks", subdomain="Unity",
                        unit_id=unit.unit_id, layer="framework", title=ftype,
                        value=json.dumps(fw.get("metadata_info") or {"dlls": len(fw.get("dll_paths", []))}),
                        extra=fw,
                    ))
                elif ftype == "WebHybrid":
                    findings.append(FindingItem(
                        catalog_id="WEB-001", domain="Frameworks", subdomain="Web Hybrid",
                        unit_id=unit.unit_id, layer="framework", title="Web Directories",
                        value=", ".join(fw.get("web_dirs", [])),
                    ))
                elif ftype == "Xamarin":
                    findings.append(FindingItem(
                        catalog_id="XAM-001", domain="Frameworks", subdomain="Xamarin",
                        unit_id=unit.unit_id, layer="framework", title="Xamarin Assemblies",
                        value=f"dlls={len(fw.get('dll_paths', []))}, blobs={len(fw.get('blobs', []))}",
                    ))

            summary[unit.unit_id] = {"so_inspected": len(so_candidates), "jni_java_matched": jni_matched}

        inserted = db.insert_findings(findings)
        return InspectorResult(
            name=self.name,
            status="COMPLETED",
            duration_sec=round(time.time() - t0, 3),
            findings_count=inserted,
            summary=summary,
        )
