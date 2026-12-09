import time
from pathlib import Path
from typing import List

from ..core.context import ArtifactUnit, PipelineContext
from ..storage.findings_db import FindingItem, FindingsDB
from .base import BaseInspector, InspectorResult


class BundleInspector(BaseInspector):
    name = "bundle"
    description = "Correlate Main, Split, and Embedded APKs in the workspace (BND-001..002)"
    domains = ["Bundles & Embedded"]
    catalog_ids = ["BND-001", "BND-002"]
    owned_layers = ["bundle"]

    def run(
        self,
        ctx: PipelineContext,
        db: FindingsDB,
        units: List[ArtifactUnit],
        profile: str,
    ) -> InspectorResult:
        t0 = time.time()
        findings: List[FindingItem] = []

        for u in units:
            src_size = 0
            try:
                p = Path(u.source_path)
                if p.is_file():
                    src_size = p.stat().st_size
            except OSError:
                pass

            findings.append(FindingItem(
                catalog_id="BND-001", domain="Bundles & Embedded", subdomain="Structure",
                unit_id=u.unit_id, layer="bundle", title=f"{u.role} (depth={u.depth})",
                value=u.name, file_path=u.source_path,
                extra={"role": u.role, "depth": u.depth, "decode_dir": u.decode_dir},
            ))
            findings.append(FindingItem(
                catalog_id="BND-002", domain="Bundles & Embedded", subdomain="Integrity",
                unit_id=u.unit_id, layer="bundle", title="APK SHA256 & Size",
                value=f"sha256={u.sha256} | size={src_size}", file_path=u.source_path,
                extra={"sha256": u.sha256, "size_bytes": src_size},
            ))

        inserted = db.insert_findings(findings)
        return InspectorResult(
            name=self.name,
            status="COMPLETED",
            duration_sec=round(time.time() - t0, 3),
            findings_count=inserted,
            summary={"units_total": len(units)},
        )
