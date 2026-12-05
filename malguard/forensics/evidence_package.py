"""Case evidence-package export: a verifiable ZIP of an investigation case.

Builds the ``MalGuard_Case_Export`` archive described in Phase 2:

* ``case_metadata.json``        -- case identity, status, linked analyses
* ``reports/*.pdf``             -- one PDF per linked analysis (report generator)
* ``intelligence/iocs.json``    -- IOCs extracted from persistent SI evidence
* ``intelligence/iocs.csv``     -- same IOCs as CSV
* ``intelligence/threat_intelligence.stix.json`` -- STIX 2.1 bundle
* ``evidence/security_evidence.json`` -- normalized SI evidence per analysis
* ``evidence/custody_ledger.json``    -- replay of durable case actions with an
  export-time hash chain (not a pre-existing historical custody record)
* ``manifest.json``             -- SHA-256 and size for every artifact except itself

Safety rules:

* Original uploaded malware binaries are never included (they are deleted after
  analysis by default and are not part of the case record).
* ZIP member names are server-generated and checked for traversal; no
  caller-controlled string ever becomes an archive path.
* Ownership is enforced before any case data is read.
* The build happens in a temporary directory that is removed afterwards.
* After zipping, every manifest entry is re-hashed against the packaged bytes
  so the package can be independently verified.
* Custody events are replayed from persisted case timeline rows: no case
  creation, linking or export action is invented at export time. The hash chain
  itself is generated for this export, and the packaged payload says so.
"""

from __future__ import annotations

import csv
import hashlib
import io
import json
import re
import tempfile
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from malguard.api.analysis_store import analysis_store
from malguard.common.utils.logger import get_logger
from malguard.db.models.case import CaseTimelineEvent, InvestigationCase
from malguard.db.session import session_scope
from malguard.forensics.case_store import case_store
from malguard.report.generator import report_generator
from malguard.security.access_control import Principal
from malguard.security_intelligence.provenance import ChainOfCustodyLedger
from malguard.security_intelligence.stix import (
    STIXBuilder,
    STIXValidator,
)

logger = get_logger("evidence_package")

_EXPORT_ROOT = "MalGuard_Case_Export"
#: Hard cap on IOC rows packaged, so a case with many linked analyses cannot
#: produce an unbounded export.
MAX_IOCS = 500
#: Hard cap on evidence rows packaged per analysis.
MAX_EVIDENCE_PER_ANALYSIS = 500

#: Characters allowed in a ZIP member name segment: server-generated ids and
#: safe constants only.
_SAFE_NAME = re.compile(r"^[A-Za-z0-9._-]+$")

CUSTODY_SOURCE = "case_timeline_events"
CUSTODY_LIMITATIONS = (
    "Only actions already persisted in case timeline events are included; "
    "no historical custody events are reconstructed.",
    "The SHA-256 hash chain is computed at export time from those durable "
    "events; the chain itself is not a persisted custody record.",
)


def _safe_member(name: str) -> str:
    """Return a ZIP member name, raising if it would escape the archive root."""
    # Normalise separators and reject anything that climbs or is absolute.
    normalized = name.replace("\\", "/")
    if normalized.startswith("/") or ".." in normalized.split("/"):
        raise ValueError(f"unsafe archive member name: {name!r}")
    parts = normalized.split("/")
    if any(part == "" or part in (".", "..") or not _SAFE_NAME.match(part) for part in parts):
        raise ValueError(f"unsafe archive member name: {name!r}")
    return normalized


def _sha256_of_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _si_evidence_for_analysis(analysis_id: str) -> list[dict[str, Any]]:
    """Return the normalized SI evidence rows for one analysis, bounded."""
    page = analysis_store.list_evidence(analysis_id, limit=MAX_EVIDENCE_PER_ANALYSIS, offset=0)
    if not page:
        return []
    return list(page.get("items") or [])


def _extract_iocs(evidence_rows: list[dict[str, Any]], analysis_id: str) -> list[dict[str, Any]]:
    """Pull IOC-shaped observations out of normalized evidence.

    An IOC is an evidence row carrying an ``indicator_type`` and
    ``indicator_value``. Nothing is fabricated: rows without both are skipped.
    """
    iocs: list[dict[str, Any]] = []
    seen: set[tuple[str, str, str]] = set()
    for ev in evidence_rows:
        itype = ev.get("indicator_type")
        value = ev.get("indicator_value")
        if not itype or not value:
            continue
        key = (itype, value, analysis_id)
        if key in seen:
            continue
        seen.add(key)
        iocs.append(
            {
                "indicator_type": itype,
                "indicator_value": value,
                "source_analysis": analysis_id,
                "engine": ev.get("engine"),
                "finding_type": ev.get("finding_type"),
                "severity": ev.get("severity"),
                "source_reference": ev.get("source_reference"),
                "observed_at": ev.get("observed_at"),
                "evidence_id": ev.get("evidence_id"),
            }
        )
    return iocs


def _build_custody(db: Session, row: InvestigationCase, exported_at: str) -> dict[str, Any]:
    """Replay persisted case actions as a custody ledger for this export.

    Every event comes from a ``CaseTimelineEvent`` row: the action, actor and
    timestamp are the recorded ones. Only the hash chain is generated here.
    """
    events = db.execute(
        select(CaseTimelineEvent)
        .where(CaseTimelineEvent.case_id == row.id)
        .order_by(CaseTimelineEvent.created_at, CaseTimelineEvent.id)
    ).scalars().all()
    ledger = ChainOfCustodyLedger(case_id=row.case_number)
    for ev in events:
        ledger.add_event(
            evidence_id=None,
            actor=ev.actor or "unknown",
            action=ev.event_type,
            input_reference=ev.reference_id,
            timestamp=ev.created_at.isoformat() if ev.created_at else "unknown",
        )
    verification = ledger.verify_chain()
    return {
        "case_id": row.case_number,
        "source": CUSTODY_SOURCE,
        "generated_at": exported_at,
        "limitations": list(CUSTODY_LIMITATIONS),
        "chain_valid": verification["valid"],
        "event_count": verification["event_count"],
        "tampered_events": verification["tampered_events"],
        "broken_links": verification["broken_links"],
        "events": ledger.to_dict()["events"],
    }


class EvidencePackageBuilder:
    """Builds and verifies a case evidence-package ZIP."""

    def __init__(self) -> None:
        self._tmp: Path | None = None
        self._root: Path | None = None

    def build(
        self,
        case_id: str,
        owner: Principal | None,
    ) -> dict[str, Any]:
        """Build the evidence package for ``case_id``.

        Returns a dict with ``zip_path``, ``manifest`` and ``case`` metadata.
        Raises ``KeyError`` when the case is not visible to ``owner``.
        """
        with session_scope() as db:
            row = case_store._row_for_owner(db, case_id, owner)  # type: ignore[attr-defined]
            if row is None:
                raise KeyError(f"no such case: {case_id}")

            self._tmp = Path(tempfile.mkdtemp(prefix="malguard_export_"))
            self._root = self._tmp / _EXPORT_ROOT
            self._root.mkdir(parents=True, exist_ok=True)

            try:
                return self._assemble(db, row, owner)
            except Exception:
                self._cleanup()
                raise

    def _assemble(
        self,
        db: Session,
        row: InvestigationCase,
        owner: Principal | None,
    ) -> dict[str, Any]:
        exported_at = _utc_now_iso()

        # ---- case metadata ------------------------------------------------
        analysis_ids = [link.analysis_id for link in (row.analyses or [])]
        metadata = {
            "case_id": row.case_number,
            "case_number": row.case_number,
            "title": row.title,
            "description": row.description or "",
            "status": row.status,
            "created_at": row.created_at.isoformat() if row.created_at else "",
            "exported_at": exported_at,
            "linked_analyses": analysis_ids,
            "owner": row.owner_username,
        }
        self._write_text("case_metadata.json", json.dumps(metadata, indent=2))

        # ---- PDF reports --------------------------------------------------
        reports_dir = self._root / "reports"
        reports_dir.mkdir(exist_ok=True)
        report_entries: list[dict[str, Any]] = []
        for analysis_id in analysis_ids:
            try:
                result = analysis_store.get(analysis_id)
            except Exception:  # pragma: no cover - defensive
                logger.exception("could not read analysis %s for export", analysis_id)
                continue
            if result is None:
                continue
            pdf_name = f"analysis_{analysis_id}.pdf"
            pdf_path = reports_dir / _safe_member(pdf_name)
            try:
                report_generator.generate_pdf(result, output_path=pdf_path)
                report_entries.append(
                    {
                        "analysis_id": analysis_id,
                        "file_name": result.file_name,
                        "path": f"reports/{pdf_name}",
                    }
                )
            except Exception:  # pragma: no cover - PDF generation is best-effort
                logger.exception("report generation failed for %s", analysis_id)

        # ---- intelligence: IOCs -------------------------------------------
        all_iocs: list[dict[str, Any]] = []
        per_analysis_evidence: dict[str, list[dict[str, Any]]] = {}
        for analysis_id in analysis_ids:
            rows = _si_evidence_for_analysis(analysis_id)
            per_analysis_evidence[analysis_id] = rows
            all_iocs.extend(_extract_iocs(rows, analysis_id))
        all_iocs = all_iocs[:MAX_IOCS]

        intelligence_dir = self._root / "intelligence"
        intelligence_dir.mkdir(exist_ok=True)
        self._write_text(
            "intelligence/iocs.json",
            json.dumps({"count": len(all_iocs), "iocs": all_iocs}, indent=2),
        )
        self._write_iocs_csv(all_iocs)

        # ---- intelligence: STIX bundle ------------------------------------
        stix_bundle = self._build_stix_bundle(row, analysis_ids, per_analysis_evidence, all_iocs)
        self._write_text(
            "intelligence/threat_intelligence.stix.json",
            json.dumps(stix_bundle, indent=2),
        )

        # ---- evidence: security evidence ----------------------------------
        evidence_dir = self._root / "evidence"
        evidence_dir.mkdir(exist_ok=True)
        security_evidence = {
            "case_id": row.case_number,
            "analyses": {
                aid: {
                    "evidence_count": len(rows),
                    "evidence": rows[:MAX_EVIDENCE_PER_ANALYSIS],
                }
                for aid, rows in per_analysis_evidence.items()
            },
        }
        self._write_text(
            "evidence/security_evidence.json",
            json.dumps(security_evidence, indent=2),
        )

        # ---- intelligence: attribution/campaign ---------------------------
        try:
            from malguard.forensics.attribution import attribution_store

            attribution_payload = {
                "case_id": row.case_number,
                "analyses": {},
            }
            for aid in analysis_ids:
                try:
                    current = attribution_store.get_current(aid)
                    current["reviews"] = attribution_store.list_reviews(aid)
                    attribution_payload["analyses"][aid] = current
                except Exception:
                    logger.exception("attribution export failed for %s", aid)
            self._write_text(
                "intelligence/attribution.json",
                json.dumps(attribution_payload, indent=2),
            )
        except Exception:
            logger.exception("attribution export failed for case %s", row.case_number)

        # ---- evidence: custody ledger -------------------------------------
        custody = _build_custody(db, row, exported_at)
        self._write_text("evidence/custody_ledger.json", json.dumps(custody, indent=2))

        # ---- manifest ------------------------------------------------------
        manifest = self._build_manifest()
        self._write_text("manifest.json", json.dumps(manifest, indent=2))

        # ---- zip -----------------------------------------------------------
        zip_path = self._tmp / "MalGuard_Case_Export.zip"
        with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as zf:
            for member, data in self._iter_artifacts():
                zf.writestr(member, data)

        # ---- verify manifest hashes against packaged bytes -----------------
        packaged = self._read_packaged(zip_path)
        mismatches: list[str] = []
        for entry in manifest:
            rel = entry["relative_path"]
            if rel not in packaged:
                mismatches.append(rel)
                continue
            actual = _sha256_of_bytes(packaged[rel])
            if actual != entry["sha256"]:
                mismatches.append(rel)
        if mismatches:
            raise RuntimeError(f"manifest hash mismatch for: {mismatches}")

        return {
            "zip_path": str(zip_path),
            "manifest": manifest,
            "case": metadata,
            "custody_chain_valid": custody["chain_valid"],
            "custody_source": CUSTODY_SOURCE,
            "custody_limitations": list(CUSTODY_LIMITATIONS),
        }

    # ---------------------------------------------------------------- internals

    def _build_stix_bundle(
        self,
        row: InvestigationCase,
        analysis_ids: list[str],
        per_analysis_evidence: dict[str, list[dict[str, Any]]],
        iocs: list[dict[str, Any]],
    ) -> dict[str, Any]:
        builder = STIXBuilder(organization_name="MalGuard", marking="amber")
        builder.add_identity()

        file_refs: list[str] = []
        indicator_refs: list[str] = []
        attack_refs: list[str] = []

        # One file SCO per linked analysis (hash only, never the binary).
        for analysis_id in analysis_ids:
            try:
                result = analysis_store.get(analysis_id)
            except Exception:
                continue
            if result is None or not result.sha256:
                continue
            ref = builder.add_file(
                sha256=result.sha256,
                file_name=result.file_name,
                file_size=result.file_size,
            )
            file_refs.append(ref)

        # IOCs as indicators (only when a pattern can be formed from evidence).
        for ioc in iocs:
            itype = ioc.get("indicator_type")
            value = ioc.get("indicator_value")
            if not value:
                continue
            if itype == "ipv4":
                pattern = f"[ipv4-addr:value = '{value}']"
            elif itype == "domain":
                pattern = f"[domain-name:value = '{value}']"
            elif itype == "url":
                pattern = f"[url:value = '{value}']"
            elif itype in ("sha256", "sha1", "md5"):
                algo = itype.upper().replace("MD5", "MD5")
                pattern = f"[file:hashes.{algo} = '{value}']"
            else:
                continue
            ref = builder.add_indicator(pattern=pattern, pattern_type="stix")
            indicator_refs.append(ref)

        # ATT&CK techniques from evidence (only explicit technique ids).
        seen_techniques: set[str] = set()
        for rows in per_analysis_evidence.values():
            for ev in rows:
                tid = ev.get("attck_technique_id")
                if tid and tid not in seen_techniques:
                    seen_techniques.add(tid)
                    ref = builder.add_attack_pattern(
                        name=ev.get("description") or tid,
                        external_id=tid,
                    )
                    attack_refs.append(ref)

        # Relationships: analysis -> indicators, indicators -> ATT&CK.
        for ref in indicator_refs:
            for fref in file_refs:
                builder.add_relationship(
                    source_ref=ref, target_ref=fref, relationship_type="indicates"
                )
        for aref in attack_refs:
            for iref in indicator_refs:
                builder.add_relationship(
                    source_ref=iref,
                    target_ref=aref,
                    relationship_type="related-to",
                )

        # Analyst notes as STIX notes.
        for note_text in (row.notes or []):
            content = getattr(note_text, "content", str(note_text))
            builder.add_note(abstract=content[:200], content=content)

        builder.add_report(name=f"MalGuard Case {row.case_number}")

        bundle = builder.build()
        validator = STIXValidator()
        result = validator.validate_bundle(bundle)
        if not result.valid:
            logger.warning(
                "STIX bundle for case %s failed validation: %s",
                row.case_number,
                result.errors,
            )
        return bundle

    def _write_iocs_csv(self, iocs: list[dict[str, Any]]) -> None:
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(
            [
                "indicator_type",
                "indicator_value",
                "source_analysis",
                "engine",
                "finding_type",
                "severity",
                "source_reference",
                "observed_at",
                "evidence_id",
            ]
        )
        for ioc in iocs:
            writer.writerow(
                [
                    ioc.get("indicator_type", ""),
                    ioc.get("indicator_value", ""),
                    ioc.get("source_analysis", ""),
                    ioc.get("engine") or "",
                    ioc.get("finding_type") or "",
                    ioc.get("severity") or "",
                    ioc.get("source_reference") or "",
                    ioc.get("observed_at") or "",
                    ioc.get("evidence_id") or "",
                ]
            )
        self._write_text("intelligence/iocs.csv", buf.getvalue())

    def _write_text(self, relative_path: str, content: str) -> None:
        member = _safe_member(relative_path)
        path = self._root / member
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")

    def _iter_artifacts(self) -> list[tuple[str, bytes]]:
        """Yield (archive_member, bytes) for every artifact to package."""
        artifacts: list[tuple[str, bytes]] = []
        for path in sorted(self._root.rglob("*")):
            if not path.is_file():
                continue
            rel = path.relative_to(self._root).as_posix()
            # Archive members carry the export-root prefix so the package
            # unpacks into a single top-level directory.
            member = f"{_EXPORT_ROOT}/{rel}"
            artifacts.append((_safe_member(member), path.read_bytes()))
        return artifacts

    def _build_manifest(self) -> list[dict[str, Any]]:
        manifest: list[dict[str, Any]] = []
        for member, data in self._iter_artifacts():
            # The manifest does not hash itself (avoids a self-referencing
            # hash), but the file is still packaged in the archive.
            if member == f"{_EXPORT_ROOT}/manifest.json":
                continue
            manifest.append(
                {
                    "relative_path": member,
                    "sha256": _sha256_of_bytes(data),
                    "size": len(data),
                    "artifact_type": self._artifact_type(member),
                }
            )
        manifest.sort(key=lambda e: e["relative_path"])
        return manifest

    @staticmethod
    def _artifact_type(member: str) -> str:
        if member.endswith(".pdf"):
            return "pdf_report"
        if member.endswith(".json"):
            return "json"
        if member.endswith(".csv"):
            return "csv"
        return "file"

    def _read_packaged(self, zip_path: Path) -> dict[str, bytes]:
        packaged: dict[str, bytes] = {}
        with zipfile.ZipFile(zip_path, "r") as zf:
            for name in zf.namelist():
                if name == "manifest.json":
                    continue
                packaged[name] = zf.read(name)
        return packaged

    def _cleanup(self) -> None:
        if self._tmp is None:
            return
        import shutil

        shutil.rmtree(self._tmp, ignore_errors=True)
        self._tmp = None
        self._root = None


evidence_package = EvidencePackageBuilder()
