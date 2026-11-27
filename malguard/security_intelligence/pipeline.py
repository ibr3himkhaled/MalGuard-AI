"""Security Intelligence orchestration service.

Runs every applicable analysis engine (YARA, IOC extraction, Mandiant capa,
MITRE ATT&CK mapping, optional MISP enrichment) on a single file, collects the
resulting evidence into a unified :class:`EvidenceStore`, correlates related
observations without double-counting, runs the :class:`ExtendedRiskEngine`, and
produces both Layer-A (model) and Layer-B (security evidence) explanations.

All engines are best-effort: an engine that is unavailable, times out, or is
unsupported for the file type is recorded honestly and never causes the
analysis to fail.
"""

from __future__ import annotations

import hashlib
import json
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from config.settings import settings
from malguard.common.types import MLResult, RiskResult
from malguard.forensics.yara_rules import yara_rule_store
from malguard.security_intelligence.attack import (
    ATTACKDataset,
    ATTACKDatasetLoader,
    ATTACKMapper,
    MappingConfidence,
    generate_navigator_layer,
)
from malguard.security_intelligence.capa import CapaRunner
from malguard.security_intelligence.confidence import ConfidenceAssessor
from malguard.security_intelligence.correlation import EvidenceCorrelator
from malguard.security_intelligence.evidence import EvidenceCollector, EvidenceStore
from malguard.security_intelligence.explanations import (
    ModelExplainer,
    SecurityExplainer,
    SecurityExplanation,
)
from malguard.security_intelligence.ioc import ExtractionSource, IOCExtractor
from malguard.security_intelligence.models import (
    ConfidenceLevel,
    EngineResult,
    EngineStatus,
    Evidence,
    EvidenceSource,
)
from malguard.security_intelligence.risk_engine import (
    ExtendedRiskAssessment,
    ExtendedRiskEngine,
)
from malguard.security_intelligence.stix import STIXValidator
from malguard.security_intelligence.threat_intelligence import MISPService
from malguard.security_intelligence.yara import YaraScanner


@dataclass
class EngineVerdict:
    """Summary of one engine's execution for the analysis."""

    engine: str
    status: str  # EngineStatus value
    evidence_count: int
    error: str | None = None
    runtime_ms: float | None = None


@dataclass
class SecurityIntelligenceResult:
    """Complete security-intelligence outcome for one analysis."""

    analysis_id: str
    file_sha256: str | None = None
    file_type: str | None = None
    engine_verdicts: dict[str, EngineVerdict] = field(default_factory=dict)
    evidence_store: EvidenceStore | None = None
    extended_risk: ExtendedRiskAssessment | None = None
    model_explanation: Any = None
    security_explanation: SecurityExplanation | None = None
    attack_dataset_version: str | None = None
    attack_dataset_digest: str | None = None
    attack_mappings: list[dict[str, Any]] = field(default_factory=list)
    attack_navigator_layer: dict[str, Any] | None = None
    runtime_ms: float | None = None
    limitations: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "analysis_id": self.analysis_id,
            "file_sha256": self.file_sha256,
            "file_type": self.file_type,
            "engine_verdicts": {
                name: {
                    "engine": v.engine,
                    "status": v.status,
                    "evidence_count": v.evidence_count,
                    "error": v.error,
                    "runtime_ms": v.runtime_ms,
                }
                for name, v in self.engine_verdicts.items()
            },
            "evidence": self.evidence_store.to_dict() if self.evidence_store else None,
            "extended_risk": (
                ExtendedRiskEngine().to_dict(self.extended_risk)
                if self.extended_risk
                else None
            ),
            "model_explanation": (
                self.model_explanation.to_dict()
                if self.model_explanation is not None
                else None
            ),
            "security_explanation": (
                self.security_explanation.to_dict()
                if self.security_explanation is not None
                else None
            ),
            "attack_dataset_version": self.attack_dataset_version,
            "attack_dataset_digest": self.attack_dataset_digest,
            "attack_mappings": self.attack_mappings,
            "attack_navigator_layer": self.attack_navigator_layer,
            "runtime_ms": self.runtime_ms,
            "limitations": self.limitations,
        }


class SecurityIntelligenceService:
    """Orchestrates all security-intelligence engines for one analysis.

    The service is intentionally fail-safe: every engine runs in its own
    try/except, and an engine that is unavailable, timed out, or unsupported
    for the file type is recorded honestly without failing the analysis.
    """

    def __init__(self) -> None:
        self.yara_scanner = YaraScanner(
            rule_store=yara_rule_store,
        )
        self.ioc_extractor = IOCExtractor()
        self.capa_runner = CapaRunner()
        self.misp_service = MISPService()
        self.stix_validator = STIXValidator()
        self.risk_engine = ExtendedRiskEngine()
        self.model_explainer = ModelExplainer()
        self.security_explainer = SecurityExplainer()
        # ATT&CK dataset is 50+ MB; load at most once per service instance.
        self._attack_dataset: ATTACKDataset | None = None
        self._attack_dataset_error: str | None = None
        self._attack_dataset_loaded = False
        self._attack_dataset_digest: str | None = None

    def analyze(
        self,
        *,
        analysis_id: str,
        file_sha256: str | None,
        file_type: str | None,
        storage_path: str | None,
        features: dict[str, Any],
        ml_result: MLResult | None,
        baseline_risk_result: RiskResult,
    ) -> SecurityIntelligenceResult:
        """Run all applicable engines and produce a complete intelligence result.

        ``storage_path`` is required for YARA/capa (they scan the file on disk).
        ``features`` and ``ml_result`` come from the existing ML pipeline.
        ``baseline_risk_result`` is the existing RiskEngine output.
        """
        start = time.time()
        store = EvidenceStore(
            analysis_id=analysis_id,
            file_sha256=file_sha256,
        )
        collector = EvidenceCollector(
            analysis_id=analysis_id,
            file_sha256=file_sha256,
        )
        engine_verdicts: dict[str, EngineVerdict] = {}
        limitations: list[str] = []

        # ---- YARA ---------------------------------------------------------
        yara_result = self._run_yara(
            store, collector, storage_path, file_type, file_sha256, analysis_id
        )
        engine_verdicts["yara"] = yara_result
        if yara_result.status == EngineStatus.ERROR.value:
            limitations.append(f"yara: {yara_result.error}")
        elif yara_result.status in (
            EngineStatus.EXTERNAL_SERVICE_UNAVAILABLE.value,
            EngineStatus.DISABLED.value,
        ):
            limitations.append("yara: " + yara_result.status)

        # ---- IOC extraction ----------------------------------------------
        ioc_result = self._run_ioc(
            store, collector, storage_path, file_type, file_sha256, analysis_id
        )
        engine_verdicts["ioc"] = ioc_result
        if ioc_result.status == EngineStatus.ERROR.value:
            limitations.append(f"ioc: {ioc_result.error}")

        # ---- Mandiant capa -----------------------------------------------
        capa_result = self._run_capa(
            store, collector, storage_path, file_type, file_sha256, analysis_id
        )
        engine_verdicts["capa"] = capa_result
        if capa_result.status in (
            EngineStatus.UNSUPPORTED_INPUT.value,
            EngineStatus.EXTERNAL_SERVICE_UNAVAILABLE.value,
            EngineStatus.DISABLED.value,
        ):
            limitations.append(f"capa: {capa_result.status}")
        elif capa_result.status == EngineStatus.ERROR.value:
            limitations.append(f"capa: {capa_result.error}")

        # ---- MITRE ATT&CK mapping ----------------------------------------
        attack_verdict, attack_mappings, attack_layer = self._run_attack(
            store, collector, file_sha256, analysis_id
        )
        engine_verdicts["attck"] = attack_verdict
        if attack_verdict.status in (
            EngineStatus.EXTERNAL_SERVICE_UNAVAILABLE.value,
            EngineStatus.ERROR.value,
        ):
            limitations.append(f"attck: {attack_verdict.error or attack_verdict.status}")

        # ---- MISP enrichment (optional, read-only) ------------------------
        misp_verdict = self._run_misp(store, collector, file_sha256, analysis_id)
        engine_verdicts["misp"] = misp_verdict
        if misp_verdict.status == EngineStatus.ERROR.value:
            limitations.append(f"misp: {misp_verdict.error}")

        # ---- Correlate evidence (group related observations) -------------
        # Correlation links related observations for the confidence assessor
        # and the explanation layer. The risk engine re-correlates the same
        # evidence internally and applies the double-counting guard.
        correlator = EvidenceCorrelator()
        correlator.correlate_by_indicator(store)
        correlator.correlate_by_rule(store)

        # ---- Confidence assessment ---------------------------------------
        assessor = ConfidenceAssessor()
        for ev in store.all():
            assessment = assessor.assess(ev, store)
            ev.confidence = assessment.confidence
            if assessment.basis:
                ev.confidence_basis = assessment.basis

        # ---- Build per-engine results for risk scoring --------------------
        engine_results: dict[str, EngineResult] = {}
        for ev in store.all():
            verdict = engine_verdicts.get(ev.engine)
            status = verdict.status if verdict else EngineStatus.COMPLETED_WITH_FINDINGS.value
            er = engine_results.setdefault(
                ev.engine,
                EngineResult(
                    engine=ev.engine,
                    component=ev.component,
                    status=status,
                ),
            )
            er.evidence.append(ev)

        # ---- Extended risk assessment ------------------------------------
        er = self.risk_engine.assess(
            features=features,
            ml_result=ml_result,
            engine_results=engine_results,
            baseline_risk_result=baseline_risk_result,
        )

        # ---- Model explanation (Layer A) ---------------------------------
        model_explanation = self.model_explainer.explain_ml_result(ml_result)

        # ---- Security evidence explanation (Layer B) ---------------------
        security_explanation = self.security_explainer.explain_findings(
            analysis_id=analysis_id,
            file_sha256=file_sha256,
            evidence_list=store.all(),
            engine_statuses={name: v.status for name, v in engine_verdicts.items()},
        )

        runtime_ms = (time.time() - start) * 1000

        return SecurityIntelligenceResult(
            analysis_id=analysis_id,
            file_sha256=file_sha256,
            file_type=file_type,
            engine_verdicts=engine_verdicts,
            evidence_store=store,
            extended_risk=er,
            model_explanation=model_explanation,
            security_explanation=security_explanation,
            attack_dataset_version=(
                self._attack_dataset.version if self._attack_dataset else None
            ),
            attack_dataset_digest=self._attack_dataset_digest,
            attack_mappings=attack_mappings,
            attack_navigator_layer=attack_layer,
            runtime_ms=round(runtime_ms, 2),
            limitations=limitations,
        )

    # ------------------------------------------------------------------
    # Per-engine runners
    # ------------------------------------------------------------------

    def _run_yara(
        self,
        store: EvidenceStore,
        collector: EvidenceCollector,
        storage_path: str | None,
        file_type: str,
        file_sha256: str | None,
        analysis_id: str,
    ) -> EngineVerdict:
        if not self.yara_scanner.is_available():
            return EngineVerdict(
                engine="yara",
                status=EngineStatus.EXTERNAL_SERVICE_UNAVAILABLE.value,
                evidence_count=0,
                error="YARA engine not installed",
            )
        if storage_path is None:
            return EngineVerdict(
                engine="yara",
                status=EngineStatus.ERROR.value,
                evidence_count=0,
                error="no storage path for YARA analysis",
            )
        try:
            result = self.yara_scanner.scan(
                storage_path,
                analysis_id=analysis_id,
                file_sha256=file_sha256,
                collector=collector,
            )
            scan_result = result["result"]
            evidence = result["evidence"]
            store.add_many(evidence)
            status = EngineStatus(scan_result.get("status", EngineStatus.ERROR.value))
            return EngineVerdict(
                engine="yara",
                status=status.value,
                evidence_count=len(evidence),
                error=scan_result.get("error"),
                runtime_ms=scan_result.get("scan_time_ms"),
            )
        except Exception as exc:  # noqa: BLE001
            return EngineVerdict(
                engine="yara",
                status=EngineStatus.ERROR.value,
                evidence_count=0,
                error=f"{type(exc).__name__}: {exc}",
            )

    def _run_ioc(
        self,
        store: EvidenceStore,
        collector: EvidenceCollector,
        storage_path: str | None,
        file_type: str,
        file_sha256: str | None,
        analysis_id: str,
    ) -> EngineVerdict:
        if storage_path is None:
            return EngineVerdict(
                engine="ioc_extractor",
                status=EngineStatus.ERROR.value,
                evidence_count=0,
                error="no storage path for IOC extraction",
            )
        try:
            source = ExtractionSource(
                analyzer="file_scanner",
                file_path=storage_path,
                file_sha256=file_sha256,
            )
            # Read bounded bytes (first 4 MB) for IOC extraction.
            with open(storage_path, "rb") as fh:
                data = fh.read(4 * 1024 * 1024)
            iocs = self.ioc_extractor.extract_from_bytes(data, source)
            for ioc in iocs:
                # Convert IOC to Evidence.
                from malguard.security_intelligence.models import EvidenceSource

                store.add(
                    Evidence(
                        evidence_id=collector._next_id(),
                        analysis_id=analysis_id,
                        file_sha256=file_sha256,
                        engine="ioc_extractor",
                        component="ioc_extractor",
                        finding_type="ioc_extracted",
                        indicator_type=ioc.indicator_type,
                        indicator_value=ioc.original_value,
                        description=f"Extracted {ioc.indicator_type}: {ioc.original_value}",
                        severity="informational",
                        confidence=ConfidenceLevel.UNVERIFIED,
                        confidence_basis="IOC extracted from file content",
                        source=EvidenceSource.IOC_EXTRACTOR,
                        source_reference=source.file_path,
                        file_offset=ioc.file_offset,
                        tags=["ioc"],
                        raw_evidence_reference=f"ioc:{ioc.indicator_type}:{ioc.normalized_value}",
                    )
                )
            return EngineVerdict(
                engine="ioc_extractor",
                status=EngineStatus.COMPLETED_WITH_FINDINGS.value
                if iocs
                else EngineStatus.COMPLETED_NO_FINDINGS.value,
                evidence_count=len(iocs),
            )
        except Exception as exc:  # noqa: BLE001
            return EngineVerdict(
                engine="ioc_extractor",
                status=EngineStatus.ERROR.value,
                evidence_count=0,
                error=f"{type(exc).__name__}: {exc}",
            )

    def _run_attack(
        self,
        store: EvidenceStore,
        collector: EvidenceCollector,
        file_sha256: str | None,
        analysis_id: str,
    ) -> tuple[EngineVerdict, list[dict[str, Any]], dict[str, Any] | None]:
        """Map capa ATT&CK references to techniques using the pinned dataset.

        Only explicit ATT&CK references carried by capa evidence are mapped.
        No technique is inferred from keywords, categories, or ML score.
        """

        hints_by_technique: dict[str, set[str]] = {}
        for ev in store.all():
            if ev.engine != "capa":
                continue
            hints = [
                tag.split(":", 1)[1]
                for tag in ev.tags
                if tag.startswith("attck:") and tag.split(":", 1)[1]
            ]
            if not hints and ev.attck_technique_id:
                hints = [ev.attck_technique_id]
            for hint in hints:
                hints_by_technique.setdefault(hint, set()).add(ev.evidence_id)

        if not hints_by_technique:
            return (
                EngineVerdict(
                    engine="attck",
                    status=EngineStatus.COMPLETED_NO_FINDINGS.value,
                    evidence_count=0,
                    error=None,
                ),
                [],
                None,
            )

        dataset = self._load_attack_dataset()
        if dataset is None:
            return (
                EngineVerdict(
                    engine="attck",
                    status=EngineStatus.EXTERNAL_SERVICE_UNAVAILABLE.value,
                    evidence_count=0,
                    error=self._attack_dataset_error,
                ),
                [],
                None,
            )

        mapper = ATTACKMapper(dataset)
        evidence_by_id = {ev.evidence_id: ev for ev in store.all()}
        mappings_out: list[dict[str, Any]] = []
        added = 0

        for technique_id, evidence_ids in sorted(hints_by_technique.items()):
            first_id = sorted(evidence_ids)[0]
            first_ev = evidence_by_id[first_id]
            mapped = mapper.map_evidence(
                evidence_id=first_id,
                evidence_description=first_ev.description,
                technique_hints=[technique_id],
                confidence=MappingConfidence.STRONG_STATIC,
                rationale=(
                    f"capa capability '{first_ev.matched_rule}' cites "
                    f"{technique_id}; mapping inherited from capa's own reference"
                ),
                limitations=[
                    "capa capability indicates software behavior, which may be legitimate",
                    "static analysis only; execution not observed",
                ],
            )
            if not mapped:
                continue
            mapping = mapped[0]
            mapping.evidence_ids = sorted(evidence_ids)
            mappings_out.append(mapping.to_dict())
            url = f"https://attack.mitre.org/techniques/{mapping.technique_id}/"
            store.add(
                Evidence(
                    evidence_id=collector._next_id(),
                    analysis_id=analysis_id,
                    file_sha256=file_sha256,
                    engine="attck",
                    component="attack_mapper",
                    finding_type="attck_mapping",
                    description=(
                        f"{mapping.technique_id} {mapping.technique_name}"
                        + (f" ({mapping.tactic})" if mapping.tactic else "")
                    ),
                    severity="informational",
                    confidence=ConfidenceLevel.UNVERIFIED,
                    confidence_basis="mapped from an explicit capa ATT&CK reference",
                    source=EvidenceSource.ATTACK_DATASET,
                    source_reference=url,
                    external_reference=url,
                    attck_technique_id=mapping.technique_id,
                    limitations=list(mapping.limitations),
                    tags=["attck"] + ([mapping.tactic] if mapping.tactic else []),
                    raw_evidence_reference=f"attck:{mapping.technique_id}",
                    related_evidence_ids=list(mapping.evidence_ids),
                )
            )
            added += 1

        layer = generate_navigator_layer(mapper, analysis_id)
        status = (
            EngineStatus.COMPLETED_WITH_FINDINGS
            if added
            else EngineStatus.COMPLETED_NO_FINDINGS
        )
        return (
            EngineVerdict(
                engine="attck",
                status=status.value,
                evidence_count=added,
                error=None,
            ),
            mappings_out,
            layer,
        )

    def _load_attack_dataset(self) -> ATTACKDataset | None:
        """Load and pin the ATT&CK dataset once per service instance."""
        if self._attack_dataset_loaded:
            return self._attack_dataset
        self._attack_dataset_loaded = True

        configured = (settings.attack_dataset_path or "").strip()
        if configured:
            path = Path(configured)
        else:
            path = (
                Path(__file__).resolve().parents[2]
                / "experiments"
                / "security_intelligence"
                / "operational_verification"
                / "enterprise-attack.json"
            )
        if not path.is_file():
            self._attack_dataset_error = f"ATT&CK dataset not found: {path}"
            return None
        try:
            raw = path.read_bytes()
            digest = hashlib.sha256(raw).hexdigest()
            bundle = json.loads(raw.decode("utf-8"))
            dataset = ATTACKDatasetLoader().load_from_stix(
                bundle,
                version=f"enterprise-attack@{digest[:12]}",
                source_url=(
                    "https://github.com/mitre-attack/attack-stix-data/"
                    "blob/master/enterprise-attack/enterprise-attack.json"
                ),
            )
            dataset.digest = digest
            self._attack_dataset = dataset
            self._attack_dataset_digest = digest
            return dataset
        except Exception as exc:  # noqa: BLE001 - reported, never fatal
            self._attack_dataset_error = (
                f"ATT&CK dataset could not be loaded: {type(exc).__name__}: {exc}"
            )
            return None

    def _run_misp(
        self,
        store: EvidenceStore,
        collector: EvidenceCollector,
        file_sha256: str | None,
        analysis_id: str,
    ) -> EngineVerdict:
        """Look up extracted indicators in MISP when MISP is configured.

        Never treats an unconfigured or unreachable MISP as a clean result.
        """
        from malguard.security_intelligence.threat_intelligence.misp import MISPStatus

        if not self.misp_service.is_available():
            return EngineVerdict(
                engine="misp",
                status=EngineStatus.NOT_CONFIGURED.value,
                evidence_count=0,
                error="MISP not configured (MISP_ENABLED/MISP_URL/MISP_API_KEY)",
            )

        indicators: list[tuple[str, str]] = []
        if file_sha256:
            indicators.append((file_sha256, "sha256"))
        for ev in store.all():
            if ev.engine != "ioc_extractor" or not ev.indicator_value:
                continue
            if ev.indicator_type in (
                "domain",
                "ipv4",
                "ipv6",
                "url",
                "sha256",
                "sha1",
                "md5",
            ):
                indicators.append((ev.indicator_value, ev.indicator_type))

        seen: set[tuple[str, str]] = set()
        unique = []
        for item in indicators:
            if item not in seen:
                seen.add(item)
                unique.append(item)
        unique = unique[:10]

        added = 0
        errors = 0
        for value, indicator_type in unique:
            result = self.misp_service.lookup_indicator(value, indicator_type)
            if result.status == MISPStatus.ERROR:
                errors += 1
                continue
            for match in result.matches:
                severity = (
                    "high"
                    if (match.threat_level_id or 0) >= 2
                    else "medium"
                )
                store.add(
                    Evidence(
                        evidence_id=collector._next_id(),
                        analysis_id=analysis_id,
                        file_sha256=file_sha256,
                        engine="misp",
                        component="misp_service",
                        finding_type="ti_match",
                        indicator_type=match.attribute_type or indicator_type,
                        indicator_value=match.value or value,
                        description=(
                            f"MISP attribute matched {value}"
                            + (f" in event '{match.event_info}'" if match.event_info else "")
                        ),
                        severity=severity,
                        confidence=ConfidenceLevel.UNVERIFIED,
                        confidence_basis="external MISP attribute match",
                        source=EvidenceSource.MISP,
                        source_reference=match.reference_url or match.event_uuid,
                        external_reference=match.reference_url or match.event_uuid,
                        limitations=[
                            "external intelligence may be stale, mis-tagged, or context-dependent",
                        ],
                        tags=["misp", "threat_intelligence"],
                        raw_evidence_reference=(
                            f"misp:{match.attribute_uuid}" if match.attribute_uuid else None
                        ),
                    )
                )
                added += 1

        if errors and added == 0 and errors == len(unique):
            status = EngineStatus.ERROR
            error = f"all {errors} MISP lookups failed"
        elif errors:
            status = EngineStatus.PARTIAL_ANALYSIS
            error = f"{errors} of {len(unique)} MISP lookups failed"
        elif added:
            status = EngineStatus.COMPLETED_WITH_FINDINGS
            error = None
        else:
            status = EngineStatus.COMPLETED_NO_FINDINGS
            error = None
        return EngineVerdict(
            engine="misp",
            status=status.value,
            evidence_count=added,
            error=error,
        )

    def _run_capa(
        self,
        store: EvidenceStore,
        collector: EvidenceCollector,
        storage_path: str | None,
        file_type: str,
        file_sha256: str | None,
        analysis_id: str,
    ) -> EngineVerdict:
        if not self.capa_runner.is_available():
            return EngineVerdict(
                engine="capa",
                status=EngineStatus.EXTERNAL_SERVICE_UNAVAILABLE.value,
                evidence_count=0,
                error="capa binary not installed",
            )
        if not self.capa_runner.is_format_supported(file_type or ""):
            return EngineVerdict(
                engine="capa",
                status=EngineStatus.UNSUPPORTED_INPUT.value,
                evidence_count=0,
                error=f"capa does not support {file_type}",
            )
        if storage_path is None:
            return EngineVerdict(
                engine="capa",
                status=EngineStatus.ERROR.value,
                evidence_count=0,
                error="no storage path for capa analysis",
            )
        try:
            result = self.capa_runner.run(storage_path, file_type, file_sha256)
            # capa results are already Evidence-compatible via to_evidence, but
            # our CapaResult doesn't expose a collector. Rebuild evidence here.
            from malguard.security_intelligence.models import EvidenceSource

            evidence: list[Evidence] = []
            for m in result.matches:
                evidence.append(
                    Evidence(
                        evidence_id=collector._next_id(),
                        analysis_id=analysis_id,
                        file_sha256=file_sha256,
                        engine="capa",
                        component="capa_runner",
                        finding_type="capa_capability",
                        description=m.capability_description
                        or f"capa rule {m.rule_name} matched",
                        severity="informational",
                        confidence=ConfidenceLevel.UNVERIFIED,
                        confidence_basis="capa capability rule match",
                        source=EvidenceSource.CAPA,
                        source_reference=m.namespace,
                        matched_rule=m.rule_name,
                        matched_rule_version=None,
                        attck_technique_id=m.attck_references[0]
                        if m.attck_references
                        else None,
                        limitations=[
                            "capa capability indicates software behavior, which may be legitimate",
                            "static analysis only; execution not observed",
                        ],
                        tags=["capa"]
                        + m.mbc_references
                        + [f"attck:{t}" for t in m.attck_references],
                        raw_evidence_reference=(
                            f"{m.namespace}:{m.rule_name}"
                            if m.namespace
                            else m.rule_name
                        ),
                    )
                )
            store.add_many(evidence)
            status = EngineStatus(result.status)
            return EngineVerdict(
                engine="capa",
                status=status.value,
                evidence_count=len(evidence),
                error=result.error,
                runtime_ms=result.runtime_ms,
            )
        except Exception as exc:  # noqa: BLE001
            return EngineVerdict(
                engine="capa",
                status=EngineStatus.ERROR.value,
                evidence_count=0,
                error=f"{type(exc).__name__}: {exc}",
            )


__all__ = [
    "SecurityIntelligenceService",
    "SecurityIntelligenceResult",
    "EngineVerdict",
]
