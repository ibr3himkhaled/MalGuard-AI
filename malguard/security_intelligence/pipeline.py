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
from malguard.evidence.capabilities import ARCHIVE_MEMBER_CONTENT_LIMITATION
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
from malguard.security_intelligence.ioc import ExtractionSource, IOC, IOCExtractor
from malguard.security_intelligence.models import (
    ConfidenceLevel,
    EngineResult,
    EngineStatus,
    Evidence,
    EvidenceSource,
    applicable_engines,
    canonical_engine_name,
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
    #: Sanitized, bounded execution diagnostics (capa exit code/stderr, ...).
    diagnostics: dict[str, Any] = field(default_factory=dict)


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
    deobfuscation: dict[str, Any] | None = None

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
                    "diagnostics": v.diagnostics,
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
            "deobfuscation": self.deobfuscation,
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
        deobfuscation_result: dict[str, Any] | None = None,
        worker_enrichment: dict[str, Any] | None = None,
        extraction: dict[str, Any] | None = None,
        model_input_extraction: dict[str, Any] | None = None,
        structural: dict[str, Any] | None = None,
        model_state: str | None = None,
        ml_inference: dict[str, Any] | None = None,
    ) -> SecurityIntelligenceResult:
        """Run all applicable engines and produce a complete intelligence result.

        ``storage_path`` is required for YARA (it scans the file on disk). IOC
        and capa use worker-produced payloads when supplied, so the API never
        re-reads or re-parses the upload for those engines. ``features`` and
        ``ml_result`` come from the existing ML pipeline; ``baseline_risk_result``
        is the existing RiskEngine output.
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
        enrichment = worker_enrichment if isinstance(worker_enrichment, dict) else {}
        worker_ioc = enrichment.get("ioc") if isinstance(enrichment.get("ioc"), dict) else None
        worker_capa = enrichment.get("capa") if isinstance(enrichment.get("capa"), dict) else None

        # ---- YARA ---------------------------------------------------------
        yara_result = self._run_yara(
            store, collector, storage_path, file_type, file_sha256, analysis_id
        )
        engine_verdicts["yara"] = yara_result
        if yara_result.status == EngineStatus.ERROR.value:
            limitations.append(f"yara: {yara_result.error}")
        elif yara_result.status == EngineStatus.TIMEOUT.value:
            limitations.append(
                f"yara: {yara_result.error or 'scan timed out'}"
            )
        elif yara_result.status == EngineStatus.SKIPPED_SIZE_LIMIT.value:
            limitations.append(
                "yara: skipped by size/resource limit"
                + (f" ({yara_result.error})" if yara_result.error else "")
            )
        elif yara_result.status in (
            EngineStatus.EXTERNAL_SERVICE_UNAVAILABLE.value,
            EngineStatus.DISABLED.value,
            EngineStatus.NOT_CONFIGURED.value,
        ):
            limitations.append(
                f"yara: {yara_result.status}"
                + (f" ({yara_result.error})" if yara_result.error else "")
            )

        # ---- IOC extraction ----------------------------------------------
        ioc_result = self._run_ioc(
            store,
            collector,
            storage_path,
            file_type,
            file_sha256,
            analysis_id,
            deobfuscation_result=deobfuscation_result,
            worker_ioc=worker_ioc,
        )
        engine_verdicts["ioc"] = ioc_result
        if ioc_result.status == EngineStatus.ERROR.value:
            limitations.append(f"ioc: {ioc_result.error}")

        deob_verdict = self._deobfuscation_verdict(deobfuscation_result)
        if deob_verdict is not None:
            engine_verdicts["deobfuscator"] = deob_verdict
            if deob_verdict.status in (EngineStatus.ERROR.value, EngineStatus.PARTIAL_ANALYSIS.value):
                limitations.append(f"deobfuscator: {deob_verdict.error or deob_verdict.status}")

        # ---- Mandiant capa -----------------------------------------------
        capa_result = self._run_capa(
            store, collector, storage_path, file_type, file_sha256, analysis_id,
            worker_capa=worker_capa,
        )
        engine_verdicts["capa"] = capa_result
        if capa_result.status in (
            EngineStatus.UNSUPPORTED_INPUT.value,
            EngineStatus.EXTERNAL_SERVICE_UNAVAILABLE.value,
            EngineStatus.DISABLED.value,
            EngineStatus.NOT_CONFIGURED.value,
        ):
            limitations.append(f"capa: {capa_result.status}")
        elif capa_result.status == EngineStatus.TIMEOUT.value:
            limitations.append(
                f"capa: {capa_result.error or 'analysis timed out'}"
            )
        elif capa_result.status == EngineStatus.ERROR.value:
            limitations.append(f"capa: {capa_result.error}")

        # ---- MITRE ATT&CK mapping ----------------------------------------
        attack_verdict, attack_mappings, attack_layer = self._run_attack(
            store, collector, file_sha256, analysis_id, capa_verdict=capa_result
        )
        engine_verdicts["attck"] = attack_verdict
        if attack_verdict.status in (
            EngineStatus.EXTERNAL_SERVICE_UNAVAILABLE.value,
            EngineStatus.ERROR.value,
            EngineStatus.SKIPPED_DEPENDENCY_FAILED.value,
        ):
            limitations.append(f"attck: {attack_verdict.error or attack_verdict.status}")

        # ---- MISP enrichment (optional, read-only) ------------------------
        misp_verdict = self._run_misp(store, collector, file_sha256, analysis_id)
        engine_verdicts["misp"] = misp_verdict
        if misp_verdict.status == EngineStatus.ERROR.value:
            limitations.append(f"misp: {misp_verdict.error}")
        elif misp_verdict.status in (
            EngineStatus.DISABLED.value,
            EngineStatus.NOT_CONFIGURED.value,
            EngineStatus.EXTERNAL_SERVICE_UNAVAILABLE.value,
            EngineStatus.PARTIAL_ANALYSIS.value,
            EngineStatus.TIMEOUT.value,
        ):
            limitations.append(
                f"misp: {misp_verdict.error or misp_verdict.status}"
            )

        # ---- Correlate evidence (group related observations) -------------
        # Correlation links related observations for the confidence assessor
        # and the explanation layer. The risk engine re-correlates the same
        # evidence internally and applies the double-counting guard.
        correlator = EvidenceCorrelator()
        correlator.correlate_by_indicator(store)
        correlator.correlate_by_rule(store)

        if file_type == "archive":
            limitations.append(ARCHIVE_MEMBER_CONTENT_LIMITATION)

        # ---- Confidence assessment ---------------------------------------
        assessor = ConfidenceAssessor()
        for ev in store.all():
            assessment = assessor.assess(ev, store)
            ev.confidence = assessment.confidence
            if assessment.basis:
                ev.confidence_basis = assessment.basis

        # ---- Build per-engine results for risk scoring --------------------
        # Every engine that ran gets a structured EngineResult, including the
        # ones that completed without findings. Building this map from evidence
        # alone made a completed-no-findings engine indistinguishable from one
        # that never ran.
        engine_results = self._build_engine_results(engine_verdicts, store)
        effective_statuses = self._engine_status_map(engine_verdicts, file_type)

        # ---- Extended risk assessment ------------------------------------
        er = self.risk_engine.assess(
            features=features,
            ml_result=ml_result,
            engine_results=engine_results,
            baseline_risk_result=baseline_risk_result,
            engine_statuses=effective_statuses,
            extraction=extraction,
            model_input_extraction=model_input_extraction,
            file_type=file_type,
            structural=structural,
            model_state=model_state,
            ml_inference_status=(
                str((ml_inference or {}).get("inference_status") or "") or None
            ),
            ml_inference_reason=(
                str((ml_inference or {}).get("reason") or "") or None
            ),
        )

        # ---- Model explanation (Layer A) ---------------------------------
        model_explanation = self.model_explainer.explain_ml_result(ml_result)

        # ---- Security evidence explanation (Layer B) ---------------------
        security_explanation = self.security_explainer.explain_findings(
            analysis_id=analysis_id,
            file_sha256=file_sha256,
            evidence_list=store.all(),
            engine_statuses=effective_statuses,
            file_type=file_type,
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
            deobfuscation=deobfuscation_result,
        )

    # ------------------------------------------------------------------
    # Per-engine runners
    # ------------------------------------------------------------------

    @staticmethod
    def _build_engine_results(
        engine_verdicts: dict[str, "EngineVerdict"], store: EvidenceStore
    ) -> dict[str, EngineResult]:
        """One structured result per engine that ran, with or without findings.

        The previous map was assembled from evidence alone, so a
        ``completed_no_findings`` engine vanished from ``extended_risk``. This
        walks the evidence once for provenance and then fills every verdict
        slot, including the empty ones.
        """
        results: dict[str, EngineResult] = {}
        for ev in store.all():
            engine_name = canonical_engine_name(ev.engine)
            verdict = engine_verdicts.get(engine_name)
            status = _status_value(
                verdict.status if verdict else EngineStatus.COMPLETED_WITH_FINDINGS.value
            )
            result = results.setdefault(
                engine_name,
                EngineResult(
                    engine=engine_name,
                    component=ev.component,
                    status=status,
                ),
            )
            result.evidence.append(ev)

        for name, verdict in engine_verdicts.items():
            engine_name = canonical_engine_name(name)
            result = results.get(engine_name)
            if result is None:
                results[engine_name] = EngineResult(
                    engine=engine_name,
                    component=verdict.engine,
                    status=_status_value(verdict.status),
                    error=verdict.error,
                    runtime_ms=verdict.runtime_ms,
                )
            else:
                result.status = _status_value(verdict.status)
                result.error = verdict.error
                result.runtime_ms = verdict.runtime_ms
        return results

    @staticmethod
    def _engine_status_map(
        engine_verdicts: dict[str, "EngineVerdict"], file_type: str | None
    ) -> dict[str, str]:
        """Status of every applicable engine, with ``not_run`` made explicit.

        Passing only the runners that were invoked made the coverage
        denominator shrink to the work that happened, which reads as better
        coverage than the analysis had.
        """
        statuses = {
            name: EngineStatus.NOT_RUN.value
            for name in applicable_engines(file_type)
        }
        for name, verdict in engine_verdicts.items():
            statuses[canonical_engine_name(name)] = verdict.status
        return statuses

    @staticmethod
    def _deobfuscation_verdict(deobfuscation_result: dict[str, Any] | None) -> EngineVerdict | None:
        if not isinstance(deobfuscation_result, dict):
            return None
        status = str(deobfuscation_result.get("status") or "not_detected")
        if status == "not_detected" and not deobfuscation_result.get("obfuscation_detected"):
            return EngineVerdict(engine="deobfuscator", status=EngineStatus.COMPLETED_NO_FINDINGS.value, evidence_count=0)
        mapped = {
            "success": EngineStatus.COMPLETED_WITH_FINDINGS.value,
            "detected": EngineStatus.COMPLETED_WITH_FINDINGS.value,
            "partial": EngineStatus.PARTIAL_ANALYSIS.value,
            "unsupported": EngineStatus.UNSUPPORTED_INPUT.value,
            "failed": EngineStatus.ERROR.value,
            "error": EngineStatus.ERROR.value,
            "limit_reached": EngineStatus.PARTIAL_ANALYSIS.value,
        }.get(status, EngineStatus.COMPLETED_WITH_FINDINGS.value)
        evidence_count = 1 if deobfuscation_result.get("obfuscation_detected") else 0
        return EngineVerdict(
            engine="deobfuscator",
            status=mapped,
            evidence_count=evidence_count,
            error="; ".join(deobfuscation_result.get("errors") or []) or None,
            runtime_ms=deobfuscation_result.get("processing_ms"),
        )

    def _run_yara(
        self,
        store: EvidenceStore,
        collector: EvidenceCollector,
        storage_path: str | None,
        file_type: str,
        file_sha256: str | None,
        analysis_id: str,
    ) -> EngineVerdict:
        is_enabled = getattr(self.yara_scanner, "is_enabled", None)
        if (callable(is_enabled) and not is_enabled()) or not getattr(
            settings, "yara_enabled", True
        ):
            return EngineVerdict(
                engine="yara",
                status=EngineStatus.DISABLED.value,
                evidence_count=0,
                error="YARA integration is disabled",
            )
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
        *,
        deobfuscation_result: dict[str, Any] | None = None,
        worker_ioc: dict[str, Any] | None = None,
    ) -> EngineVerdict:
        if worker_ioc is not None:
            return self._run_ioc_from_worker(
                store, collector, storage_path, file_sha256, analysis_id,
                worker_ioc, deobfuscation_result=deobfuscation_result,
            )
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
            self._add_ioc_evidence(store, collector, analysis_id, file_sha256, iocs)

            decoded_iocs = self._extract_decoded_iocs(
                deobfuscation_result,
                source=source,
            )
            self._add_ioc_evidence(store, collector, analysis_id, file_sha256, decoded_iocs)
            if deobfuscation_result:
                self._add_deobfuscation_evidence(
                    store, collector, analysis_id, file_sha256, deobfuscation_result
                )

            total = len(iocs) + len(decoded_iocs)
            return EngineVerdict(
                engine="ioc_extractor",
                status=EngineStatus.COMPLETED_WITH_FINDINGS.value
                if total
                else EngineStatus.COMPLETED_NO_FINDINGS.value,
                evidence_count=total,
            )
        except Exception as exc:  # noqa: BLE001
            return EngineVerdict(
                engine="ioc_extractor",
                status=EngineStatus.ERROR.value,
                evidence_count=0,
                error=f"{type(exc).__name__}: {exc}",
            )

    def _run_ioc_from_worker(
        self,
        store: EvidenceStore,
        collector: EvidenceCollector,
        storage_path: str | None,
        file_sha256: str | None,
        analysis_id: str,
        worker_ioc: dict[str, Any],
        *,
        deobfuscation_result: dict[str, Any] | None,
    ) -> EngineVerdict:
        """Consume worker-produced IOCs without opening the uploaded file."""
        try:
            raw_status = str(worker_ioc.get("status") or EngineStatus.ERROR.value)
            try:
                status = EngineStatus(raw_status)
            except ValueError:
                status = EngineStatus.ERROR
            source = ExtractionSource(
                analyzer="file_scanner",
                file_path=storage_path,
                file_sha256=file_sha256,
            )
            completed = status in (
                EngineStatus.COMPLETED_WITH_FINDINGS,
                EngineStatus.COMPLETED_NO_FINDINGS,
            )
            iocs = (
                [IOC.from_dict(item) for item in (worker_ioc.get("iocs") or []) if isinstance(item, dict)]
                if completed
                else []
            )
            decoded_iocs = (
                self._extract_decoded_iocs(deobfuscation_result, source=source)
                if completed
                else []
            )
            self._add_ioc_evidence(store, collector, analysis_id, file_sha256, iocs)
            self._add_ioc_evidence(store, collector, analysis_id, file_sha256, decoded_iocs)
            if completed and deobfuscation_result:
                self._add_deobfuscation_evidence(
                    store, collector, analysis_id, file_sha256, deobfuscation_result
                )
            return EngineVerdict(
                engine="ioc_extractor",
                status=status.value,
                evidence_count=len(iocs) + len(decoded_iocs),
                error=str(worker_ioc.get("error")) if worker_ioc.get("error") else None,
                runtime_ms=worker_ioc.get("runtime_ms"),
            )
        except Exception as exc:  # noqa: BLE001
            return EngineVerdict(
                engine="ioc_extractor",
                status=EngineStatus.ERROR.value,
                evidence_count=0,
                error=f"{type(exc).__name__}: {exc}",
            )

    def _extract_decoded_iocs(self, deobfuscation_result: dict[str, Any] | None, *, source: ExtractionSource):
        if not isinstance(deobfuscation_result, dict):
            return []
        decoded = deobfuscation_result.get("decoded_content")
        if not decoded or not deobfuscation_result.get("decoded"):
            return []
        if deobfuscation_result.get("decoded_usable_text") is False:
            # Byte-level decode, not recovered text: there is no script text
            # to scan for indicators.
            return []
        if not isinstance(decoded, str):
            return []
        return self.ioc_extractor.extract_from_text(
            decoded,
            source,
            max_iocs=25,
            content_origin="decoded",
            decoding_depth=deobfuscation_result.get("depth_reached"),
            decoding_technique=(deobfuscation_result.get("techniques_applied") or [None])[-1],
            transformation_sequence=list(deobfuscation_result.get("transformation_sequence") or []),
            source_location=deobfuscation_result.get("source_location"),
        )

    @staticmethod
    def _add_ioc_evidence(store, collector, analysis_id: str, file_sha256: str | None, iocs) -> None:
        from malguard.security_intelligence.models import EvidenceSource

        seen: set[tuple[object, ...]] = set()
        for ioc in iocs:
            origin = getattr(ioc, "content_origin", "original")
            key = (
                ioc.indicator_type,
                ioc.normalized_value,
                origin,
            )
            if key in seen:
                # Same indicator, same content origin: one evidence row. The
                # first observation keeps its offset and original value.
                continue
            seen.add(key)
            tags = list(getattr(ioc, "tags", []) or [])
            if "ioc" not in tags:
                tags.append("ioc")
            if "informational" not in tags:
                tags.append("informational")
            basis = "IOC extracted from file content"
            if origin == "decoded":
                basis = "IOC extracted from statically decoded content; transformation provenance recorded"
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
                    confidence_basis=basis,
                    source=EvidenceSource.IOC_EXTRACTOR,
                    source_reference=source_location_or_ref(getattr(ioc, "source_location", None), getattr(ioc, "source_reference", None)),
                    file_offset=ioc.file_offset,
                    file_region=getattr(ioc, "file_region", None),
                    tags=tags,
                    # Keep the observed value in the reference: normalization can
                    # drop a trailing delimiter (a URL fragment ``#``) and must
                    # not rewrite the provenance.
                    raw_evidence_reference=(
                        f"ioc:{origin}:{ioc.indicator_type}:{ioc.original_value}"
                    ),
                    limitations=(["decoded_content_only"] if origin == "decoded" else []),
                )
            )

    @staticmethod
    def _add_deobfuscation_evidence(store, collector, analysis_id: str, file_sha256: str | None, deob: dict[str, Any]) -> None:
        from malguard.security_intelligence.models import EvidenceSource

        status = str(deob.get("status") or "not_detected")
        if status == "not_detected" and not deob.get("obfuscation_detected"):
            return
        severity = "informational"
        desc = f"Static deobfuscation status: {status}"
        if deob.get("techniques_applied"):
            desc += f"; techniques={','.join(deob.get('techniques_applied') or [])}"
        if deob.get("decoded") and deob.get("decoded_usable_text") is False:
            desc += "; decoded bytes were not usable text (byte-level decode only)"
        store.add(
            Evidence(
                evidence_id=collector._next_id(),
                analysis_id=analysis_id,
                file_sha256=file_sha256,
                engine="deobfuscator",
                component="static_deobfuscation",
                finding_type="deobfuscation",
                description=desc,
                severity=severity,
                confidence=ConfidenceLevel.STRONG_STATIC if deob.get("decoded") else ConfidenceLevel.WEAK_CONTEXTUAL,
                confidence_basis="bounded static decode/analysis; no execution performed",
                source=EvidenceSource.STATIC_ANALYZER,
                source_reference=deob.get("source_location"),
                limitations=list(deob.get("warnings") or []),
                tags=["deobfuscation", status],
                raw_evidence_reference=f"deobfuscation:{deob.get('original_hash','')[:16]}",
            )
        )

    def _run_attack(
        self,
        store: EvidenceStore,
        collector: EvidenceCollector,
        file_sha256: str | None,
        analysis_id: str,
        *,
        capa_verdict: EngineVerdict | None = None,
    ) -> tuple[EngineVerdict, list[dict[str, Any]], dict[str, Any] | None]:
        """Map capa ATT&CK references to techniques using the pinned dataset.

        Only explicit ATT&CK references carried by capa evidence are mapped.
        No technique is inferred from keywords, categories, or ML score.

        ATT&CK has no independent detector: capa is its only input. When capa
        did not complete, "completed_no_findings" would claim the mapping ran
        and found nothing, and "error" would blame ATT&CK for a failure it did
        not have. The distinct dependency-skip state names the real cause.
        """

        if capa_verdict is not None and capa_verdict.status not in (
            EngineStatus.COMPLETED_WITH_FINDINGS.value,
            EngineStatus.COMPLETED_NO_FINDINGS.value,
        ):
            # An engine that does not accept this input or is disabled is not
            # a dependency failure: ATT&CK simply has no capability input.
            status = (
                EngineStatus.NOT_APPLICABLE.value
                if capa_verdict.status in {
                    EngineStatus.UNSUPPORTED_INPUT.value,
                    EngineStatus.DISABLED.value,
                    EngineStatus.NOT_CONFIGURED.value,
                    EngineStatus.NOT_APPLICABLE.value,
                }
                else EngineStatus.SKIPPED_DEPENDENCY_FAILED.value
            )
            return (
                EngineVerdict(
                    engine="attck",
                    status=status,
                    evidence_count=0,
                    error=(
                        "ATT&CK mapping has no capability input: capa "
                        f"{capa_verdict.status}"
                        + (f" ({capa_verdict.error})" if capa_verdict.error else "")
                    ),
                ),
                [],
                None,
            )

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

        config = getattr(self.misp_service, "config", None)
        state_fn = getattr(self.misp_service, "configuration_status", None)
        if callable(state_fn):
            state = state_fn()
        elif config is not None:
            if not getattr(config, "enabled", False):
                state = MISPStatus.DISABLED
            elif hasattr(config, "has_credentials") and not config.has_credentials():
                state = MISPStatus.NOT_CONFIGURED
            else:
                state = MISPStatus.ENABLED
        else:
            state = (
                MISPStatus.ENABLED
                if self.misp_service.is_available()
                else MISPStatus.NOT_CONFIGURED
            )

        if state is MISPStatus.DISABLED:
            has_credentials = getattr(config, "has_credentials", None)
            credentials_present = bool(has_credentials()) if callable(has_credentials) else False
            return EngineVerdict(
                engine="misp",
                status=EngineStatus.DISABLED.value,
                evidence_count=0,
                error=(
                    "MISP integration is disabled"
                    if credentials_present
                    else "MISP integration is disabled (not configured)"
                ),
            )
        if state is MISPStatus.NOT_CONFIGURED:
            return EngineVerdict(
                engine="misp",
                status=EngineStatus.NOT_CONFIGURED.value,
                evidence_count=0,
                error=(
                    "MISP not configured "
                    "(MALGUARD_MISP_URL/MALGUARD_MISP_API_KEY)"
                ),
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
        circuit_open = 0
        for value, indicator_type in unique:
            try:
                result = self.misp_service.lookup_indicator(value, indicator_type)
            except Exception:  # noqa: BLE001 - optional external lookup never fails analysis
                errors += 1
                continue
            if result.status is MISPStatus.CIRCUIT_OPEN:
                circuit_open += 1
                continue
            if result.status is not MISPStatus.ENABLED:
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

        lookups = len(unique)
        failures = errors + circuit_open
        if circuit_open and errors == 0 and added == 0 and circuit_open == lookups:
            status = EngineStatus.EXTERNAL_SERVICE_UNAVAILABLE
            error = f"MISP circuit breaker open for all {circuit_open} lookups"
        elif failures and added == 0 and failures == lookups:
            status = EngineStatus.ERROR
            error = f"all {failures} MISP lookups failed"
        elif failures:
            status = EngineStatus.PARTIAL_ANALYSIS
            error = f"{failures} of {lookups} MISP lookups failed"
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
        *,
        worker_capa: dict[str, Any] | None = None,
    ) -> EngineVerdict:
        if worker_capa is not None:
            return self._run_capa_from_worker(
                store, collector, file_sha256, analysis_id, worker_capa
            )
        # Input compatibility is independent of tool installation. Report an
        # unsupported file as such even on hosts where the optional capa binary
        # is not installed.
        if not self.capa_runner.is_format_supported(file_type or ""):
            return EngineVerdict(
                engine="capa",
                status=EngineStatus.UNSUPPORTED_INPUT.value,
                evidence_count=0,
                error=f"capa does not support {file_type}",
            )
        if not getattr(settings, "capa_enabled", True) or not getattr(
            self.capa_runner, "enabled", True
        ):
            return EngineVerdict(
                engine="capa",
                status=EngineStatus.DISABLED.value,
                evidence_count=0,
                error="CAPA integration is disabled",
            )
        if not self.capa_runner.is_available():
            return EngineVerdict(
                engine="capa",
                status=EngineStatus.EXTERNAL_SERVICE_UNAVAILABLE.value,
                evidence_count=0,
                error="capa binary not installed",
            )
        is_rules_ready = getattr(self.capa_runner, "is_rules_ready", None)
        if callable(is_rules_ready) and not is_rules_ready():
            return EngineVerdict(
                engine="capa",
                status=EngineStatus.NOT_CONFIGURED.value,
                evidence_count=0,
                error="capa rules are not configured",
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
            evidence = self._add_capa_evidence(
                store, collector, result.matches, analysis_id, file_sha256
            )
            status = EngineStatus(result.status)
            return EngineVerdict(
                engine="capa",
                status=status.value,
                evidence_count=len(evidence),
                error=result.error,
                runtime_ms=result.runtime_ms,
                diagnostics=dict(result.diagnostics),
            )
        except Exception as exc:  # noqa: BLE001
            return EngineVerdict(
                engine="capa",
                status=EngineStatus.ERROR.value,
                evidence_count=0,
                error=f"{type(exc).__name__}: {exc}",
            )

    def _run_capa_from_worker(
        self,
        store: EvidenceStore,
        collector: EvidenceCollector,
        file_sha256: str | None,
        analysis_id: str,
        worker_capa: dict[str, Any],
    ) -> EngineVerdict:
        """Consume worker-produced capa results without scanning in the API."""
        try:
            raw_status = str(worker_capa.get("status") or EngineStatus.ERROR.value)
            try:
                status = EngineStatus(raw_status)
            except ValueError:
                status = EngineStatus.ERROR
            completed = status in (
                EngineStatus.COMPLETED_WITH_FINDINGS,
                EngineStatus.COMPLETED_NO_FINDINGS,
            )
            from types import SimpleNamespace

            matches = []
            if completed:
                for item in worker_capa.get("matches") or []:
                    if not isinstance(item, dict):
                        continue
                    matches.append(
                        SimpleNamespace(
                            rule_name=str(item.get("rule_name") or "capa_rule"),
                            namespace=item.get("namespace"),
                            capability_description=item.get("capability_description"),
                            mbc_references=list(item.get("mbc_references") or []),
                            attck_references=list(item.get("attck_references") or []),
                        )
                    )
            evidence = (
                self._add_capa_evidence(
                    store, collector, matches, analysis_id, file_sha256
                )
                if completed
                else []
            )
            worker_diagnostics = worker_capa.get("diagnostics")
            return EngineVerdict(
                engine="capa",
                status=status.value,
                evidence_count=len(evidence),
                error=str(worker_capa.get("error")) if worker_capa.get("error") else None,
                runtime_ms=worker_capa.get("runtime_ms"),
                diagnostics=(
                    dict(worker_diagnostics)
                    if isinstance(worker_diagnostics, dict)
                    else {}
                ),
            )
        except Exception as exc:  # noqa: BLE001
            return EngineVerdict(
                engine="capa",
                status=EngineStatus.ERROR.value,
                evidence_count=0,
                error=f"{type(exc).__name__}: {exc}",
            )

    @staticmethod
    def _add_capa_evidence(
        store: EvidenceStore,
        collector: EvidenceCollector,
        matches: list[Any],
        analysis_id: str,
        file_sha256: str | None,
    ) -> list[Evidence]:
        """Build capa evidence with one code path for API and worker results."""
        from malguard.security_intelligence.models import EvidenceSource

        evidence: list[Evidence] = []
        for m in matches:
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
                        f"{m.namespace}:{m.rule_name}" if m.namespace else m.rule_name
                    ),
                )
            )
        store.add_many(evidence)
        return evidence


__all__ = [
    "SecurityIntelligenceService",
    "SecurityIntelligenceResult",
    "EngineVerdict",
]


def source_location_or_ref(loc: str | None, ref: str | None) -> str | None:
    return loc or ref


def _status_value(status: Any) -> EngineStatus:
    if isinstance(status, EngineStatus):
        return status
    try:
        return EngineStatus(str(status))
    except ValueError:
        return EngineStatus.ERROR
