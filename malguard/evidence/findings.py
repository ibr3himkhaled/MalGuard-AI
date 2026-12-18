"""Per-finding evidence snapshots captured by the risk engine.

The engine is the *producer* of a risk finding: it selects the analyzer values
that justify the finding and computes its contribution in one pass. This module
turns that same in-memory feature mapping into a bounded, versioned record so a
finding can be explained later **from what was actually observed** -- never by
re-reading the file, re-running an analyzer, or reconstructing a claim from a
finding title.

Design facts, pinned by tests:

* identity: a finding's URL-safe id is a deterministic digest of its
  ``factor_name``; the database already makes ``factor_name`` unique per
  analysis, so this is stable across reloads and never an array index;
* evidence items carry their own deterministic id derived from the feature
  name and the recorded value, so one observed value can justify more than one
  finding and one finding can cite more than one value;
* every value is bounded and JSON-plain; absence stays absent;
* the contribution is the engine's own number, copied, never recomputed, and
  the running total before/after the factor is stored alongside it;
* historical analyses have no snapshot. They read back as ``recorded: false``,
  not as empty evidence.

The snapshot is observability only: nothing here can change the score, the
verdict or a model input.
"""

from __future__ import annotations

import hashlib
import json
import math
from typing import Any, Mapping, Sequence

from malguard.common.constants import EVIDENCE_STATIC_INDICATOR
from malguard.common.types import MLResult, RiskFinding

FINDING_EVIDENCE_VERSION = "1"

MAX_TEXT = 300
MAX_SAMPLE = 8
MAX_MAPPING = 16

ANALYZER_BY_FILE_TYPE: dict[str, str] = {
    "pe": "malguard.analyzers.pe",
    "script": "malguard.analyzers.script",
    "pdf": "malguard.analyzers.pdf",
    "ooxml": "malguard.analyzers.ooxml",
    "legacy_office": "malguard.analyzers.legacy_office",
    "elf": "malguard.analyzers.elf",
    "msi": "malguard.analyzers.msi",
    "archive": "malguard.analyzers.archive",
    "apk": "malguard.analyzers.apk",
}

#: Feature names (from the analyzer's own vector, or the PE evidence sidecar)
#: that produced each finding. Only observed keys are cited; a missing key is
#: not emitted as a zero.
FACTOR_FEATURES: dict[str, tuple[str, ...]] = {
    "High Entropy": (
        "entropy",
        "section_max_entropy",
        "section_entropy",
        "pe_layout",
        "authenticode",
        "pdf_standard_filter_count",
    ),
    "Compressed PDF Content": ("entropy", "pdf_standard_filter_count"),
    "Suspicious API Imports": (
        "suspicious_api_count",
        "suspicious_api_matches",
        "suspicious_dlls",
        "suspicious_apis",
        "num_imports",
    ),
    "Suspicious APK Entries": (
        "apk_archive",
        "apk_container_entropy",
        "apk_entropy_basis",
        "entropy",
    ),
    "Encoded Payload": ("has_encoded_payload",),
    "Dangerous Runtime Permissions": ("permission_details", "dangerous_permissions"),
    "Special Access Permissions": ("permission_details",),
    "Other Declared Permissions (not scored)": ("permission_details",),
    "Network Indicators": (
        "num_network_indicators",
        "network_indicators",
        "url_like_reference_count",
        "external_relationship_count",
    ),
    "Embedded Objects": (
        "num_embedded_files",
        "has_embedded_files",
        "embedded_object_count",
        "embedded_object_entries",
        "active_x_count",
    ),
    "Archive Complexity": ("nested_archive_depth", "archive_depth"),
    "Obfuscation Indicators": ("obfuscation_score",),
    "Dangerous Cmdlets": (
        "dangerous_cmdlet_count",
        "script_language",
        "dangerous_cmdlet_evidence",
    ),
    "Invoke-Expression (IEX)": ("has_iex",),
    "Embedded JavaScript": ("has_javascript", "suspicious_js_keywords", "js_size"),
    "Auto-Launch Action": ("has_launch_action", "has_open_action"),
    "Executable in Archive": ("has_executable",),
    "Suspicious Filenames": ("has_suspicious_filename", "suspicious_filename_score"),
    "Suspicious Files in Archive": ("suspicious_file_count",),
    "Office Macro Project (VBA)": (
        "has_vba_project",
        "macro_part_count",
        "vba_name_count",
    ),
    "Model prediction (malicious)": (),
}

#: One line per feature name. The reader is told the limit of the observation,
#: not just its value.
FEATURE_LIMITATIONS: dict[str, str] = {
    "entropy": "whole-file Shannon entropy; compressed or encrypted content also raises it",
    "section_max_entropy": (
        "highest section entropy; section byte offsets are recorded with the "
        "PE layout, not in this scalar"
    ),
    "section_entropy": "per-section entropy by section name; see pe_layout for offsets",
    "pe_layout": (
        "PE section offsets/sizes and overlay size/offset/entropy as parsed; an "
        "overlay is never executed and a recognisable container is not a trust signal"
    ),
    "authenticode": (
        "digest verification and certificate metadata; chain trust, timestamp "
        "validation and current certificate validity are not evaluated"
    ),
    "pdf_standard_filter_count": (
        "standard PDF content filters; compression is context, not proof of packing"
    ),
    "suspicious_api_count": "import-table keyword matches; a matched API may never be called",
    "suspicious_api_matches": (
        "import-table matches with the matching rule; import presence, not observed calls"
    ),
    "suspicious_dlls": "DLL names matching the fixed keyword list; DLLs may never be loaded",
    "suspicious_apis": "imported API names matching the fixed keyword list; not observed calls",
    "num_imports": "number of imported DLLs, not a behavioural observation",
    "apk_archive": "archive-entry flags only; DEX bytecode is not evaluated",
    "apk_container_entropy": "whole-file entropy of a ZIP container; informational only",
    "apk_entropy_basis": "states whether entropy describes the container or extracted content",
    "has_encoded_payload": (
        "encoded/obfuscated content detected by the extractor; decoded content is inert"
    ),
    "permission_details": "manifest declarations; no runtime grant or use is observed",
    "dangerous_permissions": "count-based fallback when permission names are unavailable",
    "num_network_indicators": (
        "external network-like indicators found statically; no connection is observed"
    ),
    "network_indicators": "external references counted statically; no connection is observed",
    "url_like_reference_count": "URL-like strings in the bounded analysis window; not contacted",
    "external_relationship_count": "external package relationships; not fetched",
    "num_embedded_files": "embedded objects counted by the parser; contents are not executed",
    "has_embedded_files": "presence flag from the parser; contents are not executed",
    "embedded_object_count": "embedded objects observed by name/structure; contents are inert",
    "embedded_object_entries": (
        "ObjectPool directory paths and sizes; an embedded object is structure, "
        "not malicious by itself, and its contents are never inspected or run"
    ),
    "active_x_count": "ActiveX parts observed by package structure; controls are not instantiated",
    "nested_archive_depth": "nested archive members observed one inspection level deep",
    "archive_depth": "archive nesting depth reported by the extractor",
    "obfuscation_score": "static obfuscation heuristic over text; not proof of malicious intent",
    "dangerous_cmdlet_count": "commands found in invocation position in text; never executed",
    "script_language": "content-detected language; unknown stays unknown",
    "dangerous_cmdlet_evidence": "bounded excerpt of the matched invocation; content is inert",
    "has_iex": "IEX/Invoke-Expression token observed in text; never executed",
    "has_javascript": "JavaScript token observed in the document bytes; never executed",
    "suspicious_js_keywords": "suspicious JavaScript keyword count; not execution",
    "js_size": "bytes attributed to JavaScript blocks; not execution",
    "has_launch_action": "auto-launch token observed in the document bytes",
    "has_open_action": "open-action token observed in the document bytes",
    "has_executable": "an archive member carries an executable extension; it is not run",
    "has_suspicious_filename": (
        "filename heuristic (double extensions etc.); names can be misleading"
    ),
    "suspicious_filename_score": "count of filename heuristic matches; names can be misleading",
    "suspicious_file_count": "members with risky extensions/names; contents are not scanned",
    "has_vba_project": "VBA project parts observed by package/stream name; macros never run",
    "macro_part_count": "macro parts observed by name; macro code is not read",
    "vba_name_count": "VBA-related directory entries observed by name",
}

GENERAL_LIMITATIONS = (
    "Captured from the analyzer output of this analysis; the file was not "
    "re-read and no analyzer was re-run.",
    "These are static observations at analysis time, not runtime behaviour.",
    "Absent or unrecorded values are shown as unavailable and are never inferred.",
)


def finding_id_for(factor_name: str) -> str:
    """Stable, URL-safe id for one finding within its analysis."""
    digest = hashlib.sha256((factor_name or "").encode("utf-8")).hexdigest()[:16]
    return f"f_{digest}"


def _text(value: Any) -> str:
    text = value if isinstance(value, str) else str(value)
    return text if len(text) <= MAX_TEXT else text[:MAX_TEXT]


def _scalar(value: Any) -> Any:
    if isinstance(value, bool) or isinstance(value, str):
        return value if not isinstance(value, str) else _text(value)
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return value if math.isfinite(value) else _text(value)
    return _text(value)


def _fields(value: Any) -> dict[str, Any]:
    """Bounded, JSON-plain projection of one feature value."""
    if isinstance(value, Mapping):
        out: dict[str, Any] = {}
        for key in sorted(value, key=str)[:MAX_MAPPING]:
            item = value[key]
            if isinstance(item, Mapping):
                out[_text(key)] = {"count": len(item)}
            elif isinstance(item, Sequence) and not isinstance(item, (str, bytes)):
                sample = []
                for entry in list(item)[:MAX_SAMPLE]:
                    if isinstance(entry, Mapping):
                        sample.append(
                            {
                                _text(k): _scalar(v)
                                for k, v in list(entry.items())[:8]
                            }
                        )
                    else:
                        sample.append(_scalar(entry))
                out[_text(key)] = {"count": len(item), "sample": sample}
            else:
                out[_text(key)] = _scalar(item)
        return out
    if isinstance(value, Sequence) and not isinstance(value, (str, bytes)):
        count = len(value)
        sample = []
        for entry in list(value)[:MAX_SAMPLE]:
            if isinstance(entry, Mapping):
                sample.append(
                    {_text(k): _scalar(v) for k, v in list(entry.items())[:8]}
                )
            else:
                sample.append(_scalar(entry))
        return {"count": count, "sample": sample}
    return {"value": _scalar(value)}


def _evidence_id(kind: str, feature: str, fields: dict[str, Any]) -> str:
    payload = json.dumps(
        {"kind": kind, "feature": feature, "fields": fields},
        sort_keys=True,
        ensure_ascii=False,
        default=str,
    )
    return "ev_" + hashlib.sha256(payload.encode("utf-8")).hexdigest()[:16]


def _item(kind: str, label: str, source: str, feature: str, value: Any) -> dict[str, Any]:
    fields = _fields(value)
    return {
        "evidence_id": _evidence_id(kind, feature, fields),
        "kind": kind,
        "label": label,
        "source": source,
        "feature": feature,
        "fields": fields,
        "limitations": FEATURE_LIMITATIONS.get(feature),
    }


def _feature_item(feature: str, value: Any, in_pe_evidence: bool) -> dict[str, Any]:
    source = "pe_indicators" if in_pe_evidence else "analyzer_feature"
    kind = "extracted_feature"
    label = feature.replace("_", " ")
    return _item(kind, label, source, feature, value)


def _model_item(ml_result: MLResult) -> dict[str, Any]:
    fields = {
        "model_name": _text(ml_result.model_name),
        "model_version": _text(ml_result.model_version),
        "prediction": ml_result.prediction,
        "confidence": (
            float(ml_result.confidence)
            if isinstance(ml_result.confidence, (int, float))
            else None
        ),
        "threshold": ml_result.threshold,
        "threshold_source": _text(ml_result.threshold_source),
        "calibration_status": _text(ml_result.calibration_status),
        "enforcement_eligible": ml_result.enforcement_eligible,
        "effective_enforcement_mode": _text(ml_result.effective_enforcement_mode),
    }
    return {
        "evidence_id": _evidence_id("model_output", "ml_result", fields),
        "kind": "model_output",
        "label": "model prediction",
        "source": "ml_inference",
        "feature": "ml_result",
        "fields": fields,
        "limitations": (
            "A probabilistic model output, not an observed behaviour; it is "
            "bounded in the risk score and never sets finding severity."
        ),
    }


def _finding_evidence(
    finding: RiskFinding,
    features: Mapping[str, Any],
    pe_evidence: Mapping[str, Any],
    ml_result: MLResult | None,
    file_type: str,
    score_basis: str,
    score_before: float,
    score_after: float,
) -> dict[str, Any]:
    items: list[dict[str, Any]] = []
    limitations: list[str] = list(GENERAL_LIMITATIONS)
    if str(file_type or "").strip().lower() == "archive":
        from malguard.evidence.capabilities import ARCHIVE_MEMBER_CONTENT_LIMITATION

        limitations.append(ARCHIVE_MEMBER_CONTENT_LIMITATION)

    if finding.factor_name == "Model prediction (malicious)":
        if ml_result is not None:
            items.append(_model_item(ml_result))
    else:
        for name in FACTOR_FEATURES.get(finding.factor_name, ()):
            if name in pe_evidence:
                items.append(_feature_item(name, pe_evidence[name], True))
            elif name in features:
                items.append(_feature_item(name, features[name], False))

    if not items:
        limitations.append(
            "No supporting analyzer value was recorded for this factor in this "
            "analysis; the contribution is shown but its evidence is unavailable."
        )

    return {
        "finding_id": finding_id_for(finding.factor_name),
        "factor_name": finding.factor_name,
        "description": finding.description,
        "category": finding.category,
        "severity": getattr(finding.severity, "value", str(finding.severity)),
        "evidence_kind": getattr(finding, "evidence", EVIDENCE_STATIC_INDICATOR),
        "contribution": float(finding.contribution),
        "score_before": round(score_before, 1),
        "score_after": round(score_after, 1),
        "score_basis": score_basis,
        "evidence": items,
        "limitations": limitations,
        "provenance": {
            "stage": "risk_assessment",
            "analyzer": ANALYZER_BY_FILE_TYPE.get(file_type, "unknown"),
            "feature_stage": "feature_extraction",
            "file_type": file_type or "unknown",
            "source": "analyzer feature vector, captured at scoring time",
        },
    }


def build_finding_evidence(
    *,
    breakdown: Sequence[RiskFinding],
    features: Mapping[str, Any] | None,
    pe_evidence: Mapping[str, Any] | None,
    ml_result: MLResult | None,
    file_type: str,
    score_basis: str,
) -> dict[str, Any]:
    """Snapshot evidence for every factor, in the engine's own order.

    The running total follows the engine's arithmetic exactly: each
    contribution is added in breakdown order and the score is capped at 100.
    The recorded ``contribution`` itself is copied from the finding.
    """
    observed = features if isinstance(features, Mapping) else {}
    pe = pe_evidence if isinstance(pe_evidence, Mapping) else {}
    findings: dict[str, Any] = {}
    running = 0.0
    for finding in breakdown:
        before = running
        running = min(running + float(finding.contribution), 100.0)
        record = _finding_evidence(
            finding,
            observed,
            pe,
            ml_result,
            file_type,
            score_basis,
            before,
            running,
        )
        findings[record["finding_id"]] = record
    top_limitations = list(GENERAL_LIMITATIONS)
    if str(file_type or "").strip().lower() == "archive":
        from malguard.evidence.capabilities import ARCHIVE_MEMBER_CONTENT_LIMITATION

        top_limitations.append(ARCHIVE_MEMBER_CONTENT_LIMITATION)
    return {
        "evidence_version": FINDING_EVIDENCE_VERSION,
        "file_type": file_type or "unknown",
        "score_basis": score_basis,
        "limitations": top_limitations,
        "findings": findings,
    }
