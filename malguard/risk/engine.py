from __future__ import annotations

from malguard.analyzers.apk.permissions import (
    DANGEROUS_POINTS_CAP,
    DANGEROUS_POINTS_PER_CAPABILITY,
    SPECIAL_ACCESS_POINTS_CAP,
    SPECIAL_ACCESS_POINTS_PER_CAPABILITY,
)
from malguard.common.constants import (
    EVIDENCE_MODEL_SIGNAL,
    ML_SIGNAL_MAX_WEIGHT,
    RISK_THRESHOLDS,
    RiskLevel,
)
from malguard.common.types import FeatureVector, MLResult, RiskFinding, RiskResult, Severity
from malguard.evidence.findings import build_finding_evidence

#: Bound on permission evidence rendered into one finding. A manifest may
#: declare thousands of unique names, or one enormous name; the finding keeps
#: the count and a representative sample rather than growing with the input.
_MAX_RENDERED_PERMISSIONS = 12
_MAX_RENDERED_PERMISSION_CHARS = 120

#: Overlay container formats that are ordinary compressed/installer packaging.
#: Recognising one is context for interpreting entropy; it is not a trust
#: signal and never subtracts points.
_INSTALLER_CONTAINERS = frozenset({"7z", "cab", "msi", "nsis", "inno", "installshield"})


def _entropy_context(pe_evidence: dict) -> list[str]:
    """Measured facts that explain high entropy, without changing its score.

    Only values the extractor actually recorded are rendered. A signature is
    provenance context, never a benign verdict; an unrecognised overlay stays
    unexplained rather than being called packing or an installer.
    """
    parts: list[str] = []
    authenticode = pe_evidence.get("authenticode")
    if isinstance(authenticode, dict):
        integrity = str(authenticode.get("signature_integrity") or "")
        signer = authenticode.get("verified_publisher") or authenticode.get("signer_name")
        reason = str(authenticode.get("signature_reason") or "verification failed")
        if integrity == "valid":
            text = "Authenticode signature verifies for this file digest"
            if signer:
                text += f" (signer: {signer})"
            text += "; signature is provenance context, not proof of benign behaviour"
            parts.append(text)
        elif integrity == "invalid":
            parts.append(
                f"Authenticode signature does NOT verify ({reason}); it cannot "
                "explain the entropy"
            )
        elif integrity == "unverifiable":
            parts.append(
                f"Authenticode signature could not be verified ({reason}); no "
                "trust claim is made"
            )
        elif integrity == "not_applicable":
            parts.append("No Authenticode signature is present")

    layout = pe_evidence.get("pe_layout")
    overlay = layout.get("overlay") if isinstance(layout, dict) else None
    if isinstance(overlay, dict):
        size = overlay.get("size")
        ratio = overlay.get("size_ratio")
        text = "overlay"
        if isinstance(size, int):
            text += f" is {size} byte(s)"
        if isinstance(ratio, (int, float)):
            text += f" ({ratio:.1%} of the file)"
        offset = overlay.get("offset")
        if isinstance(offset, int):
            text += f" at offset {offset}"
        entropy = overlay.get("entropy")
        if isinstance(entropy, (int, float)):
            text += f" with entropy {entropy:.2f}"
        container = overlay.get("container")
        if isinstance(container, str) and container:
            confidence = overlay.get("container_confidence")
            evidence = overlay.get("container_evidence")
            if container == "inno" and confidence == "confirmed":
                text += " and begins with a structurally verified inno container"
                version = (
                    evidence.get("setup_data_version")
                    if isinstance(evidence, dict)
                    else None
                )
                if isinstance(version, str) and version:
                    text += (
                        f" (Inno Setup {version}; loader offset table CRC and "
                        "overlay chunk marker verified)"
                    )
                else:
                    text += (
                        " (loader offset table CRC and overlay chunk marker "
                        "verified)"
                    )
                text += (
                    "; consistent with a compressed installer payload; context "
                    "only, no points are subtracted"
                )
            elif container == "inno" and confidence == "probable":
                text += (
                    " and contains probable inno installer structure (partial "
                    "structural evidence; context only, no points are subtracted)"
                )
            else:
                text += f" and begins with a recognizable {container} container"
                if container in _INSTALLER_CONTAINERS:
                    text += (
                        " (consistent with a compressed installer payload; context "
                        "only, no points are subtracted)"
                    )
        elif isinstance(ratio, (int, float)) and ratio >= 0.25:
            text += " and no installer/archive container was recognized"
        parts.append(text)
    return parts



def _permission_bucket(record: dict) -> str:
    """Return the scoring bucket for one permission record.

    New records carry ``risk_category`` from the platform registry. Legacy
    stored records only carried ``dangerous``; they are treated as a dangerous
    runtime claim rather than re-guessing the name, so history is not restated.
    """
    bucket = str(record.get("risk_category") or "")
    if bucket:
        return bucket
    if record.get("dangerous"):
        return "dangerous_runtime"
    if record.get("custom"):
        return "custom"
    return "unknown"


def _permission_group_counts(records: list[dict]) -> str:
    counts: dict[str, int] = {}
    for record in records:
        group = str(record.get("category") or "unknown")
        counts[group] = counts.get(group, 0) + 1
    return ", ".join(f"{group}={count}" for group, count in sorted(counts.items()))


def _render_permission(record: dict) -> str:
    name = str(record.get("name") or "?")
    if len(name) > _MAX_RENDERED_PERMISSION_CHARS:
        name = name[: _MAX_RENDERED_PERMISSION_CHARS - 3] + "..."
    group = str(record.get("category") or "unknown")
    text = f"{name} [{group}"
    level = record.get("protection_level") or record.get("risk_category")
    if level:
        text += f", {level}"
    text += "]"
    max_sdk = record.get("max_sdk_version")
    if max_sdk is not None:
        text += f" (maxSdkVersion={max_sdk})"
    note = record.get("sdk_note")
    if note:
        text += f" ({note})"
    return text


def _render_permissions(records: list[dict]) -> str:
    rendered = "; ".join(
        _render_permission(record) for record in records[:_MAX_RENDERED_PERMISSIONS]
    )
    omitted = len(records) - _MAX_RENDERED_PERMISSIONS
    if omitted > 0:
        rendered += f" (+{omitted} more)"
    return rendered


class RiskEngine:
    """Combine static-analysis indicators with a bounded, labelled model signal.

    Scoring contract (milestone M6, documented in
    ``docs/audit/M6_COMPLETION_REPORT.md``):

    1. The score is built from **observed properties of the file** (static
       indicators). Each indicator contributes a fixed, documented number of
       points; ``min(raw, 100)`` caps the total.
    2. A model prediction may add **one bounded signal** worth at most
       ``ML_SIGNAL_MAX_WEIGHT * 100`` points, scaled by the model's confidence
       because confidence expresses how much the model output deserves to be
       trusted, and only ever presented at ``MEDIUM`` severity.
    3. Model confidence is **not** threat severity. A 99%-confident prediction
       and a 55%-confident prediction of the same behaviour describe the same
       asserted threat; only the reliability of the opinion differs. The
       severity of the model factor is therefore fixed and can never be raised
       to ``high``/``critical`` by confidence.
    4. A model prediction may never **reduce** the score. Evidence gathered
       from the file stands on its own; a benign prediction contributes nothing
       and suppresses nothing.
    5. The pre-M6 engine also multiplied the whole indicator total by 1.5 when
       the model predicted malware, so one model opinion both added up to 30
       points *and* inflated every static indicator by half. That double
       counting is removed.
    """

    def compute(
        self,
        features: FeatureVector,
        ml_result: MLResult | None,
        *,
        pe_evidence: dict | None = None,
        file_type: str = "",
    ) -> RiskResult:
        if not features:
            return RiskResult(
                score=0.0,
                level=RiskLevel.INCONCLUSIVE.value,
                breakdown=[],
                score_basis=(
                    "no file properties were extracted, so no indicators were scored"
                ),
                model_confidence=ml_result.confidence if ml_result else None,
                model_name=ml_result.model_name if ml_result else None,
                model_version=ml_result.model_version if ml_result else None,
            )

        factors = self._collect_factors(features, ml_result, pe_evidence)
        final_score = min(sum(f.contribution for f in factors), 100.0)
        level = self._determine_level(final_score)

        has_model_signal = any(f.evidence == EVIDENCE_MODEL_SIGNAL for f in factors)
        if ml_result is not None and (
            ml_result.report_only or not ml_result.enforcement_eligible
        ):
            # An advisory prediction is recorded and shown, but it is not a
            # threat signal in this score. Saying "no malicious signal" would be
            # false when the model predicted malicious: name the advisory
            # prediction and the governance state that kept it out of the score.
            if ml_result.prediction == 1 and ml_result.report_only:
                basis = (
                    "static analysis indicators only; the model separately "
                    "produced an advisory malicious prediction in report-only mode "
                    "that was not enforced"
                )
            elif ml_result.prediction == 1:
                basis = (
                    "static analysis indicators only; the model separately "
                    "produced an advisory malicious prediction that was not enforced"
                )
            elif ml_result.report_only:
                basis = (
                    "static analysis indicators only; the model score is report-only "
                    "and was not enforced"
                )
            else:
                basis = (
                    "static analysis indicators only; the model separately "
                    "produced an advisory prediction that was not enforced"
                )
        elif has_model_signal:
            basis = "static analysis indicators plus one bounded model signal"
        elif ml_result is not None:
            basis = "static analysis indicators only; the model produced no malicious signal"
        else:
            basis = "static analysis indicators only; no model prediction was available"

        return RiskResult(
            score=round(final_score, 1),
            level=level.value,
            breakdown=factors,
            score_basis=basis,
            model_confidence=ml_result.confidence if ml_result else None,
            model_name=ml_result.model_name if ml_result else None,
            model_version=ml_result.model_version if ml_result else None,
            finding_evidence=build_finding_evidence(
                breakdown=factors,
                features=features,
                pe_evidence=pe_evidence,
                ml_result=ml_result,
                file_type=file_type,
                score_basis=basis,
            ),
        )

    def _collect_factors(
        self,
        features: FeatureVector,
        ml_result: MLResult | None,
        pe_evidence: dict | None = None,
    ) -> list[RiskFinding]:
        factors: list[RiskFinding] = []

        if (
            ml_result is not None
            and ml_result.prediction == 1
            # An advisory (non-enforceable) prediction is recorded on the ML
            # result, but it is not used as a threat signal here: the model was
            # not approved to make that claim.
            and ml_result.enforcement_eligible
            and not ml_result.report_only
        ):
            label = "malicious"
            contribution = round(ml_result.confidence * ML_SIGNAL_MAX_WEIGHT * 100.0, 1)
            factors.append(
                RiskFinding(
                    factor_name="Model prediction (malicious)",
                    contribution=contribution,
                    description=(
                        f"Model {ml_result.model_name} v{ml_result.model_version} "
                        f"predicted {label} at {ml_result.confidence:.0%} confidence. "
                        "This is a probabilistic model output, not an observed "
                        "behaviour, and it does not raise indicator severity."
                    ),
                    severity=Severity.MEDIUM,
                    category="machine_learning",
                    evidence=EVIDENCE_MODEL_SIGNAL,
                )
            )

        pe = pe_evidence if isinstance(pe_evidence, dict) else {}
        entropy = features.get("entropy", 0)
        # PDF: whole-file entropy is dominated by standard content filters.
        # When the document carries no active content, compression is context,
        # not a packing signal. Unexplained high entropy still uses the generic
        # rule below.
        _pdf_filter_count = features.get("pdf_standard_filter_count")
        pdf_compressed_context = bool(
            isinstance(_pdf_filter_count, (int, float))
            and not isinstance(_pdf_filter_count, bool)
            and _pdf_filter_count > 0
            and not any(
                features.get(name)
                for name in (
                    "has_javascript",
                    "has_launch_action",
                    "has_open_action",
                    "has_embedded_files",
                )
            )
        )
        if features.get("apk_entropy_basis") == "container":
            # An APK's whole-file entropy is mostly the entropy of a compressed
            # ZIP container. It is preserved for reference but is not a
            # malicious structural signal. Only individually flagged entries
            # (encrypted or over-compressed) are scored, and ordinary
            # compressed DEX/resource/asset entries never are.
            archive = features.get("apk_archive")
            suspicious = (
                archive.get("suspicious_entries")
                if isinstance(archive, dict)
                else None
            )
            suspicious_count = (
                archive.get("suspicious_entry_count")
                if isinstance(archive, dict)
                else None
            )
            if not isinstance(suspicious_count, int):
                suspicious_count = len(suspicious) if isinstance(suspicious, list) else 0
            if isinstance(suspicious, list) and suspicious_count > 0:
                names = []
                for entry in suspicious[:8]:
                    if isinstance(entry, dict):
                        names.append(str(entry.get("name") or "?"))
                if suspicious_count > len(names):
                    names.append(f"(+{suspicious_count - len(names)} more)")
                container = features.get("apk_container_entropy")
                container_text = (
                    f"container entropy {float(container):.2f} is informational"
                    if isinstance(container, (int, float))
                    else "container entropy is informational"
                )
                factors.append(
                    RiskFinding(
                        factor_name="Suspicious APK Entries",
                        contribution=min(suspicious_count * 5.0, 20.0),
                        description=(
                            f"{suspicious_count} archive entry(ies) are encrypted or "
                            f"over-compressed ({container_text}; whole-file entropy "
                            "is not a malicious signal): "
                            + ", ".join(names)
                        ),
                        severity=Severity.MEDIUM,
                        category="structural",
                    )
                )
        elif isinstance(entropy, (int, float)) and entropy > 6.0 and not pdf_compressed_context:
            contrib = min((entropy - 6.0) / 2.0 * 20.0, 20.0)
            # Name the measurements the factor is derived from: whole-file
            # Shannon entropy, plus the highest section entropy when the
            # extractor measured it. The factor stays an aggregate, but a
            # reader can now locate the value in the extraction output.
            detail = f"File entropy is {entropy:.2f} (threshold: 6.0)"
            section_max = features.get("section_max_entropy")
            if isinstance(section_max, (int, float)) and section_max > 0:
                detail += f"; highest section entropy is {section_max:.2f}"
            sections = pe.get("section_entropy")
            if isinstance(sections, list):
                named = [
                    item
                    for item in sections
                    if isinstance(item, dict)
                    and item.get("name")
                    and isinstance(item.get("entropy"), (int, float))
                ]
                if named:
                    detail += "; sections: " + ", ".join(
                        f"{item['name']}={float(item['entropy']):.2f}"
                        for item in named[:4]
                    )
            # The measurement is reproducible, but a near-maximum value is
            # also expected for compressed/encrypted installer payloads. The
            # factor stays a heuristic, not proof of maliciousness.
            detail += (
                "; near-maximum entropy is also expected for compressed or "
                "encrypted installer payloads and is not proof of maliciousness"
            )
            context = _entropy_context(pe)
            if context:
                detail += "; " + "; ".join(context)
            factors.append(
                RiskFinding(
                    factor_name="High Entropy",
                    contribution=round(contrib, 1),
                    description=detail,
                    severity=Severity.HIGH if entropy > 7.0 else Severity.MEDIUM,
                    category="structural",
                )
            )
        elif (
            isinstance(entropy, (int, float))
            and entropy > 6.0
            and pdf_compressed_context
        ):
            # Compressed PDF content is reported for context with no risk
            # contribution. This is a category correction, not suppression:
            # genuine packing indicators (active content, unfiltered high
            # entropy) still take the generic path.
            count = int(_pdf_filter_count or 0)
            factors.append(
                RiskFinding(
                    factor_name="Compressed PDF Content",
                    contribution=0.0,
                    description=(
                        f"File entropy is {entropy:.2f}; {count} standard content "
                        "filter(s) (Flate/JPEG/JPX/CCITT/LZW) explain compressed "
                        "content. Compression is not packing evidence and does "
                        "not raise risk by itself."
                    ),
                    severity=Severity.LOW,
                    category="structural",
                )
            )

        suspicious_apis = features.get("suspicious_api_count", 0)
        if isinstance(suspicious_apis, (int, float)) and suspicious_apis > 0:
            contrib = min(suspicious_apis * 2.5, 25.0)
            # The count is import-table matches from a fixed keyword list.
            # A name like GetProcAddress or WriteFile is routine in ordinary
            # software, so this is an indicator, not proof of malice. Render
            # the exact matched names plus the rule that matched them, so the
            # number in the sentence is reproducible from the evidence.
            detail = (
                f"Import table matched {int(suspicious_apis)} suspicious "
                "indicator(s) from the fixed API/DLL keyword list; this is "
                "import presence, not observed calls or execution "
                "(indicator, not proof of malicious behavior)"
            )
            records = pe.get("suspicious_api_matches")
            if isinstance(records, list) and records:
                rendered = []
                duplicates = 0
                for record in records:
                    if not isinstance(record, dict):
                        continue
                    occurrences = record.get("occurrences", 1)
                    if isinstance(occurrences, int) and occurrences > 1:
                        duplicates += occurrences - 1
                    suffix = f" x{occurrences}" if occurrences and occurrences > 1 else ""
                    # A DLL match is the module itself, not a ``dll!api`` import.
                    if record.get("kind") == "dll":
                        match_name = str(record.get("dll", "?"))
                    else:
                        match_name = (
                            f"{record.get('dll', '?')}!{record.get('name', '?')}"
                        )
                    rendered.append(
                        f"{match_name} [{record.get('rule', '?')}]{suffix}"
                    )
                detail += "; exact matches: " + ", ".join(rendered[:8])
                if len(rendered) > 8:
                    detail += f" (+{len(rendered) - 8} more)"
                if duplicates:
                    detail += f"; {duplicates} duplicate import(s) counted once"
            else:
                dlls = pe.get("suspicious_dlls")
                if isinstance(dlls, list) and dlls:
                    detail += "; suspicious DLLs: " + ", ".join(
                        str(name) for name in dlls[:6]
                    )
                apis = pe.get("suspicious_apis")
                if isinstance(apis, list) and apis:
                    detail += "; matched imports: " + ", ".join(
                        str(name) for name in apis[:8]
                    )
                    if len(apis) > 8:
                        detail += f" (+{len(apis) - 8} more)"
            factors.append(
                RiskFinding(
                    factor_name="Suspicious API Imports",
                    contribution=round(contrib, 1),
                    description=detail,
                    severity=Severity.HIGH if suspicious_apis > 5 else Severity.MEDIUM,
                    category="static_indicator",
                )
            )

        has_encoded = features.get("has_encoded_payload", False)
        if has_encoded:
            factors.append(
                RiskFinding(
                    factor_name="Encoded Payload",
                    contribution=15.0,
                    description="Detected encoded/obfuscated payload in file",
                    severity=Severity.HIGH,
                    category="obfuscation",
                )
            )

        dangerous_perms = features.get("dangerous_permissions", 0)
        permission_details = features.get("permission_details")
        if isinstance(permission_details, list) and permission_details:
            # Structured path: one record per unique declared permission. The
            # count is derived from the records (never from a second count), so
            # a duplicate declaration cannot be scored twice.
            unique: dict[str, dict] = {}
            for record in permission_details:
                if not isinstance(record, dict):
                    continue
                name = str(record.get("name") or "")
                if name and name not in unique:
                    unique[name] = record

            dangerous: list[dict] = []
            special: list[dict] = []
            others: list[dict] = []
            for record in unique.values():
                bucket = _permission_bucket(record)
                if bucket == "dangerous_runtime":
                    dangerous.append(record)
                elif bucket == "special_access":
                    special.append(record)
                else:
                    others.append(record)

            if dangerous:
                contribution = min(
                    len(dangerous) * DANGEROUS_POINTS_PER_CAPABILITY,
                    DANGEROUS_POINTS_CAP,
                )
                groups = _permission_group_counts(dangerous)
                factors.append(
                    RiskFinding(
                        factor_name="Dangerous Runtime Permissions",
                        contribution=round(contribution, 1),
                        description=(
                            f"Manifest declares {len(dangerous)} dangerous "
                            "runtime permission(s) needing a runtime grant, "
                            f"contributing {contribution:.1f} points "
                            f"({DANGEROUS_POINTS_PER_CAPABILITY:.1f} each, "
                            f"capped at {DANGEROUS_POINTS_CAP:.1f}); by group: "
                            f"{groups}: "
                            + _render_permissions(dangerous)
                            + ". A manifest declaration is a request, not "
                            "evidence that a permission was granted or used at "
                            "runtime."
                        ),
                        severity=Severity.MEDIUM,
                        category="permissions",
                    )
                )

            if special:
                contribution = min(
                    len(special) * SPECIAL_ACCESS_POINTS_PER_CAPABILITY,
                    SPECIAL_ACCESS_POINTS_CAP,
                )
                factors.append(
                    RiskFinding(
                        factor_name="Special Access Permissions",
                        contribution=round(contribution, 1),
                        description=(
                            f"Manifest declares {len(special)} special-access "
                            "permission(s) (app-ops enabled in system settings, "
                            "not ordinary runtime dialogs), contributing "
                            f"{contribution:.1f} points "
                            f"({SPECIAL_ACCESS_POINTS_PER_CAPABILITY:.1f} each, "
                            f"capped at {SPECIAL_ACCESS_POINTS_CAP:.1f}); by "
                            f"group: {_permission_group_counts(special)}: "
                            + _render_permissions(special)
                            + ". A declaration is not evidence that the user "
                            "enabled the app-op."
                        ),
                        severity=Severity.MEDIUM,
                        category="permissions",
                    )
                )

            if others:
                # Disclosed, never scored: a normal permission is granted at
                # install and is not a dangerous capability, and privileged
                # permissions are not grantable to ordinary apps.
                factors.append(
                    RiskFinding(
                        factor_name="Other Declared Permissions (not scored)",
                        contribution=0.0,
                        description=(
                            f"{len(others)} declared permission(s) carry no "
                            "risk points under this policy; platform "
                            "classification shown: "
                            + _render_permissions(others)
                            + ". Normal permissions are granted at install and "
                            "are not dangerous; privileged levels are not "
                            "grantable to ordinary third-party apps; deprecated "
                            "requests do not grant the capability."
                        ),
                        severity=Severity.LOW,
                        category="permissions",
                    )
                )
        elif isinstance(dangerous_perms, (int, float)) and dangerous_perms > 0:
            contrib = min(
                dangerous_perms * DANGEROUS_POINTS_PER_CAPABILITY,
                DANGEROUS_POINTS_CAP,
            )
            factors.append(
                RiskFinding(
                    factor_name="Dangerous Runtime Permissions",
                    contribution=round(contrib, 1),
                    description=(
                        f"Manifest declares {int(dangerous_perms)} dangerous "
                        "runtime permission(s) (count only; names unavailable). "
                        "A manifest declaration is a request, not evidence that "
                        "a permission was granted or used at runtime."
                    ),
                    severity=Severity.MEDIUM,
                    category="permissions",
                )
            )

        network_indicators = features.get("num_network_indicators", 0) or features.get(
            "network_indicators", 0
        )
        if isinstance(network_indicators, (int, float)) and network_indicators > 0:
            contrib = min(network_indicators * 4.0, 20.0)
            factors.append(
                RiskFinding(
                    factor_name="Network Indicators",
                    contribution=round(contrib, 1),
                    description=(
                        f"Found {int(network_indicators)} external (non-local) "
                        "network-related indicator(s)"
                    ),
                    severity=Severity.MEDIUM,
                    category="network",
                )
            )

        num_embedded = features.get("num_embedded_files", 0)
        has_embedded = features.get("has_embedded_files", False)
        embedded_objects = num_embedded or (1 if has_embedded else 0)
        if isinstance(embedded_objects, (int, float)) and embedded_objects > 0:
            contrib = min(embedded_objects * 3.0, 15.0)
            factors.append(
                RiskFinding(
                    factor_name="Embedded Objects",
                    contribution=round(contrib, 1),
                    description=f"Contains {int(embedded_objects)} embedded objects",
                    severity=Severity.MEDIUM,
                    category="structural",
                )
            )

        archive_depth = features.get("nested_archive_depth", 0) or features.get("archive_depth", 0)
        if isinstance(archive_depth, (int, float)) and archive_depth > 2:
            contrib = min((archive_depth - 2) * 5.0, 15.0)
            factors.append(
                RiskFinding(
                    factor_name="Archive Complexity",
                    contribution=round(contrib, 1),
                    description=f"Nested archive depth: {int(archive_depth)}",
                    severity=Severity.LOW,
                    category="structural",
                )
            )

        obfuscation = features.get("obfuscation_score", 0)
        if isinstance(obfuscation, (int, float)) and obfuscation > 0:
            contrib = min(obfuscation * 10.0, 20.0)
            factors.append(
                RiskFinding(
                    factor_name="Obfuscation Indicators",
                    contribution=round(contrib, 1),
                    description=f"Obfuscation score: {obfuscation:.2f}",
                    severity=Severity.HIGH if obfuscation > 0.7 else Severity.MEDIUM,
                    category="obfuscation",
                )
            )

        dangerous_cmdlets = features.get("dangerous_cmdlet_count", 0)
        if isinstance(dangerous_cmdlets, (int, float)) and dangerous_cmdlets > 0:
            contrib = min(dangerous_cmdlets * 3.0, 18.0)
            language = features.get("script_language")
            if not isinstance(language, str) or not language or language == "unknown":
                language = "script"
            description = (
                f"Uses {int(dangerous_cmdlets)} dangerous {language} "
                "command(s) in invocation position"
            )
            evidence = features.get("dangerous_cmdlet_evidence")
            if isinstance(evidence, str) and evidence:
                description += f": {evidence}"
            factors.append(
                RiskFinding(
                    factor_name="Dangerous Cmdlets",
                    contribution=round(contrib, 1),
                    description=description,
                    severity=Severity.HIGH if dangerous_cmdlets > 3 else Severity.MEDIUM,
                    category="behavioral",
                )
            )

        has_iex = features.get("has_iex", False)
        if has_iex:
            factors.append(
                RiskFinding(
                    factor_name="Invoke-Expression (IEX)",
                    contribution=20.0,
                    description=(
                        "Uses IEX/Invoke-Expression — common in download cradles "
                        "and shellcode loaders"
                    ),
                    severity=Severity.CRITICAL,
                    category="behavioral",
                )
            )

        has_javascript = features.get("has_javascript", False)
        if has_javascript:
            factors.append(
                RiskFinding(
                    factor_name="Embedded JavaScript",
                    contribution=12.0,
                    description="PDF contains embedded JavaScript",
                    severity=Severity.HIGH,
                    category="behavioral",
                )
            )

        has_launch_action = features.get("has_launch_action", False) or features.get(
            "has_open_action", False
        )
        if has_launch_action:
            factors.append(
                RiskFinding(
                    factor_name="Auto-Launch Action",
                    contribution=10.0,
                    description="PDF has an auto-open/launch action",
                    severity=Severity.MEDIUM,
                    category="behavioral",
                )
            )

        has_exec = features.get("has_executable", False)
        if has_exec:
            factors.append(
                RiskFinding(
                    factor_name="Executable in Archive",
                    contribution=8.0,
                    description="Archive contains executable file(s)",
                    severity=Severity.MEDIUM,
                    category="behavioral",
                )
            )

        suspicious_filenames = features.get("has_suspicious_filename", False)
        if suspicious_filenames:
            factors.append(
                RiskFinding(
                    factor_name="Suspicious Filenames",
                    contribution=6.0,
                    description=(
                        "Archive contains files with suspicious names "
                        "(double extensions, etc.)"
                    ),
                    severity=Severity.LOW,
                    category="structural",
                )
            )

        suspicious_file_count = features.get("suspicious_file_count", 0)
        if isinstance(suspicious_file_count, (int, float)) and suspicious_file_count > 0:
            contrib = min(suspicious_file_count * 2.0, 10.0)
            factors.append(
                RiskFinding(
                    factor_name="Suspicious Files in Archive",
                    contribution=round(contrib, 1),
                    description=f"Archive contains {int(suspicious_file_count)} suspicious files",
                    severity=Severity.MEDIUM,
                    category="behavioral",
                )
            )

        has_vba_project = features.get("has_vba_project", False)
        if has_vba_project:
            factors.append(
                RiskFinding(
                    factor_name="Office Macro Project (VBA)",
                    contribution=12.0,
                    description=(
                        "The Office package carries a VBA macro project: "
                        f"{int(features.get('macro_part_count', 0) or 0)} macro part(s) "
                        "observed by name in the package structure. Macros are never "
                        "executed, opened or analysed here; a macro project is an "
                        "observed package property, not a verdict of malicious behaviour."
                    ),
                    severity=Severity.MEDIUM,
                    category="behavioral",
                )
            )

        return factors

    def _determine_level(self, score: float) -> RiskLevel:
        if score <= RISK_THRESHOLDS[RiskLevel.LOW]:
            return RiskLevel.LOW
        if score <= RISK_THRESHOLDS[RiskLevel.MEDIUM]:
            return RiskLevel.MEDIUM
        if score <= RISK_THRESHOLDS[RiskLevel.HIGH]:
            return RiskLevel.HIGH
        return RiskLevel.CRITICAL


risk_engine = RiskEngine()
