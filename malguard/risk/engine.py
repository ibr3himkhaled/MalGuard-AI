from __future__ import annotations

from malguard.common.constants import (
    EVIDENCE_MODEL_SIGNAL,
    ML_SIGNAL_MAX_WEIGHT,
    RISK_THRESHOLDS,
    RiskLevel,
)
from malguard.common.types import FeatureVector, MLResult, RiskFinding, RiskResult, Severity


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

        factors = self._collect_factors(features, ml_result)
        final_score = min(sum(f.contribution for f in factors), 100.0)
        level = self._determine_level(final_score)

        has_model_signal = any(f.evidence == EVIDENCE_MODEL_SIGNAL for f in factors)
        if ml_result is not None and ml_result.report_only:
            # Report-only scores are recorded but never enforced. The risk
            # engine must not describe the absence of a signal as if the model
            # had cleared the file: the shadow verdict lives beside this score
            # and is deliberately not folded into it.
            basis = (
                "static analysis indicators only; the model score is report-only "
                "and was not enforced"
            )
        else:
            basis = (
                "static analysis indicators plus one bounded model signal"
                if has_model_signal
                else (
                    "static analysis indicators only; the model produced no malicious signal"
                    if ml_result is not None
                    else "static analysis indicators only; no model prediction was available"
                )
            )

        return RiskResult(
            score=round(final_score, 1),
            level=level.value,
            breakdown=factors,
            score_basis=basis,
            model_confidence=ml_result.confidence if ml_result else None,
            model_name=ml_result.model_name if ml_result else None,
            model_version=ml_result.model_version if ml_result else None,
        )

    def _collect_factors(
        self, features: FeatureVector, ml_result: MLResult | None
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

        entropy = features.get("entropy", 0)
        if isinstance(entropy, (int, float)) and entropy > 6.0:
            contrib = min((entropy - 6.0) / 2.0 * 20.0, 20.0)
            factors.append(
                RiskFinding(
                    factor_name="High Entropy",
                    contribution=round(contrib, 1),
                    description=f"File entropy is {entropy:.2f} (threshold: 6.0)",
                    severity=Severity.HIGH if entropy > 7.0 else Severity.MEDIUM,
                    category="structural",
                )
            )

        suspicious_apis = features.get("suspicious_api_count", 0)
        if isinstance(suspicious_apis, (int, float)) and suspicious_apis > 0:
            contrib = min(suspicious_apis * 2.5, 25.0)
            factors.append(
                RiskFinding(
                    factor_name="Suspicious API Calls",
                    contribution=round(contrib, 1),
                    description=f"Found {int(suspicious_apis)} suspicious API calls",
                    severity=Severity.HIGH if suspicious_apis > 5 else Severity.MEDIUM,
                    category="behavioral",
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
        if isinstance(dangerous_perms, (int, float)) and dangerous_perms > 0:
            contrib = min(dangerous_perms * 5.0, 20.0)
            factors.append(
                RiskFinding(
                    factor_name="Dangerous Permissions",
                    contribution=round(contrib, 1),
                    description=f"Requested {int(dangerous_perms)} dangerous permissions",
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
                    description=f"Found {int(network_indicators)} network-related indicators",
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
            factors.append(
                RiskFinding(
                    factor_name="Dangerous Cmdlets",
                    contribution=round(contrib, 1),
                    description=f"Uses {int(dangerous_cmdlets)} dangerous PowerShell cmdlets",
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
