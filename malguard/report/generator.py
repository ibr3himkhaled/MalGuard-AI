from __future__ import annotations

from datetime import datetime
from pathlib import Path
from xml.sax.saxutils import escape as _xml_escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import PageBreak, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from config.settings import settings
from malguard.common.analysis_state import (
    build_completion,
    build_language_metadata,
    ml_inference_status,
)
from malguard.common.constants import EVIDENCE_MODEL_SIGNAL
from malguard.common.display import (
    format_score_percent,
    outcome_label,
    static_analysis,
    static_analysis_label,
)
from malguard.common.redaction import redact_host_paths
from malguard.common.types import AnalysisResult
from malguard.common.utils.file_utils import safe_ensure_dir
from malguard.ml.capability_view import (
    assert_no_paths,
    assert_no_universal_claims,
    capability_view,
    unsupported_ml_message,
)
from malguard.ml.explainability.local_explanation import UNIT_LOG_ODDS
from malguard.ml.inference import model_capability
from malguard.ml.threshold import is_calibrated
from malguard.report import design


def _summary_page_chrome(canvas, doc) -> None:
    """Summary report page header/footer with the shared page-number canvas."""
    canvas.saveState()
    canvas.setFont(design.FONT_MONO, 7.2)
    canvas.setFillColor(colors.HexColor(design.PALETTE["muted"]))
    canvas.drawString(
        design.MARGIN_X,
        design.PAGE_H - 0.40 * inch,
        "MALGUARD / SUMMARY REPORT",
    )
    canvas.setStrokeColor(colors.HexColor(design.PALETTE["line"]))
    canvas.setLineWidth(0.5)
    canvas.line(
        design.MARGIN_X,
        design.PAGE_H - 0.46 * inch,
        design.PAGE_W - design.MARGIN_X,
        design.PAGE_H - 0.46 * inch,
    )
    design._draw_footer(canvas)
    canvas.restoreState()


#: Rendered in place of a risk score for a result that was never scored. A
#: literal ``0`` would assert a measured low risk, which is a different claim.
NOT_SCORED = "-- not scored --"


def _is_scored(result: AnalysisResult) -> bool:
    """Whether this result's risk score was actually computed.

    Delegates to :attr:`AnalysisResult.is_scored`, which is the single
    definition. M6 found this rule duplicated in two places that had already
    drifted; there is now exactly one, on the type.
    """
    return result.is_scored


def _text(value: object) -> str:
    """Escape a value for interpolation into ReportLab ``Paragraph`` markup.

    ReportLab's Paragraph mini-language treats ``<img ...>``, ``<b>`` and
    ``<font ...>`` as real tags, so an unescaped uploader-supplied file name is a
    markup-injection sink. A file called ``<img src=x onerror=alert(1)>.exe``
    made reportlab attempt to load an image and the entire report 500'd. Escaping
    keeps the name visible as literal text, which is what a report should show.
    """
    return _xml_escape(redact_host_paths(str(value)))


class ReportGenerator:
    def __init__(self, report_dir: Path | None = None) -> None:
        self.report_dir = report_dir or settings.report_path
        safe_ensure_dir(self.report_dir)
        self.styles = getSampleStyleSheet()

    def _shap_section(self, result: AnalysisResult) -> Spacer | list:
        """Per-prediction SHAP contributions, or an explicit statement of absence."""
        story: list = [
            Paragraph("Why This Prediction (per-prediction SHAP)", self.styles["Heading2"])
        ]
        ml = result.ml_result
        explanation = ml.local_explanation if ml else None

        if explanation is None or not explanation.available:
            if ml is None:
                detail = (
                    "No model produced a prediction for this file, so there is "
                    "nothing to attribute."
                )
            elif explanation is not None and explanation.reason:
                detail = explanation.reason
            else:
                detail = "No verified per-prediction explanation was produced."
            story.append(
                Paragraph(
                    "No per-prediction explanation is available. " + _text(detail),
                    self.styles["Normal"],
                )
            )
            story.append(
                Paragraph(
                    "No substitute values are shown in place of a missing explanation.",
                    self.styles["Italic"],
                )
            )
            story.append(Spacer(1, 0.15 * inch))
            return story

        unit = "log-odds" if explanation.unit == UNIT_LOG_ODDS else "probability"
        story.append(
            Paragraph(
                f"Signed contributions that reconstruct this prediction only, in {unit} "
                f"units, measured against a {_text(explanation.baseline)}. Positive values "
                "push the model toward 'malicious' and negative values push it away. These "
                "are model attributions, not a measure of threat severity.",
                self.styles["Normal"],
            )
        )
        data = [["Feature", "Contribution"]]
        for name, value in explanation.contributions:
            data.append([_text(name), f"{value:+.4f}"])
        table = Table(data, colWidths=[3.6 * inch, 1.4 * inch])
        table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.grey),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.whitesmoke),
                    ("ALIGN", (1, 1), (1, -1), "RIGHT"),
                    ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                    ("FONTSIZE", (0, 0), (-1, -1), 9),
                    ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
                ]
            )
        )
        story.append(table)
        story.append(Spacer(1, 0.1 * inch))
        omitted = (
            f" {explanation.omitted} further contributing feature(s) are not listed "
            "individually."
            if explanation.omitted
            else ""
        )
        story.append(
            Paragraph(
                f"Base value {explanation.base_value:.4f} plus "
                f"{explanation.total_contribution:.4f} from all features equals "
                f"{explanation.reference_output:.4f}, the model's own output for this file "
                f"(additivity verified, error {explanation.additivity_error:.2e}).{omitted}",
                self.styles["Normal"],
            )
        )
        story.append(Spacer(1, 0.15 * inch))
        return story

    @staticmethod
    def _pe_subtype_label(subtype: str | None) -> str:
        """How the report names a PE subtype. Shared wording with the UI."""
        if not subtype:
            return "not determined"
        return {"win32": "Win32", "win64": "Win64", "dotnet": ".NET"}.get(
            subtype, str(subtype)
        )

    def _ml_section(self, result: AnalysisResult) -> list:
        """The verdict-and-model block: what ML said, or the sentence it did not.

        Split out of the report body so the wording is testable without building a
        PDF. Two rules hold in both branches:

        * A refusal carries **no model name and no probability**. There is no model
          and there is no number; printing either would be borrowing a claim from an
          analysis that never happened.
        * A refusal states *why*, in the same words the UI uses. A report that said
          "ML inference: not performed" while the UI said "not validated for Win64"
          would leave the reader unable to tell whether the file or the coverage was
          the problem, which is the only actionable half of that message.
        """
        story: list = [
            Paragraph("Detection Result", self.styles["Heading2"]),
            Paragraph(
                "Verdict: " + outcome_label(result.verdict),
                self.styles["Normal"],
            ),
        ]
        if result.status == "failed":
            story.append(
                Paragraph("Analysis status: FAILED", self.styles["Normal"])
            )
        if result.verdict in {"failed", "inconclusive"}:
            story.append(
                Paragraph(
                    "No malware verdict was reached for this file. This is not a clean "
                    "result and is not an absence of risk; it must not be read as "
                    "'not malicious'.",
                    self.styles["Normal"],
                )
            )
        if result.ml_result:
            story.append(
                Paragraph(
                    f"Model score (probability of the malicious class): "
                    f"{format_score_percent(result.ml_result.confidence)}",
                    self.styles["Normal"],
                )
            )
            predicted = result.ml_result.effective_prediction
            predicted_text = (
                "Not available"
                if predicted is None
                else ("Malicious" if predicted == 1 else "Benign")
            )
            story.append(
                Paragraph(
                    f"Model prediction: {predicted_text}",
                    self.styles["Normal"],
                )
            )
            story.append(
                Paragraph(
                    "Prediction status: "
                    + (
                        "Advisory"
                        if result.ml_result.prediction_is_advisory
                        else "Enforced"
                    ),
                    self.styles["Normal"],
                )
            )
            story.append(
                Paragraph(
                    f"Predicted class: {predicted_text}. "
                    "The score above is the model's positive-class probability, "
                    "not its confidence in the class it predicted.",
                    self.styles["Normal"],
                )
            )
            if not is_calibrated(result.ml_result.calibration_status):
                story.append(
                    Paragraph(
                        "This value is an uncalibrated model score, not a real-world "
                        "malware likelihood.",
                        self.styles["Italic"],
                    )
                )
            story.append(
                Paragraph(
                    "The model score describes the model's own certainty. It is not a "
                    "measure of how severe a threat would be.",
                    self.styles["Italic"],
                )
            )
            story.append(
                Paragraph(
                    f"Model: {_text(result.ml_result.model_name)} "
                    f"v{_text(result.ml_result.model_version)}",
                    self.styles["Normal"],
                )
            )
            story.append(
                Paragraph(
                    "Calibration: "
                    + (
                        "Calibrated"
                        if is_calibrated(result.ml_result.calibration_status)
                        else "Not recorded"
                    ),
                    self.styles["Normal"],
                )
            )
            if result.ml_result.configured_enforcement_mode:
                story.append(
                    Paragraph(
                        "Configured enforcement mode: "
                        + (
                            "Report-only"
                            if result.ml_result.configured_enforcement_mode
                            == "report_only"
                            else "Enforced"
                        ),
                        self.styles["Normal"],
                    )
                )
            story.append(
                Paragraph(
                    "Effective enforcement mode: "
                    + (
                        "Report-only"
                        if result.ml_result.effective_enforcement_mode == "report_only"
                        else "Enforced"
                        if result.ml_result.effective_enforcement_mode
                        else "Not available"
                    ),
                    self.styles["Normal"],
                )
            )
            if result.ml_result.threshold is not None:
                story.append(
                    Paragraph(
                        f"Decision threshold: {format_score_percent(result.ml_result.threshold)} "
                        f"(source: {_text(result.ml_result.threshold_source)}). "
                        "The model score is compared with this frozen threshold; "
                        "it is not a calibrated real-world likelihood.",
                        self.styles["Normal"],
                    )
                )
            if not result.ml_result.enforcement_eligible:
                story.append(
                    Paragraph(
                        "<b>Advisory model output (report-only).</b> "
                        + _text(
                            result.ml_result.enforcement_reason
                            or "This model is not approved for enforcement."
                        )
                        + " The prediction is recorded for analyst review and is "
                        "not the system verdict.",
                        self.styles["Normal"],
                    )
                )
            if result.verdict_reason:
                story.append(
                    Paragraph(
                        f"System verdict reason: {_text(result.verdict_reason)}",
                        self.styles["Normal"],
                    )
                )
            story.append(
                Paragraph(
                    f"Format: {_text((result.file_type or 'unknown').upper())}"
                    + (
                        f"; PE subtype: {_text(self._pe_subtype_label(result.pe_subtype))}"
                        if result.file_type == "pe"
                        else ""
                    ),
                    self.styles["Normal"],
                )
            )
            if result.ml_result.feature_schema_id:
                story.append(
                    Paragraph(
                        f"Feature schema: {result.ml_result.feature_schema_id}",
                        self.styles["Normal"],
                    )
                )
        else:
            story.append(
                Paragraph(
                    _text(
                        unsupported_ml_message(
                            file_type=result.file_type, subtype=result.pe_subtype
                        )
                    ),
                    self.styles["Normal"],
                )
            )
            reason = result.ml_error or result.error or (
                "no compatible model prediction was available for this file"
            )
            story.append(
                Paragraph(
                    f"ML inference: not performed ({_text(reason)})", self.styles["Normal"]
                )
            )
        story.append(Spacer(1, 0.15 * inch))
        return story

    @staticmethod
    def _authenticode_reason_label(reason: object) -> str:
        """Operator wording for the verification reason code.

        Unknown codes are passed through verbatim -- they are the extractor's
        own labels, never a claim invented here.
        """
        return {
            "successful": "Digest verified",
            "invalid_digest": "Invalid digest (file contents do not match the signature)",
            "certificate_error": "Certificate verification error",
            "countersigner_error": "Countersignature verification error",
            "inconsistent_digest_algorithm": "Inconsistent digest algorithm",
            "parse_error": "Signature could not be parsed",
            "not_applicable": "Not applicable (no signature)",
        }.get(str(reason or ""), str(reason or "Not available"))

    def _authenticode_section(self, result: AnalysisResult) -> list:
        """Authenticode presence, integrity, signer and program name, or an
        explicit absence.

        Presence (certificates are embedded) and integrity (the digest matches
        the file) are different claims and are printed on separate lines. A
        valid signature is evidence, never a benign verdict.
        """
        if result.file_type != "pe":
            return []
        story: list = [Paragraph("Authenticode Signature", self.styles["Heading2"])]
        record = result.authenticode
        if not isinstance(record, dict):
            story.append(
                Paragraph(
                    "Not available. This analysis has no recorded Authenticode "
                    "verification result, so no signature claim is made.",
                    self.styles["Normal"],
                )
            )
            story.append(Spacer(1, 0.15 * inch))
            return story

        num_certs = record.get("num_certs")
        try:
            present = int(num_certs or 0) > 0
        except (TypeError, ValueError):
            present = False
        integrity = str(record.get("signature_integrity") or "unavailable")
        if not present:
            integrity = "not_applicable"
        story.append(
            Paragraph(
                f"Signature: {'Present' if present else 'Absent'}",
                self.styles["Normal"],
            )
        )
        story.append(
            Paragraph(f"Integrity: {_text(integrity)}", self.styles["Normal"])
        )
        story.append(
            Paragraph(
                "Verification reason: "
                + _text(self._authenticode_reason_label(record.get("signature_reason"))),
                self.styles["Normal"],
            )
        )
        signer = record.get("signer_name")
        story.append(
            Paragraph(
                f"Signer: {_text(signer) if signer else 'Not available'}",
                self.styles["Normal"],
            )
        )
        program = record.get("program_name")
        story.append(
            Paragraph(
                f"Program name: {_text(program) if program else 'Not available'}",
                self.styles["Normal"],
            )
        )
        if "verified_publisher" in record:
            publisher = record.get("verified_publisher")
            story.append(
                Paragraph(
                    "Digest-verified signer: "
                    + (_text(publisher) if publisher else "Not verified"),
                    self.styles["Normal"],
                )
            )
        if record.get("signature_verified") is True:
            story.append(
                Paragraph(
                    "The Authenticode signature matches this file's digest. "
                    "Certificate-chain trust and current certificate validity "
                    "have not been evaluated.",
                    self.styles["Normal"],
                )
            )
        if "chain_validation" in record:
            story.append(
                Paragraph(
                    "Chain validation: "
                    + _text(record.get("chain_validation") or "not_evaluated"),
                    self.styles["Normal"],
                )
            )
        if "timestamp_present" in record:
            present_timestamp = record.get("timestamp_present")
            timestamp_text = (
                "Not available"
                if present_timestamp is None
                else ("Present (not validated)" if present_timestamp else "Absent")
            )
            story.append(
                Paragraph(
                    f"Timestamp: {timestamp_text}", self.styles["Normal"]
                )
            )
        if "certificate_validity" in record:
            story.append(
                Paragraph(
                    "Certificate validity: "
                    + _text(record.get("certificate_validity") or "not_evaluated"),
                    self.styles["Normal"],
                )
            )
        if present:
            story.append(
                Paragraph(
                    f"Certificates: {num_certs}; chain depth "
                    f"{record.get('chain_max_depth', 0)}; self-signed: "
                    f"{'yes' if record.get('self_signed') else 'no'}",
                    self.styles["Normal"],
                )
            )
            signed_at = record.get("latest_signing_time")
            try:
                signed_at_value = float(signed_at or 0)
            except (TypeError, ValueError):
                signed_at_value = 0.0
            if signed_at_value > 0:
                story.append(
                    Paragraph(
                        "Signing time: "
                        + datetime.fromtimestamp(signed_at_value).strftime(
                            "%Y-%m-%d %H:%M:%S"
                        ),
                        self.styles["Normal"],
                    )
                )
        story.append(
            Paragraph(
                "A valid signature states that the signature matches the file. It "
                "is not a malware verdict, and an invalid signature is evidence, "
                "not proof of malware.",
                self.styles["Italic"],
            )
        )
        story.append(Spacer(1, 0.15 * inch))
        return story

    def _capability_section(self, result: AnalysisResult) -> list:
        """What the scoring model can actually do, on the record.

        Rendered from :func:`malguard.ml.capability_view.capability_view`, the same
        renderer the dashboard uses. Two rules this section exists to enforce:

        * **No "universal model".** The word is not in the output and there is no
          code path that can produce it -- not even as the feature contract, which
          goes through :func:`contract_description` precisely because the raw label
          beside a model name reads as a coverage claim. The section instead states
          what was trained on, what was measured on, and what may be served: three
          different things, three rows.
        * **No filesystem paths.** Everything here is a label, a format name, a
          subtype name, an evidence class or a digest prefix. A report gets emailed
          to customers and filed with incidents; it should describe the model, not the
          machine it sits on.

        Rendered even when ML abstained. A reader holding a report for a Win64 file
        needs to know *why* there is no ML verdict, and the capability section is
        where the answer is.
        """
        capability = model_capability(
            result.ml_result.model_name if result.ml_result else None,
            result.ml_result.model_version if result.ml_result else None,
        )
        view = capability_view(capability)
        ctx = view.as_context()

        # Belt and braces: the shared renderer is not supposed to emit a path, and
        # this asserts it on the actual strings about to be written rather than
        # trusting that.
        assert_no_paths(list(ctx.values()) + list(ctx["limitations"]), where="report capability")
        assert_no_universal_claims(view.generated_claims(), where="report capability")

        story: list = [Paragraph("Model Capability", self.styles["Heading2"])]

        if not ctx["model"]:
            # Keep the actual format and the shared refusal sentence visible.
            # An absent capability record must not erase the reason ML abstained.
            format_label = _text((result.file_type or "unknown").upper())
            refusal = _text(
                unsupported_ml_message(
                    file_type=result.file_type, subtype=result.pe_subtype
                )
            )
            story.append(
                Paragraph(
                    f"Format: {format_label}. {refusal} "
                    "No model capability record was found, so no ML coverage "
                    "is claimed.",
                    self.styles["Normal"],
                )
            )
            story.append(Spacer(1, 0.15 * inch))
            return story

        story.append(
            Paragraph(
                f"Model {_text(ctx['model'])}; feature contract "
                f"{_text(ctx['contract_description'])}; deployment status: "
                f"{_text(ctx['deployment_status'])}.",
                self.styles["Normal"],
            )
        )
        story.append(
            Paragraph(
                _text(ctx["capability_scope"]), self.styles["Normal"]
            )
        )
        if ctx["is_experimental"]:
            story.append(
                Paragraph(
                    "<b>Experimental capability &mdash; not production-active.</b> "
                    "Treat any verdict from this model as provisional.",
                    self.styles["Normal"],
                )
            )

        rows = [
            ["Axis", "Formats", "PE subtypes"],
            [
                "Trained on",
                _text(ctx["trained_formats"]),
                _text(ctx["trained_subtypes"]),
            ],
            [
                "Evaluated on",
                _text(ctx["evaluated_formats"]),
                _text(ctx["evaluated_subtypes"]),
            ],
            [
                "Supported for inference",
                _text(ctx["supported_formats"]),
                _text(ctx["supported_subtypes"]),
            ],
        ]
        table = Table(rows, colWidths=[1.6 * inch, 2.0 * inch, 2.4 * inch])
        table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.grey),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.whitesmoke),
                    ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                    ("FONTSIZE", (0, 0), (-1, -1), 8),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
                ]
            )
        )
        story.append(table)
        story.append(Spacer(1, 0.1 * inch))

        if ctx["schema_id"]:
            story.append(
                Paragraph(
                    f"Feature schema id {_text(ctx['schema_id'])} "
                    f"({_text(ctx['schema_id_kind'])}).",
                    self.styles["Normal"],
                )
            )
        if ctx["artifact_state"]:
            digest = ctx["artifact_digest_prefix"]
            story.append(
                Paragraph(
                    "Artifact binding: "
                    + _text(ctx["artifact_state"])
                    + (f" (sha256 {digest}...)" if digest else ""),
                    self.styles["Normal"],
                )
            )

        if ctx["evaluation_coverage"]:
            story.append(
                Paragraph("Evaluation coverage (per format/subtype)", self.styles["Heading3"])
            )
            coverage_rows = [["Population", "Metric", "Evidence class"]]
            for fmt, metric, cls in capability.per_format_metrics:
                coverage_rows.append(
                    [fmt.upper(), _text(metric.replace("_", " ")), cls]
                )
            for subtype in capability.evaluation_subtypes:
                coverage_rows.append(
                    [
                        f"PE {subtype.value}",
                        "declared evaluation",
                        capability.evaluation_subtypes_state.value,
                    ]
                )
            coverage = Table(coverage_rows, colWidths=[1.2 * inch, 3.0 * inch, 1.4 * inch])
            coverage.setStyle(
                TableStyle(
                    [
                        ("BACKGROUND", (0, 0), (-1, 0), colors.lightgrey),
                        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                        ("FONTSIZE", (0, 0), (-1, -1), 8),
                        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
                    ]
                )
            )
            story.append(coverage)

        if ctx["limitations"]:
            story.append(Paragraph("Known limitations", self.styles["Heading3"]))
            for item in ctx["limitations"]:
                story.append(
                    Paragraph(f"&bull; {_text(item)}", self.styles["Normal"])
                )
            story.append(
                Paragraph(
                    "These limitations are recorded by the model artifact itself. "
                    "They are stated here rather than omitted because a reader "
                    "deciding whether to trust a score needs them.",
                    self.styles["Italic"],
                )
            )

        story.append(Spacer(1, 0.15 * inch))
        return story

    def _completion_section(self, result: AnalysisResult) -> list:
        """Named completion dimensions, with the denominator each one uses.

        A finished workflow is not a complete inspection. This section repeats
        the same vocabulary as the API and the dashboard so a reader cannot
        mistake 3-of-3 applicable engines for total analysis coverage.
        """
        completion = build_completion(result, ml_inference_status(result))
        if not completion.get("workflow_status"):
            return []
        completed = completion.get("engines_completed")
        configured = completion.get("engines_configured_total")
        core = completion.get("core_analysis") or {}
        optional = completion.get("optional_enrichment") or {}
        lines = [
            f"Workflow: {_text(completion['workflow_status'])}",
            (
                "Structural validation: "
                f"{_text(completion['structural_validation'])}; "
                f"static extraction: {_text(completion['static_extraction'])}"
                + (
                    f" ({_text(completion['static_extraction_reason'])})"
                    if completion.get("static_extraction_reason")
                    else ""
                )
            ),
            (
                "ML coverage: "
                f"{_text(completion['ml_coverage'])}"
                + (f" ({_text(completion['ml_status'])})" if completion.get("ml_status") else "")
            ),
            (
                f"Core analysis: {core.get('status', 'unknown')} "
                f"({_text(core.get('label', 'Analysis Unknown'))}) — "
                f"{_text(core.get('basis', 'core analysis status not recorded'))}"
            ),
            (
                f"Optional enrichment: {optional.get('status', 'unknown')} "
                f"({_text(optional.get('label', 'Optional Enrichment Unknown'))}) — "
                f"{_text(optional.get('basis', 'optional enrichment status not recorded'))}"
            ),
        ]
        core_states = core.get("engine_states")
        if isinstance(core_states, dict) and core_states:
            lines.append(
                "Core engine states: "
                + "; ".join(
                    f"{_text(name)}={_text(state)}"
                    for name, state in sorted(core_states.items())
                )
                + "."
            )
        optional_states = optional.get("engine_states")
        if isinstance(optional_states, dict) and optional_states:
            lines.append(
                "Optional engine states: "
                + "; ".join(
                    f"{_text(name)}={_text(state)}"
                    for name, state in sorted(optional_states.items())
                )
                + "."
            )
        optional_excluded = optional.get("engines_excluded")
        if isinstance(optional_excluded, dict) and optional_excluded:
            lines.append(
                "Optional engines excluded (not successes, not failures, not in "
                "the denominator): "
                + "; ".join(
                    f"{_text(name)}={_text(state)}"
                    for name, state in sorted(optional_excluded.items())
                )
                + "."
            )
        # Legacy combined fields stay visible for old report consumers without
        # being presented as a denominator for either separated structure.
        if completed is not None or configured is not None:
            lines.append(
                "Legacy combined engine execution: "
                f"{_text(completion['engine_execution'])} "
                f"({completed if completed is not None else 'unknown'} of "
                f"{configured if configured is not None else 'unknown'}); "
                "authoritative coverage is the separated core analysis and "
                "optional enrichment above."
            )
        diagnostics = getattr(result, "feature_diagnostics", None)
        if isinstance(diagnostics, dict) and not diagnostics.get("diagnostics_failed"):
            measured = diagnostics.get("measured_count")
            expected = diagnostics.get("expected_count")
            if measured is not None and expected is not None:
                inputs = f"{measured} of {expected} measured"
            else:
                inputs = f"{diagnostics.get('observed_count', 0)} observed names"
            warnings = diagnostics.get("warnings") or []
            lines.append(
                "Model input diagnostics: "
                f"{inputs}, {diagnostics.get('policy_filled_count', 0)} policy-filled, "
                f"{diagnostics.get('missing_required_count', 0)} missing, "
                f"{diagnostics.get('unexpected_count', 0)} unexpected, "
                f"{diagnostics.get('type_mismatch_count', 0)} type mismatched; "
                f"model input {_text(diagnostics.get('model_input_status', 'unknown'))}"
                + (
                    f"; warnings: {', '.join(_text(w) for w in list(warnings)[:5])}"
                    if warnings
                    else ""
                )
                + "."
            )
        extraction_record = getattr(result, "extraction_provenance", None)
        if isinstance(extraction_record, dict):
            fills = [
                *(extraction_record.get("default_value_names") or []),
                *(extraction_record.get("contract_default_value_names") or []),
            ]
            if fills:
                lines.append(
                    "Extraction policy-filled features (not measurements): "
                    + ", ".join(_text(name) for name in dict.fromkeys(fills))
                    + "."
                )
        security = (
            result.analysis_evidence.get("security_intelligence")
            if isinstance(result.analysis_evidence, dict)
            else None
        )
        if isinstance(security, dict):
            verdicts = security.get("engine_verdicts")
            if isinstance(verdicts, dict) and verdicts:
                engine_parts = []
                for name, verdict in verdicts.items():
                    if not isinstance(verdict, dict):
                        continue
                    detail = _text(verdict.get("status", "unknown"))
                    error = verdict.get("error")
                    if isinstance(error, str) and error:
                        detail += f" ({_text(error)})"
                    engine_parts.append(f"{_text(name)}={detail}")
                if engine_parts:
                    lines.append("Engine states: " + "; ".join(engine_parts) + ".")
            security_limits = security.get("limitations")
            if isinstance(security_limits, list):
                rendered_limits = [
                    _text(item)
                    for item in security_limits
                    if isinstance(item, str) and item.strip()
                ]
                if rendered_limits:
                    lines.append(
                        "Inspection limitations: " + " ".join(rendered_limits)
                    )
        lines.append(
            f"Analysis complete: "
            f"{'yes' if completion['analysis_complete'] else 'no'} — "
            f"{_text(core.get('label', 'Analysis Unknown'))}: "
            f"{_text(completion['analysis_complete_meaning'])}"
        )
        lines.append(
            "Optional enrichment complete: "
            f"{'yes' if optional.get('complete') else 'no'} — "
            f"{_text(optional.get('basis', ''))}"
        )
        story: list = [Paragraph("Analysis Completion", self.styles["Heading2"])]
        story.extend(Paragraph(line, self.styles["Normal"]) for line in lines)
        story.append(Spacer(1, 0.15 * inch))
        return story

    def _deobfuscation_section(self, result: AnalysisResult) -> list:
        """Concise, inert deobfuscation summary. Never renders executable content."""
        deob = getattr(result, "deobfuscation", None)
        if not isinstance(deob, dict):
            env = result.analysis_evidence if isinstance(result.analysis_evidence, dict) else {}
            deob = env.get("deobfuscation") if isinstance(env, dict) else None
        if not isinstance(deob, dict):
            return []

        story = [Paragraph("Deobfuscation Analysis", self.styles["Heading2"])]
        status = str(deob.get("status") or "not_detected")
        techniques = ", ".join(str(t) for t in (deob.get("techniques_applied") or [])[:8]) or "none"
        file_type = str(deob.get("file_type") or result.file_type or "")
        if file_type in {"ooxml", "legacy_office"}:
            if deob.get("detected_language") == "vba":
                language_line = "Macro evidence: VBA project confirmed"
            elif status == "failed":
                language_line = "Macro evidence: VBA inspection incomplete"
            else:
                language_line = "Macro evidence: no VBA project found"
        else:
            metadata = build_language_metadata(result)
            language_line = (
                "Primary language: "
                f"{_text(metadata.get('primary_language') or 'not recorded')}"
                + (
                    " (derived from stored routing metadata)"
                    if metadata.get("primary_language_source") == "legacy_ml_routing_metadata"
                    else ""
                )
            )
        for line in [
            f"Status: {_text(status)}",
            language_line,
        ]:
            story.append(Paragraph(line, self.styles["Normal"]))
        if file_type not in {"ooxml", "legacy_office"}:
            embedded = (build_language_metadata(result) or {}).get(
                "embedded_interpreters"
            )
            if embedded:
                story.append(
                    Paragraph(
                        "Embedded interpreter: " + _text(", ".join(str(i) for i in embedded)),
                        self.styles["Normal"],
                    )
                )
            story.append(
                Paragraph(
                    "Deobfuscation language: "
                    f"{_text(deob.get('detected_language') or 'unknown')} "
                    "(decoder-table selection, not the file language)",
                    self.styles["Normal"],
                )
            )
            decoded_language = (build_language_metadata(result) or {}).get(
                "decoded_content_language"
            )
            if decoded_language:
                story.append(
                    Paragraph(
                        f"Decoded content language: {_text(decoded_language)}",
                        self.styles["Normal"],
                    )
                )
        for line in [
            f"Obfuscation detected: {'yes' if deob.get('obfuscation_detected') else 'no'}",
            f"Decoded: {'yes' if deob.get('decoded') else ('partial' if deob.get('partially_decoded') else 'no')}",
            f"Depth reached: {deob.get('depth_reached', 0)}",
            f"Techniques: {_text(techniques)}",
        ]:
            story.append(Paragraph(line, self.styles["Normal"]))
        if deob.get("limit_reached"):
            story.append(Paragraph(f"Safety limit reached: {_text(deob.get('limit_reached'))}", self.styles["Normal"]))
        warnings = deob.get("warnings") or []
        if warnings:
            story.append(
                Paragraph(
                    f"Warnings: {_text('; '.join(str(w) for w in warnings[:3]))}",
                    self.styles["Normal"],
                )
            )
        errors = deob.get("errors") or []
        if errors:
            story.append(
                Paragraph(
                    f"Errors: {_text('; '.join(str(e) for e in errors[:3]))}",
                    self.styles["Normal"],
                )
            )
        decoded = deob.get("decoded_content")
        if isinstance(decoded, str) and decoded.strip():
            preview = decoded[:600] + ("… [truncated]" if len(decoded) > 600 else "")
            story.append(Paragraph("Decoded content preview (escaped inert text):", self.styles["Italic"]))
            story.append(Paragraph(_text(preview), self.styles["Code"] if "Code" in self.styles else self.styles["Normal"]))
        story.append(Spacer(1, 0.15 * inch))
        return story

    def _global_importance_section(self, result: AnalysisResult) -> Spacer | list:
        """Model-wide importance, kept explicitly separate from the local view."""
        story: list = [
            Paragraph("Global Feature Importance (model-wide)", self.styles["Heading2"])
        ]
        ml = result.ml_result
        if ml is None or not ml.feature_importance:
            detail = (
                "No model ran for this analysis, so the model reports no feature importance."
                if ml is None
                else "The model that scored this file does not expose a feature-importance "
                "ranking. This is not a finding that the model has no influential "
                "features: the question could not be answered, so nothing is asserted."
            )
            story.append(Paragraph(_text(detail), self.styles["Normal"]))
            story.append(Spacer(1, 0.15 * inch))
            return story

        kind = ml.feature_importance_kind
        origin = {
            "impurity": "impurity-based gains assigned during training",
            "coefficient": "the model's fitted coefficients",
        }.get(kind, "values whose derivation the model does not report")
        story.append(
            Paragraph(
                f"One ranking for the whole model, from {_text(ml.model_name)} "
                f"v{_text(ml.model_version)}: {origin}. The same values apply to every file "
                "this model scores, so they show which features the model leans on, not why "
                "this file was scored. They are unsigned, carry no direction, and are not "
                "SHAP values.",
                self.styles["Normal"],
            )
        )
        data = [["Feature", f"Global importance ({kind})"]]
        for name, value in list(ml.feature_importance.items())[:15]:
            data.append([_text(name), f"{value:.4f}"])
        table = Table(data, colWidths=[3.6 * inch, 1.4 * inch])
        table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.grey),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.whitesmoke),
                    ("ALIGN", (1, 1), (1, -1), "RIGHT"),
                    ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                    ("FONTSIZE", (0, 0), (-1, -1), 9),
                    ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
                ]
            )
        )
        story.append(table)
        story.append(Spacer(1, 0.15 * inch))
        return story

    def _correlation_section(self, result: AnalysisResult) -> list:
        """Static + ML evidence correlation (report-only, never a verdict input)."""
        from malguard.evidence.correlation import correlate

        correlation = correlate(result)
        story: list = [
            Paragraph("Static + ML Evidence Correlation", self.styles["Heading2"])
        ]
        story.append(
            Paragraph(f"Status: {_text(correlation.status)}", self.styles["Normal"])
        )
        story.append(Paragraph(_text(correlation.summary), self.styles["Normal"]))
        if correlation.ml is not None:
            story.append(
                Paragraph(
                    "Model: "
                    f"{_text(correlation.ml.get('model_name'))} "
                    f"v{_text(correlation.ml.get('model_version'))} "
                    f"({_text(correlation.ml.get('prediction_status'))})",
                    self.styles["Normal"],
                )
            )
        for item in correlation.limitations:
            story.append(
                Paragraph(f"&bull; {_text(item)}", self.styles["Italic"])
            )
        story.append(Spacer(1, 0.15 * inch))
        return story

    def generate_pdf(self, result: AnalysisResult, output_path: Path | None = None) -> Path:
        if output_path is None:
            output_path = self.report_dir / f"report_{result.sha256[:16]}.pdf"
        # Re-assert the directory at write time. ``self.report_dir`` is captured
        # when this singleton is constructed at import time, so if the report
        # location is reconfigured afterwards -- which is exactly what the test
        # harness does -- the directory it points at has never been created and
        # reportlab fails deep inside ``build()`` with a bare FileNotFoundError.
        safe_ensure_dir(output_path.parent)

        doc = SimpleDocTemplate(
            str(output_path),
            pagesize=letter,
            title=f"MalGuard AI Report - {result.file_name}",
        )

        from datetime import timezone

        story = []
        timestamp = (result.completed_at or result.started_at).astimezone(timezone.utc)
        report_id = f"MG-{result.sha256[:12].upper()}"
        story.extend(
            design.Masthead(
                "Malware Analysis Report",
                "Static evidence, model governance and analyst-ready findings",
                report_id,
                timestamp.strftime("%Y-%m-%d %H:%M UTC"),
            )
        )
        story.append(design.SectionHeader("01", "Executive Summary")[0])
        story.append(design.VerdictPanel(result))
        story.append(
            design.RiskGauge(
                result.risk_result.score if _is_scored(result) else None,
                result.risk_result.level,
                scored=_is_scored(result),
            )
        )
        story.append(
            design.MetricGrid(
                [
                    ("File", _text(result.file_name)),
                    ("SHA-256", result.sha256),
                    ("Format", (result.file_type or "unknown").upper()),
                    ("Size", f"{result.file_size:,} bytes"),
                ]
            )
        )
        if result.ml_result is not None and (
            result.ml_result.report_only
            or result.ml_result.enforcement_eligible is False
        ):
            story.append(
                Paragraph(
                    "<b>Advisory ML output (report-only).</b> "
                    "The model output is recorded for review and was not enforced.",
                    self.styles["Normal"],
                )
            )
        story.append(Spacer(1, 0.18 * inch))

        # Detailed technical material begins after the executive cover so the
        # first page remains a self-contained summary and SHAP starts on a later
        # page instead of being buried beneath the file-identity block.
        story.append(PageBreak())
        story.extend(self._ml_section(result))
        story.extend(self._correlation_section(result))
        story.extend(self._authenticode_section(result))
        story.extend(self._capability_section(result))
        story.extend(self._shap_section(result))
        story.extend(self._global_importance_section(result))

        story.append(Paragraph("Risk Assessment", self.styles["Heading2"]))
        if _is_scored(result):
            story.append(
                Paragraph(
                    f"Risk Score: {result.risk_result.score}/100",
                    self.styles["Normal"],
                )
            )
        else:
            story.append(
                Paragraph("No risk score was produced for this file.", self.styles["Normal"])
            )
        story.append(
            Paragraph(
                f"Risk Level: {result.risk_result.level.upper()}",
                self.styles["Normal"],
            )
        )
        story.append(
            Paragraph(
                f"Score basis: {_text(result.risk_result.score_basis)}",
                self.styles["Normal"],
            )
        )
        story.append(Spacer(1, 0.15 * inch))

        if _is_scored(result) and result.risk_result.breakdown:
            story.append(Paragraph("Risk Breakdown", self.styles["Heading2"]))
            story.append(
                Paragraph(
                    "An 'observed' factor is a property read out of the file. A 'model "
                    "output' factor is a probabilistic prediction and is not a confirmed "
                    "behaviour.",
                    self.styles["Italic"],
                )
            )
            data = [["Factor", "Contribution", "Severity", "Evidence"]]
            for f in result.risk_result.breakdown:
                data.append(
                    [
                        _text(f.factor_name),
                        f"{f.contribution:.1f}",
                        _text(
                            f.severity.value
                            if hasattr(f.severity, "value")
                            else f.severity
                        ).upper(),
                        (
                            "model output"
                            if f.evidence == EVIDENCE_MODEL_SIGNAL
                            else "observed"
                        ),
                    ]
                )
            table = Table(data, colWidths=[2.3 * inch, 1 * inch, 0.9 * inch, 1.5 * inch])
            table.setStyle(
                TableStyle(
                    [
                        ("BACKGROUND", (0, 0), (-1, 0), colors.grey),
                        ("TEXTCOLOR", (0, 0), (-1, 0), colors.whitesmoke),
                        ("ALIGN", (0, 0), (-1, -1), "CENTER"),
                        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                        ("FONTSIZE", (0, 0), (-1, -1), 9),
                        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
                    ]
                )
            )
            story.append(table)
            story.append(Spacer(1, 0.15 * inch))
        elif _is_scored(result):
            static_status, static_reason = static_analysis(result)
            story.append(
                Paragraph(
                    _text(static_analysis_label(static_status)),
                    self.styles["Normal"],
                )
            )
            if static_reason:
                story.append(Paragraph(_text(static_reason), self.styles["Italic"]))
            story.append(Spacer(1, 0.15 * inch))

        story.append(Paragraph("Explanation", self.styles["Heading2"]))
        story.append(Paragraph(_text(result.explanation), self.styles["Normal"]))
        story.append(Spacer(1, 0.15 * inch))

        # completed_at is Optional: failed and still-running analyses have none.
        completed_at = (
            result.completed_at.isoformat()
            if result.completed_at
            else "not completed"
        )
        story.append(
            Paragraph(
                f"Analysis completed: {completed_at}",
                self.styles["Normal"],
            )
        )
        story.extend(self._completion_section(result))
        story.extend(self._deobfuscation_section(result))

        doc.mg_report_id = report_id
        doc.build(
            story,
            onFirstPage=design.cover_page,
            onLaterPages=design.page_chrome,
            canvasmaker=design.NumberedCanvas,
        )
        return output_path

    def generate_summary_pdf(
        self, results: list[AnalysisResult], output_path: Path | None = None
    ) -> Path:
        if output_path is None:
            stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            output_path = self.report_dir / f"summary_{stamp}.pdf"
        safe_ensure_dir(output_path.parent)

        doc = SimpleDocTemplate(
            str(output_path),
            pagesize=letter,
            title="MalGuard AI - Summary Report",
        )

        story = []
        story.append(Paragraph("MalGuard AI - Summary Report", self.styles["Title"]))
        story.append(Spacer(1, 0.25 * inch))

        total = len(results)
        counts = {"malicious": 0, "benign": 0, "inconclusive": 0, "failed": 0}
        for r in results:
            counts[r.verdict] = counts.get(r.verdict, 0) + 1
        scored = [r for r in results if _is_scored(r)]
        unscored = total - len(scored)
        avg_risk = sum(r.risk_result.score for r in scored) / len(scored) if scored else 0

        story.append(Paragraph("Overview", self.styles["Heading2"]))
        story.append(Paragraph(f"Total Files Analyzed: {total}", self.styles["Normal"]))
        story.append(Paragraph(f"Malicious: {counts['malicious']}", self.styles["Normal"]))
        story.append(Paragraph(f"Benign: {counts['benign']}", self.styles["Normal"]))
        story.append(
            Paragraph(f"Inconclusive: {counts['inconclusive']}", self.styles["Normal"])
        )
        story.append(Paragraph(f"Failed: {counts['failed']}", self.styles["Normal"]))
        if scored:
            story.append(
                Paragraph(
                    f"Average Risk Score: {avg_risk:.1f}/100 "
                    f"(across {len(scored)} scored file(s))",
                    self.styles["Normal"],
                )
            )
        else:
            story.append(
                Paragraph("Average Risk Score: not available", self.styles["Normal"])
            )
        if unscored:
            story.append(
                Paragraph(
                    f"{unscored} file(s) were not scored and are excluded from the "
                    "average. A missing score is not a low score.",
                    self.styles["Italic"],
                )
            )
        story.append(
            Paragraph(
                f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
                self.styles["Normal"],
            )
        )
        story.append(Spacer(1, 0.25 * inch))

        story.append(Paragraph("Scan Results", self.styles["Heading2"]))
        data = [["File Name", "Type", "Verdict", "Risk Score", "Date"]]
        for r in sorted(results, key=lambda x: x.completed_at or x.started_at, reverse=True):
            date_str = r.completed_at.strftime("%Y-%m-%d %H:%M") if r.completed_at else "N/A"
            data.append(
                [
                    r.file_name[:30],
                    r.file_type.upper(),
                    outcome_label(r.verdict),
                    f"{r.risk_result.score:.0f}" if _is_scored(r) else NOT_SCORED,
                    date_str,
                ]
            )

        table = Table(
            data,
            colWidths=[2.2 * inch, 0.8 * inch, 1 * inch, 0.8 * inch, 1.2 * inch],
            repeatRows=1,
        )
        table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.grey),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.whitesmoke),
                    ("ALIGN", (0, 0), (-1, -1), "CENTER"),
                    ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                    ("FONTSIZE", (0, 0), (-1, -1), 8),
                    ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
                    (
                        "ROWBACKGROUNDS",
                        (0, 1),
                        (-1, -1),
                        [colors.white, colors.Color(0.95, 0.95, 0.95)],
                    ),
                ]
            )
        )
        story.append(table)

        doc.mg_report_id = "SUMMARYREPORT"
        doc.build(
            story,
            onFirstPage=_summary_page_chrome,
            onLaterPages=_summary_page_chrome,
            canvasmaker=design.NumberedCanvas,
        )
        return output_path


report_generator = ReportGenerator()
