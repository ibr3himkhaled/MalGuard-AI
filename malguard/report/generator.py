from __future__ import annotations

from datetime import datetime
from pathlib import Path
from xml.sax.saxutils import escape as _xml_escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from config.settings import settings
from malguard.common.constants import EVIDENCE_MODEL_SIGNAL
from malguard.common.types import AnalysisResult
from malguard.common.utils.file_utils import safe_ensure_dir
from malguard.ml.explainability.local_explanation import UNIT_LOG_ODDS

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
    return _xml_escape(str(value))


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
                else "The model that scored this file does not expose a feature-importance ranking."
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

        story = []
        story.append(Paragraph("MalGuard AI - Malware Analysis Report", self.styles["Title"]))
        story.append(Spacer(1, 0.25 * inch))

        story.append(Paragraph(f"File: {_text(result.file_name)}", self.styles["Heading2"]))
        story.append(Paragraph(f"Type: {_text(result.file_type)}", self.styles["Normal"]))
        story.append(Paragraph(f"SHA-256: {result.sha256}", self.styles["Normal"]))
        story.append(Paragraph(f"Size: {result.file_size:,} bytes", self.styles["Normal"]))
        story.append(Spacer(1, 0.15 * inch))

        story.append(Paragraph("Detection Result", self.styles["Heading2"]))
        story.append(Paragraph(f"Verdict: {result.verdict.upper()}", self.styles["Normal"]))
        if result.verdict in {"failed", "inconclusive"}:
            story.append(
                Paragraph(
                    "No malware verdict was reached for this file. This is not a clean "
                    "result and must not be read as 'not malicious'.",
                    self.styles["Normal"],
                )
            )
        if result.ml_result:
            story.append(
                Paragraph(
                    f"Model score (probability of the malicious class): "
                    f"{result.ml_result.confidence:.1%}",
                    self.styles["Normal"],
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
            if result.ml_result.feature_schema_id:
                story.append(
                    Paragraph(
                        f"Feature schema: {result.ml_result.feature_schema_id}",
                        self.styles["Normal"],
                    )
                )
        else:
            reason = result.ml_error or result.error or (
                "no compatible model prediction was available for this file"
            )
            story.append(
                Paragraph(
                    f"ML inference: not performed ({_text(reason)})", self.styles["Normal"]
                )
            )
        story.append(Spacer(1, 0.15 * inch))

        story.extend(self._shap_section(result))
        story.extend(self._global_importance_section(result))

        story.append(Paragraph("Risk Assessment", self.styles["Heading2"]))
        story.append(
            Paragraph(f"Risk Score: {result.risk_result.score}/100", self.styles["Normal"])
        )
        story.append(
            Paragraph(
                f"Risk Level: {result.risk_result.level.upper()}", self.styles["Normal"]
            )
        )
        story.append(
            Paragraph(
                f"Score basis: {_text(result.risk_result.score_basis)}",
                self.styles["Normal"],
            )
        )
        story.append(Spacer(1, 0.15 * inch))

        if result.risk_result.breakdown:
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
        elif result.verdict in {"failed", "inconclusive"}:
            story.append(
                Paragraph(
                    "No risk breakdown is available: no file properties were scored. A "
                    "missing breakdown is not an absence of risk.",
                    self.styles["Italic"],
                )
            )
            story.append(Spacer(1, 0.15 * inch))

        story.append(Paragraph("Explanation", self.styles["Heading2"]))
        story.append(Paragraph(_text(result.explanation), self.styles["Normal"]))
        story.append(Spacer(1, 0.15 * inch))

        # completed_at is Optional: a failed or still-running analysis has none.
        # The summary table below already handles that with "N/A"; doing the same
        # here rather than calling .isoformat() unconditionally, which would
        # raise AttributeError and lose the whole report over a timestamp.
        completed_at = result.completed_at.isoformat() if result.completed_at else "not completed"
        story.append(
            Paragraph(
                f"Analysis completed: {completed_at}",
                self.styles["Normal"],
            )
        )

        doc.build(story)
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
                    r.verdict.title(),
                    f"{r.risk_result.score:.0f}" if _is_scored(r) else NOT_SCORED,
                    date_str,
                ]
            )

        table = Table(data, colWidths=[2.2 * inch, 0.8 * inch, 1 * inch, 0.8 * inch, 1.2 * inch])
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

        doc.build(story)
        return output_path


report_generator = ReportGenerator()
