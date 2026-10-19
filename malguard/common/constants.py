from __future__ import annotations

from enum import Enum


class FileType(str, Enum):
    PE = "pe"
    APK = "apk"
    PDF = "pdf"
    SCRIPT = "script"
    ARCHIVE = "archive"
    #: Office Open XML packages (.docx/.docm/.xlsx/.xlsm/.pptx/.pptm). Static
    #: analysis only: no model may score this family (see ml.compatibility).
    OOXML = "ooxml"
    #: Legacy Office documents in OLE/CFB containers (.doc/.xls/.ppt). Static
    #: analysis only: no model may score this family (see ml.compatibility).
    LEGACY_OFFICE = "legacy_office"
    #: Rich Text Format documents (.rtf). Static analysis only: no model may
    #: score this family (see ml.compatibility).
    RTF = "rtf"
    #: OpenDocument packages (.odt/.ods/.odp). ZIP-based, one family with the
    #: subtype decided by the package's own mimetype entry. Static analysis
    #: only: no model may score this family (see ml.compatibility).
    ODF = "odf"
    #: Linux ELF binaries (.elf/.so). Static analysis only: the experimental
    #: ELF candidate stays inactive and no model may score this family
    #: (see ml.compatibility and ml.inference deployment gate).
    ELF = "elf"
    #: Windows Installer database packages (.msi), CFB containers. Static
    #: analysis only: no model may score this family (see ml.compatibility).
    MSI = "msi"
    UNKNOWN = "unknown"


class RiskLevel(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"
    INCONCLUSIVE = "inconclusive"


class AnalysisStatus(str, Enum):
    QUEUED = "queued"
    PROCESSING = "processing"
    COMPLETED = "completed"
    FAILED = "failed"


class Verdict(str, Enum):
    """Final outcome of an analysis.

    ``INCONCLUSIVE`` covers "no compatible model verdict exists" -- either the
    analysis has not produced one yet, the feature schema did not match the
    model, or machine-learning inference was unavailable.
    """

    MALICIOUS = "malicious"
    BENIGN = "benign"
    INCONCLUSIVE = "inconclusive"
    FAILED = "failed"


class MLModelType(str, Enum):
    RANDOM_FOREST = "random_forest"
    XGBOOST = "xgboost"
    LIGHTGBM = "lightgbm"
    LOGISTIC_REGRESSION = "logistic_regression"
    SVM = "svm"


class DatasetHealthStatus(str, Enum):
    HEALTHY = "healthy"
    DEGRADED = "degraded"
    UNHEALTHY = "unhealthy"
    UNKNOWN = "unknown"


PE_EXTENSIONS: set[str] = {".exe", ".dll", ".sys", ".scr", ".ocx", ".cpl", ".com"}
MSI_EXTENSIONS: set[str] = {".msi"}
SCRIPT_EXTENSIONS: set[str] = {".ps1", ".bat", ".cmd", ".vbs", ".js", ".jse", ".wsf"}
ARCHIVE_EXTENSIONS: set[str] = {".zip", ".rar", ".7z", ".tar", ".gz"}
PDF_EXTENSIONS: set[str] = {".pdf"}
APK_EXTENSIONS: set[str] = {".apk"}
#: Office Open XML packages. ZIP-based, so like ``.apk`` these names require the
#: *structure* to be confirmed, not just the extension.
OOXML_EXTENSIONS: set[str] = {
    ".docx", ".docm", ".xlsx", ".xlsm", ".pptx", ".pptm",
}
#: Legacy Office documents carried in OLE Compound File Binary containers.
#: Like the OOXML names, the extension alone proves nothing: the CFB signature
#: and the document's own directory streams must confirm the subtype.
LEGACY_OFFICE_EXTENSIONS: set[str] = {".doc", ".xls", ".ppt"}
#: Rich Text Format documents. Plain-text based, so the extension alone proves
#: nothing: the document must present its actual RTF header at offset 0.
RTF_EXTENSIONS: set[str] = {".rtf"}
#: OpenDocument packages. ZIP-based, so like .apk these names require the
#: *package structure* to be confirmed, not just the extension.
ODF_EXTENSIONS: set[str] = {".odt", ".ods", ".odp"}
#: Linux ELF binaries. A four-byte magic (7F 45 4C 46) alone is *not* the
#: family claim: detection validates the header structure itself, and the
#: extension only opens the gate. Extensionless (``probe``) naming stays
#: outside ``ALL_EXTENSIONS`` exactly as before.
ELF_EXTENSIONS: set[str] = {".elf", ".so"}

ALL_EXTENSIONS: set[str] = (
    PE_EXTENSIONS
    | MSI_EXTENSIONS
    | SCRIPT_EXTENSIONS
    | ARCHIVE_EXTENSIONS
    | PDF_EXTENSIONS
    | APK_EXTENSIONS
    | OOXML_EXTENSIONS
    | LEGACY_OFFICE_EXTENSIONS
    | RTF_EXTENSIONS
    | ODF_EXTENSIONS
    | ELF_EXTENSIONS
)

RISK_THRESHOLDS: dict[RiskLevel, int] = {
    RiskLevel.LOW: 25,
    RiskLevel.MEDIUM: 50,
    RiskLevel.HIGH: 75,
    RiskLevel.CRITICAL: 100,
}

#: Maximum share of the 0-100 risk score that a model prediction may occupy
#: (milestone M6). The model contributes one bounded, explicitly-labelled
#: signal; it may never scale the static-analysis evidence, and it may never
#: reduce it. A benign prediction contributes nothing and suppresses nothing.
ML_SIGNAL_MAX_WEIGHT: float = 0.30

#: Retained for callers that want the model's own weighting expressed as a
#: fraction of the score. Kept as an alias so the intent stays readable at the
#: call site: this bounds *reliability-weighted* model signal, not severity.
ML_WEIGHT: float = ML_SIGNAL_MAX_WEIGHT

#: Evidence provenance for a risk factor. This is the distinction milestone M6
#: exists to make visible: a model output is an opinion, an extracted property
#: is an observation, and neither is confirmed malicious behavior.
EVIDENCE_MODEL_SIGNAL: str = "model_signal"
EVIDENCE_STATIC_INDICATOR: str = "static_indicator"

#: Provenance for a per-prediction model attribution, surfaced separately from
#: both the model signal and the static indicators.
EVIDENCE_FEATURE_CONTRIBUTION: str = "feature_contribution"
