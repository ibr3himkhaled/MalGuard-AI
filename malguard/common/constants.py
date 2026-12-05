from __future__ import annotations

from enum import Enum


class FileType(str, Enum):
    PE = "pe"
    APK = "apk"
    PDF = "pdf"
    SCRIPT = "script"
    ARCHIVE = "archive"
    #: OpenDocument packages, statically inspected; no compatible ML candidate.
    ODF = "odf"
    #: Rich Text Format documents, statically inspected; no compatible ML candidate.
    RTF = "rtf"
    #: Office Open XML packages (.docx/.docm/.xlsx/.xlsm/.pptx/.pptm). Static
    #: analysis only: no model may score this family (see ml.compatibility).
    OOXML = "ooxml"
    #: Legacy Office documents in OLE/CFB containers (.doc/.xls/.ppt). Static
    #: analysis only: no model may score this family (see ml.compatibility).
    LEGACY_OFFICE = "legacy_office"
    #: Linux ELF binaries (.elf/.so). Static analysis only: the experimental
    #: ELF candidate stays inactive and no model may score this family
    #: (see ml.compatibility and ml.inference deployment gate).
    ELF = "elf"
    #: Windows Installer database packages (.msi), CFB containers. Static
    #: analysis only: no model may score this family (see ml.compatibility).
    MSI = "msi"
    #: macOS/iOS Mach-O binaries, thin or fat/universal. Static analysis only:
    #: no compatible model may score this family until a dedicated Mach-O model
    #: is validated and registered (see ml.compatibility).
    MACHO = "macho"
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
#: ZIP-based OpenDocument package types; each upload must pass package inspection.
ODF_EXTENSIONS: set[str] = {
    ".odt", ".ott", ".odm", ".oth", ".ods", ".ots", ".odp", ".otp", ".odg", ".otg", ".odf",
}
#: Rich Text Format is identified by its leading control header, not its suffix alone.
RTF_EXTENSIONS: set[str] = {".rtf"}
#: Office Open XML packages. ZIP-based, so like ``.apk`` these names require the
#: *structure* to be confirmed, not just the extension.
OOXML_EXTENSIONS: set[str] = {
    ".docx", ".docm", ".xlsx", ".xlsm", ".pptx", ".pptm",
}
#: Legacy Office documents carried in OLE Compound File Binary containers.
#: Like the OOXML names, the extension alone proves nothing: the CFB signature
#: and the document's own directory streams must confirm the subtype.
LEGACY_OFFICE_EXTENSIONS: set[str] = {".doc", ".xls", ".ppt"}
#: Linux ELF binaries. A four-byte magic (7F 45 4C 46) alone is *not* the
#: family claim: detection validates the header structure itself, and the
#: extension only opens the gate. Extensionless (``probe``) naming stays
#: outside ``ALL_EXTENSIONS`` exactly as before.
ELF_EXTENSIONS: set[str] = {".elf", ".so"}
#: Mach-O binaries and fat/universal containers. Magic/structure confirms the
#: family; extensions are a naming hint, never a claim.
MACHO_EXTENSIONS: set[str] = {".macho", ".dylib", ".kext", ".bundle"}

ALL_EXTENSIONS: set[str] = (
    PE_EXTENSIONS
    | MSI_EXTENSIONS
    | SCRIPT_EXTENSIONS
    | ARCHIVE_EXTENSIONS
    | PDF_EXTENSIONS
    | APK_EXTENSIONS
    | ODF_EXTENSIONS
    | RTF_EXTENSIONS
    | OOXML_EXTENSIONS
    | LEGACY_OFFICE_EXTENSIONS
    | ELF_EXTENSIONS
    | MACHO_EXTENSIONS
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
