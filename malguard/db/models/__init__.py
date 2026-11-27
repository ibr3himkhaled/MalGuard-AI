"""ORM model registry.

Importing this package is what registers the tables on ``Base.metadata``. Both
``alembic/env.py`` and :func:`malguard.db.session.init_db` rely on that, which
is why every model module must be imported here and why ``__all__`` is kept in
step with the modules on disk.
"""

from malguard.db.models.analysis import Analysis
from malguard.db.models.audit_event import AuditEvent

# Retained for the pre-existing benchmark tables, which M7 neither uses nor
# changes. They stay registered so autogenerate does not try to drop them.
from malguard.db.models.benchmark_result import BenchmarkResult  # noqa: E402
from malguard.db.models.case import (
    CaseAnalysisLink,
    CaseNote,
    CaseTimelineEvent,
    InvestigationCase,
)
from malguard.db.models.dataset_version import DatasetVersion
from malguard.db.models.detection_result import DetectionResult
from malguard.db.models.feature_importance import FeatureImportance  # noqa: E402
from malguard.db.models.feature_schema import (
    FeatureSchema,
    FeatureVector,
    ShapBackgroundDataset,
)
from malguard.db.models.file_sample import FileSample
from malguard.db.models.ioc_observation import IOC_TYPES, IOCObservation
from malguard.db.models.legacy_import import LegacyImport
from malguard.db.models.model_metadata import ModelMetadata
from malguard.db.models.report_record import ReportRecord
from malguard.db.models.risk_assessment import RiskAssessment, RiskFinding
from malguard.db.models.sample_fingerprint import FINGERPRINT_ALGORITHMS, SampleFingerprint
from malguard.db.models.security_intelligence import (
    SecurityIntelligenceEvidence,
    SecurityIntelligenceRun,
)
from malguard.db.models.user import User

__all__ = [
    "Analysis",
    "AuditEvent",
    "BenchmarkResult",
    "DatasetVersion",
    "DetectionResult",
    "FeatureImportance",
    "FeatureSchema",
    "FeatureVector",
    "FileSample",
    "LegacyImport",
    "ModelMetadata",
    "ReportRecord",
    "RiskAssessment",
    "RiskFinding",
    "SecurityIntelligenceEvidence",
    "SecurityIntelligenceRun",
    "CaseAnalysisLink",
    "CaseNote",
    "CaseTimelineEvent",
    "IOCObservation",
    "IOC_TYPES",
    "FINGERPRINT_ALGORITHMS",
    "SampleFingerprint",
    "InvestigationCase",
    "ShapBackgroundDataset",
    "User",
]
