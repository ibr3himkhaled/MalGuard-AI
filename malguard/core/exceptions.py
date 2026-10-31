from __future__ import annotations


class MalGuardError(Exception):
    """Base exception for all MalGuard errors."""


class FileTypeNotSupported(MalGuardError):
    def __init__(self, extension: str) -> None:
        super().__init__(f"Unsupported file type: {extension}")
        self.extension = extension


class FileTooLarge(MalGuardError):
    def __init__(self, size: int, max_size: int) -> None:
        super().__init__(f"File too large: {size} bytes (max {max_size} bytes)")
        self.size = size
        self.max_size = max_size


class ZipBombDetected(MalGuardError):
    def __init__(self, ratio: float, max_ratio: int) -> None:
        super().__init__(
            f"Zip bomb detected: compression ratio {ratio:.2f}x (max {max_ratio}x)"
        )
        self.ratio = ratio
        self.max_ratio = max_ratio


class PathTraversalDetected(MalGuardError):
    def __init__(self, path: str) -> None:
        super().__init__(f"Path traversal detected in: {path}")
        self.path = path


class AnalysisTimeout(MalGuardError):
    def __init__(self, timeout: int) -> None:
        super().__init__(f"Analysis timed out after {timeout}s")
        self.timeout = timeout


class AnalysisFailed(MalGuardError):
    def __init__(self, reason: str) -> None:
        super().__init__(f"Analysis failed: {reason}")
        self.reason = reason


class ModelNotFound(MalGuardError):
    def __init__(self, model_name: str, version: str) -> None:
        super().__init__(f"Model not found: {model_name} v{version}")
        self.model_name = model_name
        self.version = version


class ModelIntegrityError(MalGuardError):
    """Raised when a model artifact fails integrity verification."""
    def __init__(self, model_name: str, version: str, reason: str) -> None:
        msg = f"Model integrity verification failed for {model_name} v{version}: {reason}"
        super().__init__(msg)
        self.model_name = model_name
        self.version = version
        self.reason = reason


class DatasetNotFound(MalGuardError):
    def __init__(self, dataset_name: str) -> None:
        super().__init__(f"Dataset not found: {dataset_name}")
        self.dataset_name = dataset_name


class DatasetValidationError(MalGuardError):
    def __init__(self, dataset: str, errors: list[str]) -> None:
        super().__init__(f"Dataset '{dataset}' validation failed: {'; '.join(errors)}")
        self.dataset = dataset
        self.errors = errors


class QuarantineError(MalGuardError):
    def __init__(self, reason: str) -> None:
        super().__init__(f"Quarantine error: {reason}")
        self.reason = reason


class QueueAtCapacity(MalGuardError):
    """The bounded analysis queue is full; the request must be refused."""

    def __init__(self, in_flight: int, limit: int) -> None:
        super().__init__(
            f"Analysis queue is full: {in_flight} jobs in flight (limit {limit}). "
            "Retry once an analysis completes."
        )
        self.in_flight = in_flight
        self.limit = limit


class WorkerUnavailable(MalGuardError):
    """No analysis worker could be started or the running one died."""

    def __init__(self, reason: str) -> None:
        super().__init__(f"Analysis worker unavailable: {reason}")
        self.reason = reason
