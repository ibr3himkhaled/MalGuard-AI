"""Secure analysis workers package for MalGuard Security Intelligence Layer.

Runs potentially risky parsers (archive, Office, PDF, MSI, YARA, capa) in
isolated, resource-limited worker processes. Workers never control application
routing or modify production model artifacts.

Provides:

* :class:`malguard.security_intelligence.workers.manager.SecureWorker` — runs
  one analysis job in an isolated subprocess with resource limits.
* :class:`malguard.security_intelligence.workers.manager.WorkerConfig` —
  job resource limits (CPU, memory, wall-clock, output size).
* :class:`malguard.security_intelligence.workers.manager.WorkerResult` —
  structured worker result with status and isolation level.
* :class:`malguard.security_intelligence.workers.manager.WorkerIsolationLevel` —
  isolation level (none, process, job_object, namespace).
* :class:`malguard.security_intelligence.workers.manager.WorkerStatus` —
  job status (completed, timeout, memory_exceeded, error, crashed).

Windows Job Objects enforce CPU, memory, and process-tree limits. Linux uses
setrlimit as a fallback. Environment variables are stripped of secrets.
Output is validated before acceptance.
"""

from malguard.security_intelligence.workers.manager import (
    SecureWorker,
    WorkerConfig,
    WorkerIsolationLevel,
    WorkerResult,
    WorkerStatus,
)

__all__ = [
    "SecureWorker",
    "WorkerConfig",
    "WorkerResult",
    "WorkerIsolationLevel",
    "WorkerStatus",
]
