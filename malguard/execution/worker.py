"""Analysis worker entry point.

Runs in a dedicated OS process started by :mod:`malguard.execution.pool` with
``python -m malguard.execution.worker``. The contract is deliberately narrow:

* read one :class:`~malguard.execution.contracts.AnalysisJob` per frame,
* parse the file with the analyzer router (the CPU-heavy, untrusted-input part),
* reply with stage frames and exactly one terminal result frame.

It never imports the FastAPI application, never touches ``data/analyses.json``
and never performs model inference -- inference stays in the API process so
there is exactly one :class:`malguard.ml.inference.InferenceService`.
"""

from __future__ import annotations

import os
import sys
import traceback
from pathlib import Path

# PE is currently the only analyzer with a cross-stage shared context
# (M17/M18): the worker hands one context to extraction and the same bytes to
# the structural-validator stage.
from malguard.analyzers.pe.analyzer import PEAnalyzer
from malguard.analyzers.pe.context import PEExtractionContext
from malguard.execution.contracts import (
    AnalysisJob,
    apply_limits,
    read_frame,
    write_frame,
)

PROTOCOL_FD = 1


def _detach_stdout() -> int:
    """Move the parent-given stdout pipe to a private fd and repoint stdout.

    Anything the analysis stack prints would otherwise corrupt the frame
    stream, so the original stdout is re-pointed at stderr before any work
    starts. Returns the fd frames are written to.
    """
    proto = os.dup(PROTOCOL_FD)
    os.dup2(2, PROTOCOL_FD)
    return proto


def _open_protocol_streams(proto: int):
    reader = os.fdopen(0, "rb")
    writer = os.fdopen(proto, "wb")
    return reader, writer


def run_job(job: AnalysisJob, send) -> None:
    """Extract features for one job and emit the terminal result frame.

    Every frame this function emits echoes ``job.analysis_id`` (M15 WS-B):
    the parent validates the echo against the job it dispatched, so a frame
    from a stale or corrupted stream cannot be silently attributed to the
    wrong execution. The worker has no other identity source -- no process
    global, no ambient context -- which is the point: the identity travels
    only inside the job frame and only gets echoed back from it.
    """
    from config.settings import settings

    apply_limits(settings, job.limits)

    try:
        from malguard.core.analyzer_router import analyzer_router

        path = Path(job.storage_path)
        if not path.is_file():
            raise FileNotFoundError(f"upload no longer exists: {path.name}")
        analyzer = analyzer_router.get_analyzer(job.file_type)
        # M18: one immutable byte snapshot per analysis, for the one analyzer
        # that supports it (PE today). Extraction and the structural-validation
        # stage both consume this exact snapshot, so a VALIDATED verdict and
        # the feature vector can never be statements about two different
        # versions of the file -- the pre-change pipeline could even read the
        # file separately at each stage and disagree with itself. The object
        # lives only in this call frame: no global, nothing shared between
        # concurrent analyses, dropped when the job returns. An OSError here
        # leaves ``shared_context`` None and every stage keeps its historical
        # read-and-classify behaviour.
        shared_context: PEExtractionContext | None = None
        if isinstance(analyzer, PEAnalyzer):
            try:
                shared_context = PEExtractionContext.from_file(path)
            except OSError:
                shared_context = None
        # M13 WS-C: origin collectors for policy-filled feature values. The
        # vector is whatever the analyzer returns; the collectors only ever
        # receive feature *names* that are already part of that vector.
        defaults_out: set[str] = set()
        contract_defaults_out: set[str] = set()
        if shared_context is not None:
            features = analyzer.extract_features(
                path,
                defaults_out=defaults_out,
                contract_defaults_out=contract_defaults_out,
                context=shared_context,  # type: ignore[misc]  # pe-only kwarg
            )
        else:
            features = analyzer.extract_features(
                path,
                defaults_out=defaults_out,
                contract_defaults_out=contract_defaults_out,
            )
        structural = _structural_validation_evidence(
            job.file_type,
            path,
            context=shared_context,
        )
        extraction = _extraction_provenance(
            job.file_type,
            analyzer.file_type,
            features,
            structural,
            default_value_names=defaults_out,
            contract_default_value_names=contract_defaults_out,
        )
        send(
            {
                "type": "stage",
                "stage": "feature_extraction",
                "analysis_id": job.analysis_id,
            }
        )
        send(
            {
                "type": "result",
                "ok": True,
                "analysis_id": job.analysis_id,
                "features": features,
                "structural": structural,
                "extraction": extraction,
            }
        )
    except Exception as exc:  # noqa: BLE001 - reported, never propagated
        send(
            {
                "type": "result",
                "ok": False,
                "analysis_id": job.analysis_id,
                "error_kind": _classify_worker_failure(exc),
                "error": f"{type(exc).__name__}: {exc}",
                "traceback": traceback.format_exc(limit=6),
            }
        )


def _classify_worker_failure(exc: BaseException) -> str:
    """Stable classification of a fatal worker failure (M11 WS-D).

    These kinds let the executor and an operator tell apart the three honest
    cases that previously all collapsed into one opaque ``analysis`` string:

    * ``missing_upload``     -- the file vanished before the worker got it;
    * ``unsupported``        -- the routed type has no usable analyzer here
      (a routing/capability statement, never an input doubt);
    * ``analyzer_error``     -- the analyzer itself failed on this input.
    """
    from malguard.core.exceptions import FileTypeNotSupported

    if isinstance(exc, FileNotFoundError):
        return "missing_upload"
    if isinstance(exc, FileTypeNotSupported):
        return "unsupported"
    return "analyzer_error"


#: Formats with an M10 structural validator, by detector file-type key.
_FORMAT_VALIDATORS = {
    "pdf": "malguard.validation.pdf:validate_pdf",
    "apk": "malguard.validation.apk:validate_apk",
    "pe": "malguard.validation.pe:validate_pe_structure",
    "elf": "malguard.validation.elf:validate_elf_structure",
    "msi": "malguard.validation.msi:validate_msi_structure",
    "ooxml": "malguard.validation.ooxml:validate_ooxml_structure",
    "legacy_office": "malguard.validation.legacy_office:validate_legacy_office_structure",
    "odf": "malguard.validation.odf:validate_odf_structure",
    "rtf": "malguard.validation.rtf:validate_rtf_structure",
    "script": "malguard.validation.script:validate_script_structure",
    "archive": "malguard.validation.archive:validate_archive_structure",
}

#: File types whose analyzers produce universal-contract (EMBER2024) features.
_CONTRACT_TYPES = frozenset({"pdf", "apk", "pe"})

#: All file types that have a static analyzer registered in the analyzer router.
#: This is the authoritative list for capability reporting.
_ALL_ANALYZED_TYPES = frozenset({
    "pe", "apk", "pdf", "script", "archive", "ooxml",
    "legacy_office", "rtf", "odf", "elf", "msi"
})


def _structural_validation_evidence(
    file_type: str,
    path: Path,
    *,
    data: bytes | None = None,
    context: PEExtractionContext | None = None,
) -> dict | None:
    """Structural evidence for one upload: never None on a completed run.

    M18: ``data`` (optional) is the analysis's shared byte snapshot; when it
    is given the format validator runs over those bytes instead of rereading
    the file. M19: ``context`` (optional, preferred by the worker) additionally
    lets the validator consume the context's cached LIEF parse, so one
    analysis parses with LIEF exactly once (PE only today -- other formats
    ignore both parameters and read as before).

    A format without a validator gets an explicit ``NOT_CHECKED`` record --
    absence of validation is evidence about the *pipeline*, not about the
    file, and must not be silently collapsed into success. A validation-
    stage crash must not fail the analysis; it becomes an ``INDETERMINATE``
    record so the run stays honest without losing the job.
    """
    import importlib

    try:
        entry = _FORMAT_VALIDATORS.get(file_type)
        if entry is None:
            from malguard.validation.result import not_checked

            result = not_checked(
                file_type, "m10_uncovered", "no structural validator for this format"
            )
        else:
            module_name, _, attr = entry.partition(":")
            try:
                validator = getattr(importlib.import_module(module_name), attr)
            except (ImportError, AttributeError):
                # Validator module or function doesn't exist yet.
                from malguard.validation.result import not_checked

                result = not_checked(
                    file_type, "m10_uncovered", "no structural validator for this format"
                )
            else:
                if context is not None:
                    result = validator(path, context=context)
                elif data is not None:
                    result = validator(path, data=data)
                else:
                    result = validator(path)
        return result.as_dict()
    except Exception as exc:  # noqa: BLE001 - evidence stage, never a job killer
        return {
            "contract_version": "1.0.0",
            "file_type": file_type,
            "status": "indeterminate",
            "validator": "worker_structural_stage",
            "parser_available": True,
            "signature_only_detection": False,
            "reason": f"validation stage failed: {type(exc).__name__}",
            "complete": False,
            "downstream_eligible": False,
            "checks": [],
        }


def _extraction_provenance(
    file_type: str,
    analyzer_type: str,
    features: dict,
    structural: dict | None,
    *,
    default_value_names: set[str] | None = None,
    contract_default_value_names: set[str] | None = None,
) -> dict:
    """Feature-provenance envelope for one extraction run.

    Reads feature key *names* only; the numeric vector handed to inference is
    the untouched return value of ``analyzer.extract_features``. The optional
    collectors (M13 WS-C) carry the origin classification the extraction
    recorded: names whose values came from policy defaults rather than
    measurement.
    """
    from malguard.ml.universal_schema import UNIVERSAL_SCHEMA
    from malguard.validation.extraction import build_extraction_record
    from malguard.validation.result import StructuralValidationResult

    validation = StructuralValidationResult.from_dict(structural)
    contract = UNIVERSAL_SCHEMA if file_type in _CONTRACT_TYPES else None
    return build_extraction_record(
        analyzer_type,
        features,
        contract=contract,
        validation=validation,
        default_value_names=default_value_names or (),
        contract_default_value_names=contract_default_value_names or (),
    ).as_dict()


def serve(proto: int) -> int:
    """Read op frames from stdin until shutdown. ``proto`` is the frame fd."""
    from malguard.common.utils.logger import get_logger

    logger = get_logger("execution.worker")
    reader, writer = _open_protocol_streams(proto)

    def send(payload: dict) -> None:
        try:
            write_frame(writer, payload)
        except (OSError, ValueError) as exc:
            logger.error("could not write frame: %s", exc)

    send({"type": "ready", "pid": os.getpid(), "protocol": 1})

    while True:
        try:
            frame = read_frame(reader)
        except (OSError, ValueError) as exc:
            logger.error("protocol read failed: %s", exc)
            return 2
        if frame is None:
            return 0

        op = frame.get("op")
        if op == "shutdown":
            return 0
        if op == "ping":
            send({"type": "pong", "pid": os.getpid()})
            continue
        if op == "run":
            run_job(AnalysisJob.from_payload(frame.get("job") or {}), send)
            continue

        send({"type": "result", "ok": False, "error": f"unknown op: {op!r}"})


def main() -> int:
    return serve(_detach_stdout())


if __name__ == "__main__":
    sys.exit(main())
