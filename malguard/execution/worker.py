"""Analysis worker entry point.

Runs in a dedicated OS process started by :mod:`malguard.execution.pool` with
``python -m malguard.execution.worker``. The contract is deliberately narrow:

* read one :class:`~malguard.execution.contracts.AnalysisJob` per frame,
* parse the file with the analyzer router (the CPU-heavy, untrusted-input part),
* reply with stage frames and exactly one terminal result frame.

It never imports the FastAPI application and never touches ``data/analyses.json``.
The central :class:`malguard.ml.inference.InferenceService` stays in the API
process; the experimental APK candidate is an exception handled by the
``apk_infer`` op so its external decoder is supervised by the same pool.

Linux production workers apply kernel resource limits, a Landlock
filesystem allow-list and a required seccomp filter before parser imports. The
production container also drops capabilities, uses a read-only root
filesystem, bounds temporary storage and limits PIDs. Windows development keeps
the process-tree RSS/time supervisor without Linux Landlock, seccomp or RLIMIT
controls. This is still not a complete OS sandbox: workers share the application
UID and can read the staged-upload root plus configured analysis assets.
"""

from __future__ import annotations

import inspect
import os
import sys
import traceback
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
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


def run_job(
    job: AnalysisJob,
    send,
    *,
    enrich: bool = False,
    inference: dict | None = None,
) -> None:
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

        # Canonical, cwd-independent path: the worker's own cwd and the
        # engines' restricted subprocess cwd are different, so a relative
        # ``uploads\...`` path would only resolve for the first.
        path = Path(job.storage_path).expanduser().resolve()
        if not path.is_file():
            raise FileNotFoundError(f"upload no longer exists: {path.name}")
        # Enforce the per-format ceiling from filesystem metadata, using the
        # content-detected family rather than the name the upload arrived with.
        from malguard.security.limits import enforce_path_size_limit

        enforce_path_size_limit(path, detected_type=job.file_type)
        # Delay parser imports until after kernel limits and the worker seccomp
        # policy are applied in main().
        from malguard.analyzers.pe.analyzer import PEAnalyzer
        from malguard.analyzers.pe.context import PEExtractionContext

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
        #: Names the format cannot express at all. Not applicable is reported
        #: separately from defaulted so a fully measured .bat or .zip does not
        #: read as a partial extraction for features it could never have.
        not_applicable_out: set[str] = set()
        _accepts_applicability = (
            "not_applicable_out"
            in inspect.signature(analyzer.extract_features).parameters
        )
        #: PE-only, display-only evidence (Authenticode), carried beside the
        #: vector. Empty for every other format.
        evidence: dict = {}
        applicability: dict[str, set[str]] = (
            {"not_applicable_out": not_applicable_out} if _accepts_applicability else {}
        )
        if shared_context is not None:
            features = analyzer.extract_features(
                path,
                defaults_out=defaults_out,
                contract_defaults_out=contract_defaults_out,
                context=shared_context,  # type: ignore[misc]  # pe-only kwarg
                evidence_out=evidence,  # type: ignore[misc]  # pe-only kwarg
                **applicability,  # type: ignore[arg-type]
            )
        else:
            features = analyzer.extract_features(
                path,
                defaults_out=defaults_out,
                contract_defaults_out=contract_defaults_out,
                **applicability,  # type: ignore[arg-type]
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
            not_applicable_names=not_applicable_out,
            member_inspection=getattr(analyzer, "last_inspection", None),
        )
        send(
            {
                "type": "stage",
                "stage": "feature_extraction",
                "analysis_id": job.analysis_id,
            }
        )
        payload = {
            "type": "result",
            "ok": True,
            "state": "ok",
            "analysis_id": job.analysis_id,
            "features": features,
            "structural": structural,
            "extraction": extraction,
            "authenticode": evidence.get("authenticode"),
            "pe_indicators": evidence.get("pe_indicators"),
        }
        if enrich:
            # The upload is read here, once, inside the supervised process;
            # engine failures stay explicit and never become clean findings.
            payload["enrichment"] = _enrichment(
                job, path, features, send, inference=inference
            )
        send(payload)
    except Exception as exc:  # noqa: BLE001 - reported, never propagated
        send(
            {
                "type": "result",
                "ok": False,
                "state": "error",
                "analysis_id": job.analysis_id,
                "error_kind": _classify_worker_failure(exc),
                "error": f"{type(exc).__name__}: {exc}",
                "traceback": traceback.format_exc(limit=6),
            }
        )


def _enrichment(
    job: AnalysisJob,
    path: Path,
    features: dict,
    send=None,
    *,
    inference: dict | None = None,
) -> dict:
    """Run the file-touching, stateless SI engines inside this worker.

    YARA is deliberately absent: its active ruleset and rule metadata live in
    the API's database-backed store, which workers never open. The API reports
    that engine itself; no YARA verdict is invented here.
    """
    from malguard.security_intelligence.models import EngineStatus

    result: dict = {
        "ioc": {},
        "capa": {},
        "deobfuscation": None,
        "apk": None,
        "secondary": None,
    }
    from config.settings import settings

    # The format-dedicated model extractors and the similarity fingerprinter
    # used to reread this upload in the API process. Build them beside the
    # analyzer instead; each section records its own failure.
    try:
        from malguard.execution.secondary_features import collect_with_errors

        result["secondary"] = collect_with_errors(
            path, job.file_name, job.file_type, features
        )
    except Exception as exc:  # noqa: BLE001 - secondary artifacts are best-effort
        result["secondary"] = {"_error": f"{type(exc).__name__}: {exc}"}

    # APK inference launches apktool as a child of this process. Running it
    # here puts that child under the pool's timeout/RSS/tree-kill supervision
    # instead of leaving it unguarded in the API process.
    if job.file_type == "apk":
        try:
            result["apk"] = _apk_result(job, path, inference=inference)
        except Exception as exc:  # noqa: BLE001
            result["apk"] = {
                "status": "failed",
                "prediction": "Inconclusive",
                "file_name": path.name,
                "sha256": job.sha256,
                "error": f"{type(exc).__name__}: {exc}",
            }

    try:
        deob = _bounded_deobfuscation(job, path)
    except Exception as exc:  # noqa: BLE001 - best-effort evidence stage
        deob = {
            "analysis_id": job.analysis_id,
            "file_type": job.file_type,
            "status": "error",
            "errors": [f"{type(exc).__name__}: {exc}"],
        }
    result["deobfuscation"] = deob

    try:
        from malguard.security_intelligence.ioc import ExtractionSource, IOCExtractor

        source = ExtractionSource(
            analyzer="file_scanner",
            file_path=str(path),
            file_sha256=job.sha256,
        )
        with open(path, "rb") as fh:
            data = fh.read(4 * 1024 * 1024)
        iocs = IOCExtractor().extract_from_bytes(data, source)
        result["ioc"] = {
            "status": EngineStatus.COMPLETED_WITH_FINDINGS.value
            if iocs
            else EngineStatus.COMPLETED_NO_FINDINGS.value,
            "iocs": [ioc.to_dict() for ioc in iocs],
        }
    except Exception as exc:  # noqa: BLE001
        result["ioc"] = {
            "status": EngineStatus.ERROR.value,
            "iocs": [],
            "error": f"{type(exc).__name__}: {exc}",
        }

    try:
        from malguard.security_intelligence.capa.runner import CapaRunner

        runner = CapaRunner()
        # Input compatibility is a property of the file, not of this host, so
        # it is decided before tool availability: an unsupported format must
        # never be reported as a missing service (which would also count it in
        # the applicable/configured engine denominator). Mirrors
        # SecurityIntelligenceService._run_capa's ordering.
        if not runner.is_format_supported(job.file_type):
            result["capa"] = {
                "status": EngineStatus.UNSUPPORTED_INPUT.value,
                "matches": [],
                "error": f"capa does not support {job.file_type}",
            }
        elif not getattr(settings, "capa_enabled", True) or getattr(
            runner, "enabled", True
        ) is False:
            result["capa"] = {
                "status": EngineStatus.DISABLED.value,
                "matches": [],
                "error": "CAPA integration is disabled",
            }
        elif not runner.is_available():
            result["capa"] = {
                "status": EngineStatus.EXTERNAL_SERVICE_UNAVAILABLE.value,
                "matches": [],
                "error": "capa binary not installed",
            }
        elif callable(getattr(runner, "is_rules_ready", None)) and not runner.is_rules_ready():
            result["capa"] = {
                "status": EngineStatus.NOT_CONFIGURED.value,
                "matches": [],
                "error": "capa rules are not configured",
            }
        else:
            if send is not None:
                send({"type": "stage", "stage": "capa", "analysis_id": job.analysis_id})
            result["capa"] = runner.run(str(path), job.file_type, job.sha256).to_dict()
    except Exception as exc:  # noqa: BLE001
        result["capa"] = {
            "status": EngineStatus.ERROR.value,
            "matches": [],
            "error": f"{type(exc).__name__}: {exc}",
        }
    return result


def _apk_result(
    job: AnalysisJob, path: Path, *, inference: dict | None = None
) -> dict:
    """Run the APK service here so apktool is pool-supervised.

    The model is never chosen in this process. ``inference`` is the central
    selection the API resolved: it names the artifact to load and the digest it
    must have. When it is absent, the APK model is withheld instead of falling
    back to a hardcoded candidate.
    """
    from malguard.mobile.apk_inference import ApkInferenceService
    from malguard.mobile.apk_model_loader import ApkModelLoadError, load_v030_model

    if not path.is_file():
        raise FileNotFoundError(f"upload no longer exists: {path.name}")
    if not isinstance(inference, dict) or not inference.get("artifact_path"):
        raise ApkModelLoadError(
            "no central APK inference selection was provided; refusing to score "
            "with an unselected model"
        )
    artifact_path = Path(str(inference["artifact_path"]))
    expected = str(inference.get("artifact_sha256") or "")
    sidecar_path = artifact_path.with_suffix(".json")
    if not artifact_path.is_file() or not sidecar_path.is_file():
        raise ApkModelLoadError(
            f"selected APK artifact/sidecar is missing: {artifact_path}"
        )
    handle = load_v030_model(
        artifact_dir=artifact_path.parent,
        artifact_name=artifact_path.name,
        sidecar_name=sidecar_path.name,
    )
    if expected and handle.artifact_sha256 != expected:
        raise ApkModelLoadError(
            "selected APK artifact hash mismatch: expected "
            f"{expected[:16]}..., got {handle.artifact_sha256[:16]}..."
        )
    selected_name = str(inference.get("model_name") or "")
    selected_version = str(inference.get("model_version") or "")
    if not selected_name or not selected_version:
        raise ApkModelLoadError(
            "selected candidate identity is missing from the central selection; "
            "refusing to score with an unnamed model"
        )
    if handle.model_name != selected_name or handle.version != selected_version:
        raise ApkModelLoadError(
            "selected candidate mismatch: the selection named "
            f"{selected_name} v{selected_version}, "
            f"but the loaded candidate is {handle.model_label}"
        )
    return ApkInferenceService(model_handle=handle).analyze(path).as_dict()


def _bounded_deobfuscation(job: AnalysisJob, path: Path) -> dict | None:
    """Bounded static deobfuscation, with the same caps the API used to apply."""
    from config.settings import settings
    from malguard.analyzers.deobfuscation import DeobfuscationEngine, DeobfuscationLimits

    limits = DeobfuscationLimits(
        max_input_bytes=min(int(getattr(settings, "deobfuscation_max_input_bytes", 1024 * 1024)), 4 * 1024 * 1024),
        max_decoded_bytes=min(int(getattr(settings, "deobfuscation_max_decoded_bytes", 256 * 1024)), 1024 * 1024),
        max_depth=min(int(getattr(settings, "deobfuscation_max_depth", 4)), 8),
        max_processing_seconds=min(float(getattr(settings, "deobfuscation_max_processing_seconds", 2.0)), 5.0),
        max_extracted_strings=min(int(getattr(settings, "deobfuscation_max_extracted_strings", 64)), 256),
        max_decode_attempts=min(int(getattr(settings, "deobfuscation_max_decode_attempts", 32)), 128),
    )
    outcome = DeobfuscationEngine(limits).deobfuscate_file(
        path, file_type=job.file_type, analysis_id=job.analysis_id
    )
    if outcome is None:
        return None
    payload = outcome.to_dict()
    decoded = payload.get("decoded_content")
    if isinstance(decoded, str) and len(decoded.encode("utf-8", errors="replace")) > limits.max_decoded_bytes:
        payload["decoded_content"] = decoded.encode("utf-8", errors="replace")[
            : limits.max_decoded_bytes
        ].decode("utf-8", errors="replace")
        payload["warnings"] = list(payload.get("warnings") or []) + ["decoded content truncated for storage"]
        payload["partially_decoded"] = True
    return payload


def run_apk_inference(
    job: AnalysisJob, send, *, inference: dict | None = None
) -> None:
    """Score one APK under the pool's timeout/RSS/tree-kill supervision.

    The external decoder (apktool) runs as a child of this process, so killing
    the worker tree also kills it. A failed or inconclusive service result is
    reported as such; it is never turned into a verdict.
    """
    try:
        payload = _apk_result(job, Path(job.storage_path), inference=inference)
        send(
            {
                "type": "result",
                "ok": True,
                "state": "ok",
                "analysis_id": job.analysis_id,
                "apk": payload,
            }
        )
    except Exception as exc:  # noqa: BLE001 - reported, never propagated
        send(
            {
                "type": "result",
                "ok": False,
                "state": "error",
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
    "script": "malguard.validation.script:validate_script_structure",
    "archive": "malguard.validation.archive:validate_archive_structure",
}

#: File types whose analyzers produce universal-contract (EMBER2024) features.
#: Formats whose completeness is measured against the universal EMBER2024
#: contract. The APK is not one of them: that contract is PE-derived, so
#: measuring an APK against it reports PE header columns as unmeasured. An
#: APK's completeness is measured against what its own analyzer produces.
_CONTRACT_TYPES = frozenset({"pdf", "pe"})

#: All file types that have a static analyzer registered in the analyzer router.
#: This is the authoritative list for capability reporting.
_ALL_ANALYZED_TYPES = frozenset({
    "pe", "apk", "pdf", "script", "archive", "ooxml",
    "legacy_office", "elf", "msi"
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
            except AttributeError:
                from malguard.validation.result import not_checked

                result = not_checked(
                    file_type, "m10_uncovered", "no structural validator for this format"
                )
            except ImportError as exc:
                # A declared validator that cannot import a parser is an
                # unavailable capability, not a clean "not checked" and never
                # a statement about the uploaded file.
                from malguard.validation.result import StructuralStatus, StructuralValidationResult

                missing = getattr(exc, "name", None) or module_name
                if missing == module_name or missing.startswith(module_name + "."):
                    from malguard.validation.result import not_checked

                    result = not_checked(
                        file_type, "m10_uncovered", "no structural validator for this format"
                    )
                else:
                    result = StructuralValidationResult(
                        file_type=file_type,
                        status=StructuralStatus.UNSUPPORTED,
                        validator=module_name,
                        parser_available=False,
                        reason=f"validator dependency unavailable: {missing}",
                        complete=False,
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
    not_applicable_names: set[str] | None = None,
    member_inspection: dict | None = None,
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
    # Bounded member inspection is evidence beside the vector, never part of it:
    # the archive feature contract is frozen. It rides on the extraction record
    # so the completeness rule can read what was actually inspected.
    _inspection = member_inspection if isinstance(member_inspection, dict) else None
    contract = None
    if file_type in _CONTRACT_TYPES:
        contract = UNIVERSAL_SCHEMA
        if file_type == "pe":
            # The PE analyzer emits several layers. The routed model reads one
            # of two contracts: the 373-column Win32 PE contract, or -- for a
            # native Win64 image -- the 2,568-column EMBER contract. Measuring
            # completeness against the wrong one reports the model's own
            # inputs as "extra" and its required keys as defaulted.
            try:
                from malguard.ml.ember_pe_schema import EMBER_PE_SCHEMA
                from malguard.ml.pe_schema import PE_SCHEMA
                from malguard.ml.pe_subtypes import PESubtype, detect_pe_subtype

                if detect_pe_subtype(features).subtype is PESubtype.WIN64:
                    contract = EMBER_PE_SCHEMA
                else:
                    contract = PE_SCHEMA
            except Exception:  # pragma: no cover - broken install
                pass
    record = build_extraction_record(
        analyzer_type,
        features,
        contract=contract,
        validation=validation,
        default_value_names=default_value_names or (),
        contract_default_value_names=contract_default_value_names or (),
        not_applicable_names=not_applicable_names or (),
    ).as_dict()
    if _inspection:
        record["member_inspection"] = _inspection
    return record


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
            run_job(
                AnalysisJob.from_payload(frame.get("job") or {}),
                send,
                enrich=bool(frame.get("enrich")),
                inference=frame.get("inference"),
            )
            continue
        if op == "apk_infer":
            run_apk_inference(
                AnalysisJob.from_payload(frame.get("job") or {}),
                send,
                inference=frame.get("inference"),
            )
            continue

        send(
            {
                "type": "result",
                "ok": False,
                "state": "error",
                "error": f"unknown op: {op!r}",
            }
        )


def _install_worker_os_limits() -> None:
    """Apply kernel-enforced limits before importing untrusted-input parsers.

    Linux production workers receive address-space, file-size, descriptor and
    core-dump limits, a Landlock filesystem allow-list and a libseccomp network
    deny policy. Windows retains supervised process-tree limits.
    """
    from config.settings import settings

    if sys.platform != "linux":
        if settings.require_worker_seccomp or settings.require_worker_landlock:
            raise RuntimeError(
                "MALGUARD_REQUIRE_WORKER_SECCOMP and "
                "MALGUARD_REQUIRE_WORKER_LANDLOCK require Linux"
            )
        return
    if not settings.require_worker_seccomp and not settings.require_worker_landlock:
        return

    import resource

    memory_bytes = max(512, int(settings.max_worker_memory_mb)) * 1024 * 1024
    resource.setrlimit(resource.RLIMIT_AS, (memory_bytes, memory_bytes))
    file_bytes = 512 * 1024 * 1024
    resource.setrlimit(resource.RLIMIT_FSIZE, (file_bytes, file_bytes))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    nofile_soft, nofile_hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    infinity = resource.RLIM_INFINITY
    nofile_limit = 256 if nofile_hard == infinity else min(256, nofile_hard)
    nofile_soft_limit = (
        256 if nofile_soft == infinity else min(nofile_soft, nofile_limit)
    )
    resource.setrlimit(
        resource.RLIMIT_NOFILE, (nofile_soft_limit, nofile_limit)
    )

    if settings.require_worker_landlock:
        # Apply filesystem restrictions before importing any parser or engine.
        from malguard.execution.landlock import install_worker_landlock

        install_worker_landlock(settings)

    if not settings.require_worker_seccomp:
        return

    import ctypes
    import ctypes.util
    import errno

    library_name = ctypes.util.find_library("seccomp")
    if not library_name:
        raise RuntimeError(
            "libseccomp is required for production workers; install libseccomp2"
        )

    libc = ctypes.CDLL(None, use_errno=True)
    if libc.prctl(38, 1, 0, 0, 0) != 0:  # PR_SET_NO_NEW_PRIVS
        error = ctypes.get_errno()
        raise OSError(error, "could not set PR_SET_NO_NEW_PRIVS")

    seccomp = ctypes.CDLL(library_name, use_errno=True)
    seccomp.seccomp_init.argtypes = [ctypes.c_uint32]
    seccomp.seccomp_init.restype = ctypes.c_void_p
    seccomp.seccomp_syscall_resolve_name.argtypes = [ctypes.c_char_p]
    seccomp.seccomp_syscall_resolve_name.restype = ctypes.c_int
    seccomp.seccomp_rule_add.argtypes = [
        ctypes.c_void_p, ctypes.c_uint32, ctypes.c_int, ctypes.c_uint32
    ]
    seccomp.seccomp_rule_add.restype = ctypes.c_int
    seccomp.seccomp_load.argtypes = [ctypes.c_void_p]
    seccomp.seccomp_load.restype = ctypes.c_int
    seccomp.seccomp_release.argtypes = [ctypes.c_void_p]

    action_allow = 0x7FFF0000
    action_errno = 0x00050000 | errno.EPERM
    context = seccomp.seccomp_init(action_allow)
    if not context:
        raise RuntimeError("seccomp_init failed")
    try:
        # Worker parsers must not be able to create or use network sockets.
        blocked = (
            b"socket",
            b"socketpair",
            b"socketcall",
            b"connect",
            b"accept",
            b"accept4",
            b"bind",
            b"listen",
            b"sendto",
            b"recvfrom",
            b"sendmsg",
            b"recvmsg",
            b"sendmmsg",
            b"recvmmsg",
            # io_uring can submit socket operations without issuing the classic
            # socket/connect syscalls, so it must be unavailable to parsers too.
            b"io_uring_setup",
            b"io_uring_enter",
            b"io_uring_register",
        )
        for name in blocked:
            number = seccomp.seccomp_syscall_resolve_name(name)
            if number >= 0:
                result = seccomp.seccomp_rule_add(context, action_errno, number, 0)
                if result != 0:
                    raise RuntimeError(
                        f"could not add seccomp rule for {name.decode()}"
                    )
        if seccomp.seccomp_load(context) != 0:
            error = ctypes.get_errno()
            raise OSError(error, "seccomp_load failed")
    finally:
        seccomp.seccomp_release(context)


def main() -> int:
    _install_worker_os_limits()
    return serve(_detach_stdout())


if __name__ == "__main__":
    sys.exit(main())
