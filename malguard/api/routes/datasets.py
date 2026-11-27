"""Dataset inventory endpoints.

M8 changes:

* The old ``_data_present`` helper did a **non-recursive** ``iterdir()``, so a
  dataset whose files all live one level down (which is every EMBER2024 entry —
  ``ember2024/apk/raw/*.jsonl``) was reported as unavailable. Replaced with
  :meth:`DatasetManager.probe`, which walks recursively and reports a real
  state.
* ``try: register_default_datasets(manager) except Exception: pass`` swallowed
  every registration failure, so a broken adapter silently disappeared from the
  inventory. Registration failures are now logged loudly.
* ``get_dataset`` mapped *all* exceptions to 404, hiding real faults (an I/O
  error, a broken adapter) behind "not found". Only a genuine unknown name is a
  404 now.
* No absolute filesystem path is ever returned. M8 keeps the SEC-16 property
  that report/dataset responses expose no server-side layout.

Auth is unchanged: ``/api/v1/datasets`` and ``/api/v1/datasets/{name}`` are
``authenticated`` in :mod:`malguard.security.access_control`. The new
validation endpoints are ``admin`` because they are expensive and
operator-triggered.
"""

from __future__ import annotations

import asyncio
import logging

from fastapi import APIRouter, HTTPException, Query

from malguard.api.schemas import DatasetInfo, DatasetListResponse
from malguard.common.utils.logger import get_logger
from malguard.core.exceptions import DatasetNotFound
from malguard.datasets.manager import DatasetManager
from malguard.datasets.registry import register_default_datasets
from malguard.datasets.validation import (
    ValidationReport,
    ValidationState,
    ValidationTier,
    public_report,
)

router = APIRouter(tags=["datasets"])
logger = get_logger("api_datasets")

_manager = DatasetManager()
try:
    register_default_datasets(_manager)
except Exception:
    # Registration must never take the app down, but it must be visible: a
    # silently absent adapter is exactly the failure mode M8 exists to remove.
    logger.exception("dataset registration failed; inventory will be incomplete")
    logging.getLogger("malguard.api.datasets").error(
        "register_default_datasets raised; some datasets may be missing"
    )

#: Kept for existing imports/tests.
manager = _manager


def _to_info(name: str) -> DatasetInfo:
    meta = _manager.get_metadata(name)
    rep: ValidationReport = _manager.probe(name)
    state = rep.state
    return DatasetInfo(
        name=meta.name,
        version=meta.version,
        file_type=meta.target_analyzer,
        num_samples=meta.num_samples,
        num_features=len(meta.feature_names),
        description=meta.description,
        # M9.1: distinct samples, with the row count and the ratio beside it,
        # so a consumer cannot read a row count as a sample count.
        num_rows=meta.num_rows,
        duplicate_multiplicity=meta.duplicate_multiplicity,
        sample_count_note=meta.sample_count_note,
        # Strictly: a dataset is healthy only if a tier actually validated it.
        healthy=state is ValidationState.VALIDATED,
        state=state.value,
        tier_reached=rep.tier_reached.value,
        file_count=rep.file_count,
        total_bytes=rep.total_bytes,
        num_samples_known=meta.num_samples is not None,
        schema_id=rep.schema_id,
        truncated=rep.truncated,
        detected_layouts=list(rep.detected_layouts),
        warnings=list(rep.warnings),
    )


@router.get("/", response_model=DatasetListResponse)
async def list_datasets() -> DatasetListResponse:
    """List every registered dataset with its real, measured state."""
    datasets = await asyncio.to_thread(
        lambda: [_to_info(n) for n in _manager.list_names()]
    )
    return DatasetListResponse(datasets=datasets)


@router.get("/{name}", response_model=DatasetInfo)
async def get_dataset(name: str) -> DatasetInfo:
    """One dataset's state. 404 only when the name is genuinely unregistered."""
    if name not in _manager:
        raise HTTPException(status_code=404, detail=f"Dataset '{name}' not found")
    try:
        return await asyncio.to_thread(_to_info, name)
    except DatasetNotFound as exc:  # pragma: no cover - race with deregistration
        raise HTTPException(status_code=404, detail=f"Dataset '{name}' not found") from exc
    except HTTPException:
        raise
    except Exception as exc:
        # A real fault must not masquerade as "not found".
        logger.exception("dataset '%s' failed to report state", name)
        raise HTTPException(
            status_code=500,
            detail=f"Dataset '{name}' could not be inspected",
        ) from exc


@router.get("/{name}/inventory")
async def dataset_inventory(name: str) -> dict:
    """Path-free inventory record for one dataset (no absolute paths)."""
    if name not in _manager:
        raise HTTPException(status_code=404, detail=f"Dataset '{name}' not found")
    return await asyncio.to_thread(lambda: _manager.get(name).inventory_entry())


@router.get("/{name}/validate")
async def validate_dataset(
    name: str,
    tier: ValidationTier = Query(
        default=ValidationTier.STRUCTURE,
        description="Deepest tier to run. integrity/labels/full can be expensive.",
    ),
) -> dict:
    """Run a validation tier and return the report.

    ``probe`` and ``structure`` are cheap. ``integrity``, ``labels`` and ``full``
    read file contents and can take minutes on the 13.4 GB collection; they are
    bounded and report ``validation_pending`` when a budget is hit.
    """
    if name not in _manager:
        raise HTTPException(status_code=404, detail=f"Dataset '{name}' not found")
    try:
        rep = await asyncio.to_thread(lambda: _manager.get(name).validate_tier(tier))
    except Exception as exc:
        logger.exception("validation of '%s' at tier %s failed", name, tier)
        raise HTTPException(
            status_code=500, detail=f"Validation of '{name}' failed"
        ) from exc
    return public_report(rep)
