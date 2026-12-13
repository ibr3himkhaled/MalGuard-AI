"""Verify every route x algorithm combination can actually execute.

Loads one artifact at a time, binds its route feature schema, runs one smoke
inference, and persists a manifest. A pass proves technical execution only,
never detection accuracy.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from config.settings import settings  # noqa: E402
from malguard.ml.unified_matrix import build_matrix  # noqa: E402
from malguard.ml.verification import (  # noqa: E402
    save_manifest,
    verify_candidate_execution,
)


def main() -> int:
    cells = build_matrix().cells
    records = []
    for index, cell in enumerate(cells, start=1):
        record = verify_candidate_execution(vars(cell), Path(settings.model_dir))
        records.append(record)
        status = "OK" if record.inference_success else f"FAIL: {record.failure_reason}"
        print(
            f"[{index:02d}/{len(cells)}] {record.route}/{record.algorithm} "
            f"{record.candidate_version or '-'} -> {status}",
            flush=True,
        )
        # Release the large estimator before loading the next one.
        del record
    path = save_manifest(records)
    # An empty matrix cell (no candidate registered for that family) is not an
    # execution failure; only a selected artifact that cannot execute is.
    failures = [r for r in records if r.candidate_id and not r.inference_success]
    executed = [r for r in records if r.candidate_id]
    print(f"manifest: {path}")
    print(
        f"verified={len(executed) - len(failures)} failed={len(failures)} "
        f"empty_cells={len(records) - len(executed)}"
    )
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
