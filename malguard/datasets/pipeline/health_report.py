from __future__ import annotations

import pandas as pd

from malguard.common.types import DatasetHealthReport


def generate_health_report(
    X: pd.DataFrame,
    y: pd.Series,
    warnings: list[str] | None = None,
    errors: list[str] | None = None,
) -> DatasetHealthReport:
    total = len(X)
    if total == 0:
        return DatasetHealthReport(
            status="unhealthy",
            total_samples=0,
            malware_count=0,
            benign_count=0,
            duplicate_percent=0.0,
            class_balance=0.0,
            missing_values_pct=0.0,
            warnings=warnings or [],
            errors=errors or ["No data"],
        )

    malware_count = int(y.sum())
    benign_count = total - malware_count
    class_balance = round(
        min(malware_count, benign_count) / max(malware_count, benign_count), 4
    ) if max(malware_count, benign_count) > 0 else 0.0

    missing_values_pct = round(
        float(X.isnull().sum().sum() / (total * X.shape[1]) * 100), 2
    )

    dup_mask = X.duplicated()
    dup_rows = int(dup_mask.sum())
    dup_pct = round(float(dup_rows / total * 100), 2)

    # M9.1: "samples" means distinct samples, not rows. `dup_mask` marks the
    # *second and later* occurrence of each repeated feature vector, so the
    # complement is the distinct set and `y` restricted to it gives the class
    # breakdown per distinct sample.
    distinct = int((~dup_mask).sum())
    d_malware = int(y[~dup_mask].sum())
    d_benign = distinct - d_malware

    status = "healthy"
    report_warnings = list(warnings or [])
    report_errors = list(errors or [])

    if class_balance < 0.3:
        report_warnings.append(
            f"Imbalanced dataset: {malware_count} malware / {benign_count} benign "
            f"(ratio={class_balance})"
        )
        status = "degraded" if class_balance >= 0.1 else "unhealthy"

    if missing_values_pct > 5:
        report_warnings.append(f"High missing values: {missing_values_pct}%")
        if status == "healthy":
            status = "degraded"

    if dup_pct > 20:
        report_warnings.append(f"High duplicate percentage: {dup_pct}%")
    if dup_rows:
        # This is a warning, not a failure: a duplicated corpus still trains and
        # its point estimates hold, but every count derived from it is inflated.
        report_warnings.append(
            f"{dup_pct:g}% of rows repeat an earlier feature vector: {total} rows "
            f"are {distinct} distinct samples. Counts, confidence intervals and "
            "power figures must use the distinct total."
        )

    if errors:
        status = "unhealthy"

    return DatasetHealthReport(
        status=status,
        total_samples=distinct,
        malware_count=d_malware,
        benign_count=d_benign,
        duplicate_percent=dup_pct,
        class_balance=class_balance,
        missing_values_pct=missing_values_pct,
        warnings=report_warnings,
        errors=report_errors,
        total_rows=total,
        row_duplicate_percent=dup_pct,
        distinct_malware_count=d_malware,
        distinct_benign_count=d_benign,
    )
