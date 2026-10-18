"""Drive a real-file validation pass against a running MalGuard server.

Every request in this harness is static and read-only with respect to the
samples: files are uploaded as opaque bytes over the application's own HTTP
workflow and are never executed, opened, rendered or expanded here. The harness
only records what the running application actually returned.

Usage (server must already be listening)::

    python scripts/verify_real_file_validation.py

Output: ``experiments/real_file_validation.json``.
"""

from __future__ import annotations

import hashlib
import json
import time
from pathlib import Path
from typing import Any

import httpx

from config.settings import settings

BASE_URL = "http://127.0.0.1:8000"
SAMPLES_DIR = Path("E:/MalGuard-data/real_file_validation/samples")
OUTPUT_PATH = Path("experiments/real_file_validation.json")

POLL_INTERVAL_SECONDS = 0.25
POLL_TIMEOUT_SECONDS = 180.0
#: How far past the server's cap the streamed oversized body keeps going, so the
#: guard is exercised on data actually transferred rather than on a header.
OVERSIZE_MARGIN_BYTES = 1024 * 1024
CHUNK_BYTES = 1024 * 1024
OVERSIZE_BOUNDARY = "----malguardrealfilevalidation"

#: (sample_id, index key, upload filename, expected format, test class, provenance)
SAMPLE_SPECS: tuple[tuple[str, str, str, str, str, str], ...] = (
    (
        "S01",
        "apk",
        "app-release.apk",
        "apk",
        "production-ml-path",
        "locally built Android release APK (real build output)",
    ),
    (
        "S02",
        "pdf",
        "0001-pdf.pdf",
        "pdf",
        "production-ml-path",
        "Napierone corpus PDF (real-world corpus member)",
    ),
    (
        "S03",
        "pe",
        "where.exe",
        "pe",
        "experimental-blocked-path",
        "Microsoft Windows System32 executable (real, signed PE)",
    ),
    (
        "S04",
        "powershell",
        "ps_sample_01.ps1",
        "powershell",
        "static-heuristic-path",
        "wwe123 PowerShell corpus sample (real corpus member)",
    ),
    (
        "S05",
        "archive",
        "XLS-small.zip",
        "archive",
        "heuristic-path",
        "Napierone corpus ZIP archive (real archive, unmodified)",
    ),
    (
        "S06",
        "unsupported_ext",
        "README.md",
        "unknown",
        "unsupported-path",
        "repository README (real file, unsupported extension)",
    ),
    (
        "S07",
        "empty_pdf",
        "empty.pdf",
        "pdf",
        "malformed-control",
        "synthetic negative control: zero-byte file, supported extension",
    ),
    (
        "S08",
        "text_as_pdf",
        "notreally.pdf",
        "pdf",
        "malformed-control",
        "synthetic negative control: plain text with a supported extension",
    ),
)

TERMINAL_STATUSES = frozenset({"completed", "failed", "error"})


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _line(text: str) -> None:  # noqa: D103 - output helper for an operator CLI
    print(text, flush=True)  # noqa: T201


def authenticate(client: httpx.Client) -> tuple[str, dict[str, Any]]:
    """Bootstrap CSRF then establish a session; return the working token.

    Credentials come from the environment, never from this file: a harness that
    carries a password is a harness that cannot be committed. Neither value is
    echoed on failure -- the error names which variable is missing and nothing
    else.
    """
    import os

    username = os.environ.get("MALGUARD_VALIDATION_USER", "")
    password = os.environ.get("MALGUARD_VALIDATION_PASSWORD", "")
    missing = [
        name
        for name, value in (
            ("MALGUARD_VALIDATION_USER", username),
            ("MALGUARD_VALIDATION_PASSWORD", password),
        )
        if not value
    ]
    if missing:
        raise SystemExit(
            "credentials not supplied; set "
            + " and ".join(missing)
            + " in the environment for the disposable validation account"
        )

    csrf = client.get("/api/v1/auth/csrf")
    csrf.raise_for_status()
    token = csrf.json()["csrf_token"]

    login = client.post(
        "/api/v1/auth/login",
        json={"username": username, "password": password},
        headers={"X-CSRF-Token": token},
    )
    body = login.json()
    if login.status_code != 200:
        raise SystemExit(f"login failed: {login.status_code}")
    return body["csrf_token"], {
        "login_status": login.status_code,
        "session_ttl_seconds": body.get("session_expires_in"),
        "user": body.get("user"),
        "csrf_source": "POST /api/v1/auth/login response body",
    }


def _poll(client: httpx.Client, analysis_id: str, csrf: str) -> tuple[int, dict, float]:
    deadline = time.monotonic() + POLL_TIMEOUT_SECONDS
    status_code = 0
    payload: dict[str, Any] = {}
    attempts = 0
    while time.monotonic() < deadline:
        resp = client.get(f"/api/v1/analyze/{analysis_id}", headers={"X-CSRF-Token": csrf})
        status_code = resp.status_code
        attempts += 1
        try:
            payload = resp.json()
        except ValueError:
            payload = {"_non_json_body": resp.text[:400]}
        if payload.get("status") in TERMINAL_STATUSES:
            return status_code, payload, attempts
        time.sleep(POLL_INTERVAL_SECONDS)
    return status_code, payload, attempts


def _detail_page(client: httpx.Client, analysis_id: str, csrf: str) -> dict[str, Any]:
    resp = client.get(f"/dashboard/analysis/{analysis_id}", headers={"X-CSRF-Token": csrf})
    html = resp.text
    return {
        "http_status": resp.status_code,
        "rendered": resp.status_code == 200 and len(html) > 1000,
        "html_bytes": len(html),
        "shows_traceback": "Traceback (most recent call last)" in html,
        "mentions_unsupported_ml": "not available" in html.lower() or "unsupported" in html.lower(),
    }


def _inference_evidence(payload: dict[str, Any]) -> dict[str, Any]:
    model_name = payload.get("model_name")
    prediction = payload.get("ml_prediction")
    scored = bool(payload.get("is_scored"))
    ran = bool(model_name) and prediction is not None and scored
    return {
        "inference_ran": ran,
        "model_name": model_name,
        "model_version": payload.get("model_version"),
        "schema_id": payload.get("schema_id"),
        "feature_schema_id": payload.get("feature_schema_id"),
        "ml_prediction": prediction,
        "ml_confidence": payload.get("ml_confidence"),
        "is_scored": scored,
        "ml_error": payload.get("ml_error"),
        "basis": (
            "model_name + ml_prediction + is_scored all present"
            if ran
            else "one or more of model_name / ml_prediction / is_scored absent"
        ),
    }


def run_sample(
    client: httpx.Client,
    csrf: str,
    spec: tuple[str, str, str, str, str, str],
) -> dict[str, Any]:
    sample_id, key, filename, expected_format, test_class, provenance = spec
    path = SAMPLES_DIR / filename
    if not path.is_file():
        return {
            "sample_id": sample_id,
            "filename": filename,
            "status": "NOT TESTED",
            "reason": "sample file not staged",
            "test_class": test_class,
            "provenance": provenance,
        }

    data = path.read_bytes()
    local_sha = _sha256(data)

    started = time.perf_counter()
    upload = client.post(
        "/api/v1/analyze/analyze",
        files={"file": (filename, data, "application/octet-stream")},
        headers={"X-CSRF-Token": csrf},
    )
    upload_seconds = time.perf_counter() - started
    record: dict[str, Any] = {
        "sample_id": sample_id,
        "filename": filename,
        "bytes": len(data),
        "sha256": local_sha,
        "expected_format": expected_format,
        "test_class": test_class,
        "provenance": provenance,
        "upload_http_status": upload.status_code,
        "upload_seconds": round(upload_seconds, 3),
    }

    try:
        upload_body = upload.json()
    except ValueError:
        upload_body = {"_non_json_body": upload.text[:400]}
    record["upload_body_excerpt"] = {k: upload_body.get(k) for k in (
        "status", "file_type", "file_name", "detail", "error", "message"
    ) if k in upload_body}

    analysis_id = upload_body.get("analysis_id")
    if not analysis_id:
        record["analysis_id"] = None
        record["final_status"] = "no analysis created"
        return record

    record["analysis_id"] = analysis_id

    polled_at = time.perf_counter()
    poll_status, payload, attempts = _poll(client, analysis_id, csrf)
    record["poll_http_status"] = poll_status
    record["poll_attempts"] = attempts
    record["total_seconds"] = round(time.perf_counter() - started, 3)
    record["poll_seconds"] = round(time.perf_counter() - polled_at, 3)

    breakdown = payload.get("breakdown") or []
    explanation = payload.get("explanation") or ""
    record.update(
        {
            "detected_format": payload.get("file_type"),
            "final_status": payload.get("status"),
            "verdict": payload.get("verdict"),
            "is_malicious": payload.get("is_malicious"),
            "risk_score": payload.get("risk_score"),
            "risk_level": payload.get("risk_level"),
            "risk_score_basis": payload.get("risk_score_basis"),
            "findings_count": len(breakdown),
            "findings": [
                {
                    "factor_name": f.get("factor_name"),
                    "severity": f.get("severity"),
                    "category": f.get("category"),
                    "contribution": f.get("contribution"),
                }
                for f in breakdown
            ],
            "explanation_present": bool(explanation.strip()),
            "explanation_excerpt": explanation[:300],
            "pe_subtype": payload.get("pe_subtype"),
            "error": payload.get("error"),
            "response_sha256": payload.get("sha256"),
            "sha256_matches_upload": payload.get("sha256") == local_sha,
        }
    )
    record["inference"] = _inference_evidence(payload)
    record["detail_page"] = _detail_page(client, analysis_id, csrf)
    return record


def run_error_cases(client: httpx.Client, csrf: str) -> list[dict[str, Any]]:
    cases: list[dict[str, Any]] = []

    def _note(case_id: str, purpose: str, resp: httpx.Response | None, **extra: Any) -> None:
        entry: dict[str, Any] = {"case_id": case_id, "purpose": purpose}
        if resp is None:
            entry["outcome"] = extra.pop("outcome")
        else:
            entry["http_status"] = resp.status_code
            try:
                body = resp.json()
                entry["body_excerpt"] = json.dumps(body)[:400]
            except ValueError:
                entry["body_excerpt"] = resp.text[:400]
        entry.update(extra)
        cases.append(entry)

    # E01: anonymous request must be refused before the route runs.
    anon = httpx.Client(base_url=BASE_URL, timeout=30.0, follow_redirects=False)
    try:
        _note("E01", "anonymous GET is refused by the access policy", anon.get("/api/v1/analyze"))
    finally:
        anon.close()

    # E02: authenticated-but-tokenless state change must be refused (CSRF).
    try:
        _note(
            "E02",
            "POST without X-CSRF-Token is refused",
            client.post(
                "/api/v1/analyze/analyze",
                files={"file": ("csrf_probe.pdf", b"%PDF-1.4 probe", "application/octet-stream")},
            ),
        )
    except httpx.HTTPError as exc:  # pragma: no cover - transport-level refusal
        _note("E02", "POST without X-CSRF-Token is refused", None, outcome=f"transport: {exc}")

    # E03: path traversal in the supplied filename.
    try:
        _note(
            "E03",
            "path-traversal filename is refused",
            client.post(
                "/api/v1/analyze/analyze",
                files={
                    "file": ("../../evil.pdf", b"%PDF-1.4 traversal", "application/octet-stream")
                },
                headers={"X-CSRF-Token": csrf},
            ),
        )
    except httpx.HTTPError as exc:  # pragma: no cover
        _note("E03", "path-traversal filename is refused", None, outcome=f"transport: {exc}")

    # E04: unknown analysis id on the API and on the detail page.
    missing = "00000000-0000-4000-8000-000000000000"
    _note("E04", "unknown analysis id returns 404 (API)", client.get(f"/api/v1/analyze/{missing}"))
    _note(
        "E05",
        "unknown analysis id returns 404 (detail page)",
        client.get(f"/dashboard/analysis/{missing}"),
    )

    # E06: multipart body with no file part.
    try:
        _note(
            "E06",
            "multipart request without a file part is refused",
            client.post("/api/v1/analyze/analyze", headers={"X-CSRF-Token": csrf}),
        )
    except httpx.HTTPError as exc:  # pragma: no cover
        _note(
            "E06",
            "multipart request without a file part is refused",
            None,
            outcome=f"transport: {exc}",
        )

    # E07: body larger than the configured cap, streamed so nothing is allocated
    # on disk and the client never materialises more than one chunk.
    limit = settings.max_upload_bytes
    body = _oversized_body(limit)
    try:
        resp = client.post(
            "/api/v1/analyze/analyze",
            content=body,
            headers={
                "Content-Type": f"multipart/form-data; boundary={OVERSIZE_BOUNDARY}",
                "X-CSRF-Token": csrf,
            },
            timeout=300.0,
        )
        _note(
            "E07",
            "oversized upload is refused by the incremental size guard",
            resp,
            declared_limit_bytes=limit,
        )
    except httpx.HTTPError as exc:
        _note(
            "E07",
            "oversized upload is refused by the incremental size guard",
            None,
            outcome=f"transport: {type(exc).__name__}: {exc}",
            declared_limit_bytes=limit,
        )

    return cases


def _oversized_body(limit: int):
    head = (
        f"--{OVERSIZE_BOUNDARY}\r\n"
        'Content-Disposition: form-data; name="file"; filename="oversized.zip"\r\n'
        "Content-Type: application/octet-stream\r\n"
        "\r\n"
    ).encode()
    tail = f"\r\n--{OVERSIZE_BOUNDARY}--\r\n".encode()
    chunk = b"\0" * CHUNK_BYTES
    sent = 0
    yield head
    while sent <= limit + OVERSIZE_MARGIN_BYTES:
        yield chunk
        sent += len(chunk)
    yield tail


def main() -> int:
    _line(f"target: {BASE_URL}")
    _line(f"upload cap: {settings.max_upload_bytes} bytes")

    with httpx.Client(base_url=BASE_URL, timeout=120.0, follow_redirects=False) as client:
        health = client.get("/api/v1/health/live")
        _line(f"health/live: {health.status_code}")

        csrf, auth_meta = authenticate(client)
        _line(f"authenticated: {auth_meta['user']}")

        records = [run_sample(client, csrf, spec) for spec in SAMPLE_SPECS]

        history_before = client.get("/api/v1/analyze", params={"page_size": 100})
        error_cases = run_error_cases(client, csrf)
        history_after = client.get("/api/v1/analyze", params={"page_size": 100})
        health_after = client.get("/api/v1/health/live")

        try:
            models = client.get("/api/v1/models")
            models_body: Any = models.json() if models.status_code == 200 else models.text[:400]
            models_status = models.status_code
        except ValueError:
            models_body, models_status = None, models.status_code

        payload = {
            "sprint": "real-file-validation",
            "base_url": BASE_URL,
            "upload_cap_bytes": settings.max_upload_bytes,
            "authentication": auth_meta,
            "samples": records,
            "error_cases": error_cases,
            "post_error_health_status": health_after.status_code,
            "history_item_count_before_errors": _history_total(history_before),
            "history_item_count_after_errors": _history_total(history_after),
            "api_models_endpoint": {"http_status": models_status, "body": models_body},
        }

    OUTPUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT_PATH.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    _line(f"wrote {OUTPUT_PATH}")

    for rec in records:
        _line(
            f"{rec['sample_id']} {rec.get('filename')} -> "
            f"upload={rec.get('upload_http_status')} "
            f"format={rec.get('detected_format')} status={rec.get('final_status')} "
            f"verdict={rec.get('verdict')} risk={rec.get('risk_score')} "
            f"inference_ran={rec.get('inference', {}).get('inference_ran')}"
        )
    for case in error_cases:
        _line(f"{case['case_id']} -> {case.get('http_status', case.get('outcome'))}")
    return 0


def _history_total(resp: httpx.Response) -> Any:
    try:
        return resp.json().get("total")
    except ValueError:
        return None


if __name__ == "__main__":
    raise SystemExit(main())
