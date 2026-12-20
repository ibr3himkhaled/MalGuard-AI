"""A single-stream gzip is not an archive whose members were left unexamined.

A ``.gz`` was routed to the tar walk, so opening a gzip that is not a tar failed,
the walk never started, and the analysis read "Analysis Incomplete" with
``structural_validation:indeterminate`` and ``archive_member_contents_not_inspected``
stacked on top of each other -- while the one member the container does carry,
its decompressed payload, was never offered to the inspector. The verdict was
``low_risk`` with no findings, so the badge and the reasons told different
stories about the same file.

A gzip holds exactly one member. It is now enumerated and inspected like any
other archive member, under the same budget, and the structural validator sees a
walk that ran.
"""

from __future__ import annotations

import gzip
import io
import tarfile

from tests.conftest import wait_for_analysis


def _gzip(payload: bytes, name: str = "invoice.exe") -> bytes:
    buffer = io.BytesIO()
    with gzip.GzipFile(fileobj=buffer, mode="wb", filename=name) as handle:
        handle.write(payload)
    return buffer.getvalue()


def _tar_gz() -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as archive:
        info = tarfile.TarInfo("notes/readme.txt")
        payload = b"hello"
        info.size = len(payload)
        archive.addfile(info, io.BytesIO(payload))
    return _gzip(buffer.getvalue(), "bundle.tar")


def _analyse(client, data: bytes, filename: str) -> dict:
    response = client.post(
        "/api/v1/analyze/analyze",
        files={"file": (filename, data, "application/gzip")},
    )
    assert response.status_code == 200, response.text
    return wait_for_analysis(client, response.json()["analysis_id"], timeout=60)


def _inspection(analysis_id: str) -> dict:
    from malguard.api.analysis_store import analysis_store

    record = analysis_store.get(analysis_id).extraction_provenance
    return record.get("member_inspection") or {}


def test_a_plain_gzip_reads_complete_and_its_payload_is_inspected(client) -> None:
    body = _analyse(client, _gzip(b"MZ" + b"\x00" * 400), "plain.gz")
    completion = body["completion"]
    inspection = _inspection(body["analysis_id"])

    assert completion["structural_validation"] == "validated"
    assert completion["static_extraction"] == "complete"
    assert completion["core_analysis"]["label"] == "Analysis Complete"
    assert completion["core_analysis"]["incomplete_reasons"] == []

    # The member that exists is the payload, and it was read.
    assert inspection["members_listed"] == 1
    assert inspection["members_inspected"] == 1
    assert inspection["findings"][0]["name"] == "invoice.exe"
    assert inspection["findings"][0]["identified_as"] == "pe"
    assert inspection["complete"] is True


def test_the_badge_and_the_reasons_agree(client) -> None:
    """The contradiction the report named: low_risk, no reasons, "Incomplete"."""
    body = _analyse(client, _gzip(b"MZ" + b"\x00" * 400), "agree.gz")
    completion = body["completion"]

    assert body["verdict"] == "low_risk"
    # The payload is a Windows executable, and inspecting it is what records this
    # finding -- the evidence the old tar walk never produced for a plain gzip.
    factors = [item["factor_name"] for item in body["breakdown"]]
    assert "Executable in Archive" in factors
    # A verdict with no findings is not evidence of an incomplete analysis, and
    # the badge no longer says otherwise.
    assert completion["core_analysis"]["label"] == "Analysis Complete"
    assert "archive_member_contents_not_inspected" not in completion["core_analysis"][
        "incomplete_reasons"
    ]


def test_a_tar_gz_is_still_read_as_a_tar(client) -> None:
    """The gzip branch must not swallow a real tar that happens to be compressed."""
    body = _analyse(client, _tar_gz(), "bundle.tar.gz")
    completion = body["completion"]
    inspection = _inspection(body["analysis_id"])

    # The tar walk enumerated the tar's member, not one opaque payload blob.
    assert inspection["members_listed"] == 1
    assert inspection["scan_started"] is True
    assert completion["core_analysis"]["label"] == "Analysis Complete"


def test_a_truncated_gzip_still_reads_incomplete(client) -> None:
    """A container that cannot be read is not promoted to complete."""
    body = _analyse(client, _gzip(b"x" * 5000)[:40], "broken.gz")
    completion = body["completion"]

    assert completion["structural_validation"] == "indeterminate"
    assert completion["core_analysis"]["status"] != "complete"
    assert completion["core_analysis"]["label"] != "Analysis Complete"
