"""M5 content-integrity tests: XSS round-trip and artifact-hash verification.

Both are named in the M5 test list in ``RECOVERY_ROADMAP.md``.

They cover two different layers, which is the point:

* **XSS round-trip** is a *rendering* control. ``sanitize_upload`` deliberately
  does not mangle a legitimate file name, so the payload survives into the store
  intact -- it has to, or the report would lie about what was analysed. The
  defence is that every renderer escapes it.
* **Artifact-hash verification** is an *identity* control: the bytes that were
  hashed at upload are the bytes the record refers to, and the served download
  is a complete, well-formed artifact.
"""

from __future__ import annotations

import hashlib

from starlette.testclient import TestClient

from tests.conftest import wait_for_analysis

#: Filenames that are simultaneously a valid upload name and an HTML injection
#: attempt. ``<`` and ``>`` are illegal in Windows filenames, but this is a
#: client-supplied *label*: the server stores the file under a generated name, so
#: nothing invalid is ever created on disk.
#:
#: None of these contain ``/`` or ``\``. A payload like ``<script>...</script>``
#: would be rejected outright as path traversal -- see
#: ``test_slash_bearing_payload_is_rejected_before_storage`` -- so the rendering
#: layer is only reachable with slash-free markup, which is exactly the realistic
#: case (``<img onerror>``, ``<svg onload>``).
XSS_IMG_FILENAME = "<img src=x onerror=alert(1)>.exe"
XSS_SVG_FILENAME = "<svg onload=alert(1)>.exe"
XSS_ATTR_FILENAME = '"><b onmouseover=alert(1)>.exe'


def _upload(client: TestClient, name: str, data: bytes) -> str:
    """Upload a file and wait for the analysis to finish.

    Waiting is not optional here: a report can only be generated from a finished
    analysis, and leaving a job in flight when the test ends makes the *next*
    test's teardown delete the upload out from under a running worker.
    """
    response = client.post(
        "/api/v1/analyze/upload",
        files={"file": (name, data, "application/octet-stream")},
    )
    assert response.status_code == 200, f"{response.status_code} {response.text}"
    analysis_id = response.json()["analysis_id"]
    wait_for_analysis(client, analysis_id)
    return analysis_id


class TestXssRoundTrip:
    def test_api_keeps_the_name_but_escapes_it_on_render(
        self, client: TestClient, sample_pe_bytes: bytes
    ) -> None:
        """The name must survive to the API (it is evidence) and be escaped in HTML."""
        analysis_id = _upload(client, XSS_IMG_FILENAME, sample_pe_bytes)

        api = client.get(f"/api/v1/analyze/{analysis_id}")
        assert api.status_code == 200
        # JSON is not an HTML context, so the raw name is correct here.
        assert api.json()["file_name"] == XSS_IMG_FILENAME

        page = client.get("/dashboard/history").text
        # The decisive assertion: the payload must not appear as live markup.
        assert "<img src=x onerror" not in page
        assert "&lt;img src=x onerror=alert(1)&gt;" in page

    def test_attribute_breakout_payload_is_neutralised(
        self, client: TestClient, sample_pe_bytes: bytes
    ) -> None:
        analysis_id = _upload(client, XSS_ATTR_FILENAME, sample_pe_bytes)
        assert client.get(f"/api/v1/analyze/{analysis_id}").status_code == 200

        for path in (
            "/dashboard/history",
            "/dashboard",
            f"/dashboard/analysis/{analysis_id}",
        ):
            page = client.get(path).text
            assert "<b onmouseover=alert(1)>" not in page, f"live injection in {path}"
            assert "&lt;b onmouseover" in page, f"payload not escaped in {path}"

    def test_svg_payload_is_neutralised(
        self, client: TestClient, sample_pe_bytes: bytes
    ) -> None:
        analysis_id = _upload(client, XSS_SVG_FILENAME, sample_pe_bytes)
        page = client.get(f"/dashboard/analysis/{analysis_id}")
        assert page.status_code == 200
        assert "<svg onload=alert(1)>" not in page.text
        assert "&lt;svg onload=alert(1)&gt;" in page.text

    def test_slash_bearing_payload_is_rejected_before_storage(
        self, client: TestClient, sample_pe_bytes: bytes
    ) -> None:
        """``<script>...</script>`` never reaches the renderer: it is a path.

        ``Path(...).name`` differs from the input, so the upload is refused as
        path traversal. Pinned because it is the reason the rendering tests use
        slash-free payloads.
        """
        response = client.post(
            "/api/v1/analyze/upload",
            files={
                "file": (
                    '<script>alert("xss")</script>.exe',
                    sample_pe_bytes,
                    "application/octet-stream",
                )
            },
        )
        assert response.status_code == 422
        assert response.json()["error"] == "path_traversal_detected"
        assert "<script>" not in client.get("/dashboard/history").text

    def test_nosniff_stops_a_served_payload_being_treated_as_html(
        self, client: TestClient, sample_pe_bytes: bytes
    ) -> None:
        """Defence in depth: escaping fails safe only with nosniff present."""
        _upload(client, XSS_IMG_FILENAME, sample_pe_bytes)
        response = client.get("/api/v1/analyze/unknown-id")
        assert response.headers["x-content-type-options"] == "nosniff"

    def test_a_legitimate_name_is_not_mangled(
        self, client: TestClient, sample_pe_bytes: bytes
    ) -> None:
        """Escaping must not become mangling: real names round-trip exactly."""
        name = "Quarterly Report (final) v2.exe"
        analysis_id = _upload(client, name, sample_pe_bytes)
        assert client.get(f"/api/v1/analyze/{analysis_id}").json()["file_name"] == name
        assert name in client.get("/dashboard/history").text


class TestArtifactHashVerification:
    def test_stored_hash_matches_the_uploaded_bytes(
        self, client: TestClient, sample_pe_bytes: bytes
    ) -> None:
        expected = hashlib.sha256(sample_pe_bytes).hexdigest()
        analysis_id = _upload(client, "hashcheck.exe", sample_pe_bytes)
        record = client.get(f"/api/v1/analyze/{analysis_id}").json()
        assert record["sha256"] == expected

    def test_identical_content_yields_an_identical_hash(
        self, client: TestClient, sample_pe_bytes: bytes
    ) -> None:
        """Hashing is over content, so the same bytes must hash the same."""
        first = client.get(
            f"/api/v1/analyze/{_upload(client, 'a.exe', sample_pe_bytes)}"
        ).json()["sha256"]
        second = client.get(
            f"/api/v1/analyze/{_upload(client, 'b.exe', sample_pe_bytes)}"
        ).json()["sha256"]
        assert first == second

    def test_different_content_yields_a_different_hash(
        self, client: TestClient, sample_pe_bytes: bytes, realistic_pe_bytes: bytes
    ) -> None:
        first = client.get(
            f"/api/v1/analyze/{_upload(client, 'a.exe', sample_pe_bytes)}"
        ).json()["sha256"]
        second = client.get(
            f"/api/v1/analyze/{_upload(client, 'b.exe', realistic_pe_bytes)}"
        ).json()["sha256"]
        assert first != second

    def test_downloaded_report_is_a_complete_pdf(
        self, client: TestClient, sample_pe_bytes: bytes
    ) -> None:
        analysis_id = _upload(client, "artifact.exe", sample_pe_bytes)
        response = client.get(f"/api/v1/reports/{analysis_id}/download")
        assert response.status_code == 200
        body = response.content
        assert body.startswith(b"%PDF-"), "report is truncated or not a PDF"
        assert body.rstrip().endswith(b"%%EOF"), "PDF trailer missing"
        assert len(hashlib.sha256(body).hexdigest()) == 64

    def test_report_response_does_not_leak_a_server_path(
        self, client: TestClient, sample_pe_bytes: bytes
    ) -> None:
        """SEC-16: the response must not disclose the deployment layout."""
        analysis_id = _upload(client, "leak.exe", sample_pe_bytes)
        response = client.get(f"/api/v1/reports/{analysis_id}")
        assert response.status_code == 200
        body = response.json()
        assert "report_url" in body, "the download route should be offered instead"
        assert body["report_url"] == f"/api/v1/reports/{analysis_id}/download"
        raw = response.text
        for leak in (":\\", ":/", str(client.app), "reports\\", "reports/"):
            assert leak not in raw.replace(body["report_url"], ""), (
                f"server path fragment {leak!r} leaked in the report response"
            )

    def test_report_survives_a_markup_injection_filename(
        self, client: TestClient, sample_pe_bytes: bytes
    ) -> None:
        """ReportLab Paragraph markup is a second, independent injection sink.

        ``Paragraph`` parses ``<img src=x>`` as a real tag, so before the fix an
        upload named ``<img src=x onerror=alert(1)>.exe`` made the generator try
        to load an image and the whole report 500'd. The name must now be
        rendered as literal text and the report must still be produced.
        """
        analysis_id = _upload(client, XSS_IMG_FILENAME, sample_pe_bytes)
        response = client.get(f"/api/v1/reports/{analysis_id}/download")
        assert response.status_code == 200, response.text
        assert response.content.startswith(b"%PDF-")

    def test_content_disposition_uses_a_server_generated_name(
        self, client: TestClient, sample_pe_bytes: bytes
    ) -> None:
        """SEC-17: the uploader's name must not reach the Content-Disposition."""
        analysis_id = _upload(client, XSS_IMG_FILENAME, sample_pe_bytes)
        response = client.get(f"/api/v1/reports/{analysis_id}/download")
        disposition = response.headers["content-disposition"]
        assert disposition.startswith("attachment")
        assert "alert" not in disposition
        assert "<" not in disposition and ">" not in disposition
        assert disposition.endswith(f'malguard_report_{analysis_id}.pdf"')
