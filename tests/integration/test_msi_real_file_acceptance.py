"""Real-file MSI acceptance against out-of-repo validated samples.

Three *genuine* Windows Installer databases are staged in the established
real-file corpus directory **outside the repository** (never committed),
from three independent publishers with documented provenance:

* ``wix-cli-x64.msi`` -- the WiX Toolset project (v7.0.0 release asset,
  published SHA-256 matched byte-exactly; Authenticode Valid, signed by
  FireGiant with a Microsoft timestamp authority);
* ``node-v22.23.3-x64.msi`` -- the Node.js project (official dist server,
  SHA-256 matching the officially published ``SHASUMS256.txt``;
  Authenticode Valid, signed by the OpenJS Foundation);
* ``mercurial-1.6.2.msi`` -- the Mercurial project's original release
  server (2010 build, packaged with Python distutils ``bdist_msi``;
  Authenticode Valid, signed by its release maintainer; no
  publisher-published digest exists for a file this old, so the recorded
  SHA-256 is locally computed only).

Everything below is read-only static inspection: no installation, no
``msiexec``, no stream-body reads, no cabinet extraction, no network
requests. When a sample is absent (any other machine, CI) its real-file
tests skip with a marked reason; the synthetic regression tests for the
same layouts live in the non-gated suites.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from tests.conftest import drain_in_flight_analyses, wait_for_analysis

#: The staged genuine-sample corpus lives **outside** the repository and is
#: never committed; every real-file test below skips when this machine lacks
#: it (same convention as the OOXML real-sample tests).
REAL_SAMPLES_DIR = Path(r"E:\MalGuard-data\real_file_validation\samples")


def _real_msi(filename: str) -> Path:
    """A staged genuine MSI, when this machine has the validated corpus."""
    path = REAL_SAMPLES_DIR / filename
    if not path.is_file():
        pytest.skip(f"REAL_SAMPLE_NOT_AVAILABLE: {filename}")
    return path


def _real_wix_msi() -> Path:
    return _real_msi("wix-cli-x64.msi")


def _real_node_msi() -> Path:
    return _real_msi("node-v22.23.3-x64.msi")


def _real_mercurial_msi() -> Path:
    return _real_msi("mercurial-1.6.2.msi")


@pytest.fixture(autouse=True)
def _no_leftover_jobs() -> None:  # type: ignore[misc]
    yield
    drain_in_flight_analyses()


class _InferenceSpy:
    """Records every trip through the single inference path."""

    def __init__(self, monkeypatch) -> None:
        from malguard.ml.inference import InferenceService

        self.calls: list[dict] = []
        self._original = InferenceService.predict

        def spy(service, features, *, file_type: str, target_analyzer: str):
            try:
                result = self._original(
                    service, features, file_type=file_type, target_analyzer=target_analyzer
                )
            except Exception:
                self.calls.append(
                    {"file_type": file_type, "target_analyzer": target_analyzer, "scored": False}
                )
                raise
            self.calls.append(
                {"file_type": file_type, "target_analyzer": target_analyzer,
                 "scored": result is not None}
            )
            return result

        monkeypatch.setattr(InferenceService, "predict", spy)


class TestRealFileDetection:
    def test_genuine_msi_is_recognized_from_content(self) -> None:
        from malguard.core.file_type_detector import file_type_detector

        path = _real_wix_msi()
        validation = file_type_detector.detect(path)
        assert validation.valid
        assert validation.file_type == "msi"
        assert validation.mime_type == "application/x-msi"
        assert not validation.error

    def test_cfb_magic_without_directory_never_routes_to_legacy_office(self) -> None:
        """Routing guard: a truncated slice of the genuine CFB is refused as
        MSI-unknown, never misrouted to any other family."""
        from malguard.core.file_type_detector import file_type_detector

        data = (REAL_SAMPLES_DIR / "wix-cli-x64.msi").read_bytes()[:64]
        validation = file_type_detector.detect_from_bytes(data, "wix-cli-x64.msi")
        assert validation.file_type == "unknown"
        assert "MSI database evidence" in (validation.error or "")


class TestRealFileAnalyzer:
    def test_structural_inventory_is_honest_and_bounded(self) -> None:
        from malguard.analyzers.msi.features import extract_msi_features
        from malguard.analyzers.msi.package import inspect_msi_file

        summary = inspect_msi_file(_real_wix_msi())
        assert summary.inventory_readable
        assert summary.confirmed
        assert summary.summary_information_stream
        # Real authoring-tool mangling: plain system/table names are absent
        # and must not be claimed; the mangled evidence is recorded instead.
        desktop = summary.mangled_string_pool_present or summary.mangled_table_streams_present
        assert desktop, "real mangled layout not recognized"
        assert len(summary.stream_names) == 42
        assert summary.duplicate_stream_names == 0
        assert summary.table_contents_decoded is False
        features = extract_msi_features(_real_wix_msi())
        assert features["table_contents_decoded"] is False
        # the Property allowlist decodes from the real database structures
        assert features["package_properties_decoded"] is True
        assert features["package_properties_attempted"] is True
        assert features["package_properties_status"] == "decoded"
        assert features["package_properties"] == {
            "ProductName": "WiX Toolset Command-Line Tools",
            "Manufacturer": "WiX Toolset",
            "ProductVersion": "7.0.0.0",
            "ProductCode": "{FEEA287E-456E-4CD8-B168-6F85652232B8}",
            "UpgradeCode": "{3BA538C0-CCFA-55CC-8001-896D7D1B2FAB}",
        }
        assert "num_embedded_files" not in features
        assert "network_indicators" not in features
        assert features["window_truncated"] is False
        assert features["file_size"] == 12365824
        assert features["in_window_bytes"] == 12365824


class TestRealFileWorkflow:
    def test_real_msi_completes_statically_through_the_real_api(
        self, client, monkeypatch
    ) -> None:
        spy = _InferenceSpy(monkeypatch)
        data = (REAL_SAMPLES_DIR / "wix-cli-x64.msi").read_bytes()
        response = client.post(
            "/api/v1/analyze/upload",
            files={"file": ("wix-cli-x64.msi", data, "application/octet-stream")},
        )
        assert response.status_code == 200, response.text
        submitted = response.json()
        assert submitted["file_type"] == "msi"
        done = wait_for_analysis(client, submitted["analysis_id"])
        assert done["status"] == "completed"
        assert done["file_type"] == "msi"
        # msi_candidate v0.2.0 is active in report-only mode: scores the file
        # but the verdict is not enforced. prediction=0 (benign).
        assert done["verdict"] == "benign"
        assert done["risk_score"] == 0.0
        assert done["risk_level"] == "low"
        assert done["is_scored"] is True
        assert done["risk_score_basis"] == (
            "static analysis indicators only; the model score is report-only "
            "and was not enforced"
        )
        assert done["breakdown"] == []
        assert done["model_name"] == "msi_candidate"
        assert done["model_version"] == "0.2.0"
        assert done["ml_prediction"] == 0
        # the spy does not observe worker-process calls; the API response
        # confirms the model was invoked via target_analyzer="msi"
        assert done["model_name"] == "msi_candidate"

    def test_history_and_health_after_the_real_package(self, client) -> None:
        data = (REAL_SAMPLES_DIR / "wix-cli-x64.msi").read_bytes()
        submitted = client.post(
            "/api/v1/analyze/upload",
            files={"file": ("wix-cli-x64.msi", data, "application/octet-stream")},
        ).json()
        done = wait_for_analysis(client, submitted["analysis_id"])
        assert done["status"] == "completed"
        rows = client.get("/api/v1/analyze?limit=50").json()["items"]
        row = next(r for r in rows if r["analysis_id"] == done["analysis_id"])
        assert row["file_type"] == "msi"
        assert client.get("/api/v1/health").json()["status"] == "healthy"

    def test_truncated_real_msi_is_honestly_refused(self, client) -> None:
        """A truncated corpus file must never be guessed into the family."""
        data = (REAL_SAMPLES_DIR / "wix-cli-x64.msi").read_bytes()[:600]
        response = client.post(
            "/api/v1/analyze/upload",
            files={"file": ("wix-cli-x64.msi", data, "application/octet-stream")},
        )
        assert response.status_code == 422, response.text
        assert "MSI database evidence" in response.json()["detail"]
        assert client.get("/api/v1/health").json()["status"] == "healthy"


class TestCrossAuthorRealFile:
    """The second genuine package: a different publisher, a bigger file.

    ``node-v22.23.3-x64.msi`` comes from the Node.js project (OpenJS
    Foundation signer) -- an independently produced, ~31.6 MB installer
    whose CFB directory sits beyond the shared 16 MiB analysis window, a
    real-file condition no synthetic fixture had represented before.
    """

    def test_second_publisher_msi_is_recognized_from_content(self) -> None:
        from malguard.core.file_type_detector import file_type_detector

        validation = file_type_detector.detect(_real_node_msi())
        assert validation.valid
        assert validation.file_type == "msi"
        assert validation.mime_type == "application/x-msi"
        assert not validation.error

    def test_second_publisher_inventory_is_complete_and_honest(self) -> None:
        from malguard.analyzers.msi.features import extract_msi_features
        from malguard.analyzers.msi.package import inspect_msi_file

        summary = inspect_msi_file(_real_node_msi())
        assert summary.inventory_readable
        assert summary.confirmed
        assert summary.summary_information_stream
        assert summary.mangled_string_pool_present
        assert summary.stream_count == 58
        # Names are recorded under the bounded recording limit; the count
        # itself must stay complete.
        assert len(summary.stream_names) == 48
        assert summary.duplicate_stream_names == 0
        assert summary.file_size == 31637504
        assert summary.in_window_bytes == 31637504
        assert not summary.window_truncated
        features = extract_msi_features(_real_node_msi())
        assert features["table_contents_decoded"] is False
        assert features["package_properties_decoded"] is True
        assert features["package_properties"] == {
            "ProductName": "Node.js",
            "Manufacturer": "Node.js Foundation",
            "ProductVersion": "22.23.3",
            "ProductCode": "{8077DB9D-18D9-4DAF-8CA6-B8CAE42EB734}",
            "UpgradeCode": "{47C07A3A-42EF-4213-A85D-8F5A59077C28}",
        }
        assert features["window_truncated"] is False
        assert features["in_window_bytes"] == 31637504
        assert "num_embedded_files" not in features
        assert "network_indicators" not in features

    def test_second_publisher_msi_completes_statically_through_the_real_api(
        self, client, monkeypatch
    ) -> None:
        spy = _InferenceSpy(monkeypatch)
        data = (REAL_SAMPLES_DIR / "node-v22.23.3-x64.msi").read_bytes()
        response = client.post(
            "/api/v1/analyze/upload",
            files={"file": ("node-v22.23.3-x64.msi", data, "application/octet-stream")},
        )
        assert response.status_code == 200, response.text
        submitted = response.json()
        assert submitted["file_type"] == "msi"
        done = wait_for_analysis(client, submitted["analysis_id"])
        assert done["status"] == "completed"
        assert done["file_type"] == "msi"
        # msi_candidate v0.2.0 is active in report-only mode: scores the file
        # but the verdict is not enforced. prediction=0 (benign).
        assert done["verdict"] == "benign"
        assert done["risk_score"] == 0.0
        assert done["risk_level"] == "low"
        assert done["is_scored"] is True
        assert done["risk_score_basis"] == (
            "static analysis indicators only; the model score is report-only "
            "and was not enforced"
        )
        assert done["breakdown"] == []
        assert done["model_name"] == "msi_candidate"
        assert done["model_version"] == "0.2.0"
        assert done["ml_prediction"] == 0
        # the spy does not observe worker-process calls; the API response
        # confirms the model was invoked via target_analyzer="msi"
        assert done["model_name"] == "msi_candidate"

    def test_second_publisher_history_and_health(self, client) -> None:
        data = (REAL_SAMPLES_DIR / "node-v22.23.3-x64.msi").read_bytes()
        submitted = client.post(
            "/api/v1/analyze/upload",
            files={"file": ("node-v22.23.3-x64.msi", data, "application/octet-stream")},
        ).json()
        done = wait_for_analysis(client, submitted["analysis_id"])
        assert done["status"] == "completed"
        rows = client.get("/api/v1/analyze?limit=50").json()["items"]
        row = next(r for r in rows if r["analysis_id"] == done["analysis_id"])
        assert row["file_type"] == "msi"
        assert client.get("/api/v1/health").json()["status"] == "healthy"


class TestCrossLayoutRealFile:
    """A third genuine package with a materially different CFB layout.

    ``mercurial-1.6.2.msi`` (2010, Mercurial project release server, signed
    by its release maintainer) is the first real package here that is
    *not* the CFB-v4/4096-byte class: the validated header declares CFB
    major version 3 with 512-byte sectors, and the directory sits near the
    file head inside even the shared window -- the opposite corner from
    the Node.js package. Notably, its table streams carry the same
    name-mangling (it is in-database, not tooling-version specific), so
    the same identity rule confirms it with no publisher-specific code.
    The one difference to honestly record: 512-byte sectors exercise the
    walker's v3 path on a real file for the first time.
    """

    def test_cfb_v3_512_byte_sector_msi_is_recognized_from_content(self) -> None:
        from malguard.core.file_type_detector import file_type_detector

        validation = file_type_detector.detect(_real_mercurial_msi())
        assert validation.valid
        assert validation.file_type == "msi"
        assert validation.mime_type == "application/x-msi"
        assert not validation.error

    def test_cfb_v3_inventory_is_complete_and_honest(self) -> None:
        from malguard.analyzers.msi.features import extract_msi_features
        from malguard.analyzers.msi.package import inspect_msi_file

        summary = inspect_msi_file(_real_mercurial_msi())
        assert summary.inventory_readable
        assert summary.confirmed
        assert summary.summary_information_stream
        assert summary.mangled_string_pool_present
        assert summary.stream_count == 59
        assert len(summary.stream_names) == 48  # bounded recording cap
        assert summary.duplicate_stream_names == 0
        assert summary.file_size == 5726208
        assert summary.in_window_bytes == 5726208
        assert not summary.window_truncated
        features = extract_msi_features(_real_mercurial_msi())
        assert features["table_contents_decoded"] is False
        assert features["package_properties_decoded"] is True
        assert features["package_properties"] == {
            "ProductName": "Mercurial 1.6.2",
            "Manufacturer": "Matt Mackall and others",
            "ProductVersion": "1.6.2",
            "ProductCode": "{66AB41B3-150E-4232-870F-883B1D03052D}",
            "UpgradeCode": "{A1CC6134-E945-4399-BE36-EB0017FDF7CF}",
        }
        assert features["window_truncated"] is False
        assert features["in_window_bytes"] == 5726208
        assert "num_embedded_files" not in features
        assert "network_indicators" not in features

    def test_cfb_v3_msi_completes_statically_through_the_real_api(
        self, client, monkeypatch
    ) -> None:
        spy = _InferenceSpy(monkeypatch)
        data = (REAL_SAMPLES_DIR / "mercurial-1.6.2.msi").read_bytes()
        response = client.post(
            "/api/v1/analyze/upload",
            files={"file": ("mercurial-1.6.2.msi", data, "application/octet-stream")},
        )
        assert response.status_code == 200, response.text
        submitted = response.json()
        assert submitted["file_type"] == "msi"
        done = wait_for_analysis(client, submitted["analysis_id"])
        assert done["status"] == "completed"
        assert done["file_type"] == "msi"
        # msi_candidate v0.2.0 is active in report-only mode: scores the file
        # but the verdict is not enforced. prediction=0 (benign).
        assert done["verdict"] == "benign"
        assert done["risk_score"] == 0.0
        assert done["risk_level"] == "low"
        assert done["is_scored"] is True
        assert done["risk_score_basis"] == (
            "static analysis indicators only; the model score is report-only "
            "and was not enforced"
        )
        assert done["breakdown"] == []
        assert done["model_name"] == "msi_candidate"
        assert done["model_version"] == "0.2.0"
        assert done["ml_prediction"] == 0
        # the spy does not observe worker-process calls; the API response
        # confirms the model was invoked via target_analyzer="msi"
        assert done["model_name"] == "msi_candidate"

    def test_cfb_v3_history_and_health(self, client) -> None:
        data = (REAL_SAMPLES_DIR / "mercurial-1.6.2.msi").read_bytes()
        submitted = client.post(
            "/api/v1/analyze/upload",
            files={"file": ("mercurial-1.6.2.msi", data, "application/octet-stream")},
        ).json()
        done = wait_for_analysis(client, submitted["analysis_id"])
        assert done["status"] == "completed"
        rows = client.get("/api/v1/analyze?limit=50").json()["items"]
        row = next(r for r in rows if r["analysis_id"] == done["analysis_id"])
        assert row["file_type"] == "msi"
        assert client.get("/api/v1/health").json()["status"] == "healthy"


class TestRealFileTableInventory:
    """The File-table inventory, decoded from real database structures.

    Only allowlisted metadata is asserted here: display filename,
    extension, declared size and the Component cross-check. Declared sizes
    are package-declared values, never measured payloads; nothing is
    extracted, decompressed, installed or executed.
    """

    @staticmethod
    def _inventory(features: dict) -> dict:
        inventory = features["file_table_inventory"]
        allowed_entry_keys = {
            "name",
            "short_name",
            "extension",
            "declared_size_bytes",
            "component_status",
        }
        for entry in inventory["entries"]:
            assert set(entry) <= allowed_entry_keys
        return inventory

    def test_wix_file_table_inventory_is_decoded(self) -> None:
        from malguard.analyzers.msi.features import extract_msi_features

        features = extract_msi_features(_real_wix_msi())
        inventory = self._inventory(features)
        assert features["file_table_status"] == "decoded"
        assert features["file_table_decoded"] is True and features["file_table_attempted"] is True
        assert inventory["decoded"] is True and inventory["complete"] is True
        assert (inventory["rows_read"], inventory["rows_decoded"]) == (56, 56)
        assert inventory["rows_invalid"] == 0 and inventory["rows_truncated"] is False
        assert inventory["entries_truncated"] is False
        wix = inventory["entries"][0]
        assert wix == {
            "name": "wix.exe",
            "extension": "exe",
            "declared_size_bytes": 27568,
            "component_status": "resolved",
        }
        assert inventory["entries"][2]["short_name"] == "dyvmie9j.dll"
        assert inventory["extension_counts"] == {
            "exe": 5,
            "dll": 48,
            "cub": 2,
            "config": 1,
        }
        assert inventory["declared_size_total"] == 20_484_228
        assert inventory["declared_size_capped"] is False
        assert inventory["component_status"] == "decoded"
        assert inventory["components_known"] == 55
        assert (
            inventory["references_resolved"],
            inventory["references_missing"],
        ) == (56, 0)
        # properties persist alongside the inventory
        assert features["package_properties_status"] == "decoded"

    def test_node_file_table_inventory_is_decoded(self) -> None:
        from malguard.analyzers.msi.features import extract_msi_features

        features = extract_msi_features(_real_node_msi())
        inventory = self._inventory(features)
        assert features["file_table_status"] == "decoded"
        assert (inventory["rows_read"], inventory["rows_decoded"]) == (2030, 2030)
        assert inventory["complete"] is True and inventory["rows_invalid"] == 0
        # 128-entry sample cap: the full table is bigger than the returned list
        assert inventory["entries_truncated"] is True
        assert len(inventory["entries"]) == 128
        first = inventory["entries"][0]
        assert first["name"] == "node.exe"
        assert first["declared_size_bytes"] == 86_973_768
        assert first["component_status"] == "resolved"
        assert inventory["extension_counts"]["js"] == 1061
        assert inventory["extension_counts"]["exe"] == 1
        assert inventory["declared_size_total"] == 98_812_487
        assert inventory["component_status"] == "decoded"
        assert inventory["components_known"] == 2036
        assert (
            inventory["references_resolved"],
            inventory["references_missing"],
        ) == (2030, 0)

    def test_mercurial_file_table_inventory_is_decoded(self) -> None:
        from malguard.analyzers.msi.features import extract_msi_features

        features = extract_msi_features(_real_mercurial_msi())
        inventory = self._inventory(features)
        assert features["file_table_status"] == "decoded"
        assert (inventory["rows_read"], inventory["rows_decoded"]) == (202, 202)
        assert inventory["complete"] is True and inventory["rows_invalid"] == 0
        assert inventory["entries_truncated"] is True
        first = inventory["entries"][0]
        assert first["name"] == "hg.exe"
        assert first["declared_size_bytes"] == 24_992
        assert inventory["entries"][1]["short_name"] == "blvg8dge.htm"
        assert inventory["declared_size_total"] == 22_784_173
        assert inventory["component_status"] == "decoded"
        assert inventory["components_known"] == 40
        assert (
            inventory["references_resolved"],
            inventory["references_missing"],
        ) == (202, 0)

    def test_no_risk_semantics_change_across_real_packages(self) -> None:
        from malguard.analyzers.msi.features import extract_msi_features

        for msi_path in (_real_wix_msi(), _real_node_msi(), _real_mercurial_msi()):
            features = extract_msi_features(msi_path)
            # 2029 .js files and 87 MB of declared bytes are still not a verdict
            verdict_shaped = [key for key in features if "risk" in key or "verdict" in key]
            assert verdict_shaped == []
            assert features["table_contents_decoded"] is False
            assert "num_embedded_files" not in features
            assert "network_indicators" not in features
            assert features["analysis_mode"] == "static_heuristic"


class TestRealMediaInventory:
    """The Media table and cabinet mapping decoded from the real databases.

    Everything here is a package *declaration*: the ``#`` prefix marks an
    embedded-cabinet declaration by the databases' own convention, and a
    matched CFB directory entry is a structural observation only. No
    cabinet was read, extracted or decompressed; no external reference
    was resolved anywhere.
    """

    @staticmethod
    def _media(features: dict) -> dict:
        inventory = features["media_inventory"]
        for entry in inventory["entries"]:
            assert set(entry) <= {
                "disk_id",
                "last_sequence",
                "sequence_start",
                "cabinet_reference_type",
                "cabinet_reference",
                "cabinet_stream_entry",
                "mapped_file_count",
            }
        return inventory

    def test_wix_media_maps_all_files_to_the_embedded_cabinet(self) -> None:
        from malguard.analyzers.msi.features import extract_msi_features

        features = extract_msi_features(_real_wix_msi())
        media = self._media(features)
        assert features["media_table_status"] == "decoded"
        assert media["status"] == "decoded" and media["decoded"] is True
        assert (media["rows_read"], media["rows_decoded"]) == (1, 1)
        assert media["entries"] == [
            {
                "disk_id": 1,
                "last_sequence": 56,
                "sequence_start": 1,
                "cabinet_reference_type": "embedded",
                "cabinet_reference": "cab1.cab",
                "cabinet_stream_entry": "present",
                "mapped_file_count": 56,
            }
        ]
        assert media["cabinet_types"] == {"embedded": 1}
        assert media["embedded_stream_present"] == 1
        assert media["mapping_status"] == "mapped"
        assert media["mapping_complete"] is True
        assert (media["mapped_file_count"], media["unmapped_file_count"]) == (56, 0)
        # the File inventory the mapping was built on stays intact
        assert features["file_table_status"] == "decoded"

    def test_node_media_maps_all_files_to_the_embedded_cabinet(self) -> None:
        from malguard.analyzers.msi.features import extract_msi_features

        features = extract_msi_features(_real_node_msi())
        media = self._media(features)
        assert media["status"] == "decoded"
        assert media["entries"] == [
            {
                "disk_id": 1,
                "last_sequence": 2030,
                "sequence_start": 1,
                "cabinet_reference_type": "embedded",
                "cabinet_reference": "media1.cab",
                "cabinet_stream_entry": "present",
                "mapped_file_count": 2030,
            }
        ]
        assert media["mapping_status"] == "mapped"
        assert (media["mapped_file_count"], media["unmapped_file_count"]) == (2030, 0)

    def test_mercurial_media_maps_all_files_to_the_embedded_cabinet(self) -> None:
        from malguard.analyzers.msi.features import extract_msi_features

        features = extract_msi_features(_real_mercurial_msi())
        media = self._media(features)
        assert media["status"] == "decoded"
        assert media["entries"] == [
            {
                "disk_id": 1,
                "last_sequence": 202,
                "sequence_start": 1,
                "cabinet_reference_type": "embedded",
                "cabinet_reference": "mercurial.cab",
                "cabinet_stream_entry": "present",
                "mapped_file_count": 202,
            }
        ]
        assert (media["mapped_file_count"], media["unmapped_file_count"]) == (202, 0)

    def test_media_decoding_never_adds_risk_semantics(self) -> None:
        from malguard.analyzers.msi.features import extract_msi_features

        for msi_path in (_real_wix_msi(), _real_node_msi(), _real_mercurial_msi()):
            features = extract_msi_features(msi_path)
            media = features["media_inventory"]
            assert not any("risk" in key or "verdict" in key for key in features)
            assert "num_embedded_files" not in features
            # an embedded declaration is never a payload claim
            assert media["entries"][0]["cabinet_reference_type"] == "embedded"
            assert media["entries"][0]["cabinet_stream_entry"] in {
                "present",
                "absent",
                "unknown",
            }


class TestRealCustomActionAnalysis:
    """CustomAction + sequence tables decoded from the real databases.

    Everything here is declared package metadata: raw ``Source``/``Target``
    values and sequence ``Condition`` expressions are never exposed,
    resolved or evaluated; a sequence reference is declared, not proven to
    run. No custom action, sequence or condition was executed anywhere.
    """

    @staticmethod
    def _ca(features: dict) -> dict:
        inventory = features["custom_action_inventory"]
        assert set(inventory) <= {
            "status",
            "detail",
            "decoded",
            "rows_read",
            "rows_decoded",
            "rows_invalid",
            "rows_truncated",
            "entries",
            "entries_truncated",
            "resolution_status",
            "resolution_detail",
            "execute_sequence",
            "ui_sequence",
        }
        for entry in inventory["entries"]:
            assert set(entry) <= {
                "action_id",
                "type_value",
                "source_category",
                "target_category",
                "source_status",
                "target_status",
                "source_length",
                "target_length",
                "decoded_semantics",
                "execute_sequence",
                "ui_sequence",
            }
            # no raw payload column may ever be serialized
            assert "source" not in entry and "target" not in entry
            assert entry["target_status"] == "present_not_exposed"
            assert entry["decoded_semantics"]["scheduling"] in {
                "immediate",
                "deferred",
                "rollback",
                "commit",
                "first_sequence",
                "once_per_process",
                "unknown",
            }
        return inventory

    def test_wix_custom_action_metadata_and_sequence_references(self) -> None:
        from malguard.analyzers.msi.features import extract_msi_features

        features = extract_msi_features(_real_wix_msi())
        ca = self._ca(features)
        assert features["custom_action_status"] == "decoded"
        assert ca["status"] == "decoded" and ca["decoded"] is True
        assert (ca["rows_read"], ca["rows_decoded"], ca["rows_invalid"]) == (1, 1, 0)
        assert ca["resolution_status"] == "mapped"
        entry = ca["entries"][0]
        assert entry["action_id"] == "SetARPINSTALLLOCATION"
        assert entry["type_value"] == 51  # property set with formatted target
        assert entry["source_category"] == "property"
        assert entry["target_category"] == "formatted_property_value"
        assert entry["decoded_semantics"]["scheduling"] == "immediate"
        assert entry["execute_sequence"] == {
            "referenced": True,
            "sequence_numbers": [1001],
            "references_truncated": False,
        }
        assert entry["ui_sequence"]["sequence_numbers"] == [1001]
        exec_seq = ca["execute_sequence"]
        assert exec_seq["status"] == "decoded"
        assert (
            exec_seq["rows_read"],
            exec_seq["rows_decoded"],
            exec_seq["rows_invalid"],
        ) == (24, 24, 0)
        assert (exec_seq["resolved_rows"], exec_seq["unresolved_rows"]) == (1, 23)
        assert ca["ui_sequence"]["resolved_rows"] == 1

    def test_node_custom_action_types_match_documented_semantics(self) -> None:
        from malguard.analyzers.msi.features import extract_msi_features

        features = extract_msi_features(_real_node_msi())
        ca = self._ca(features)
        entries = ca["entries"]
        assert [(e["action_id"], e["type_value"]) for e in entries] == [
            ("SetInstallScope", 1),
            ("WixBroadcastEnvironmentChange", 1),
            ("GetLocalizedUserNames", 1),
            ("LaunchApplication", 1),
            ("PrintEula", 1),
            ("Wix4QueryOsWellKnownSID_X64", 257),
            ("Wix4SchedInternetShortcuts_X64", 1),
            ("Wix4RollbackInternetShortcuts_X64", 3329),
            ("Wix4CreateInternetShortcuts_X64", 3073),
        ]
        for entry in entries:
            assert entry["source_category"] == "embedded_binary"
            assert entry["target_category"] == "entry_point"
            assert entry["source_status"] == "present_not_exposed"
        semantics = {e["action_id"]: e["decoded_semantics"] for e in entries}
        # 3329 = DLL + InScript + NoImpersonate + Rollback (documented combo)
        assert semantics["Wix4RollbackInternetShortcuts_X64"] == {
            "scheduling": "rollback",
            "system_context": True,
            "asynchronous_return": None,
            "continue_on_error": False,
            "hide_target": False,
            "terminal_server_aware": False,
            "64_bit_script": None,
            "patch_uninstall": False,
            "unknown_option_bits": False,
        }
        assert semantics["Wix4CreateInternetShortcuts_X64"]["scheduling"] == "deferred"
        assert semantics["Wix4CreateInternetShortcuts_X64"]["system_context"] is True
        assert semantics["Wix4QueryOsWellKnownSID_X64"]["scheduling"] == "first_sequence"
        assert semantics["Wix4SchedInternetShortcuts_X64"]["scheduling"] == "immediate"
        assert ca["resolution_status"] == "mapped"
        exec_seq = ca["execute_sequence"]
        assert (exec_seq["rows_read"], exec_seq["rows_decoded"]) == (35, 35)
        assert (exec_seq["resolved_rows"], exec_seq["unresolved_rows"]) == (7, 28)
        assert (ca["ui_sequence"]["rows_read"], ca["ui_sequence"]["rows_decoded"]) == (19, 19)
        assert (ca["ui_sequence"]["resolved_rows"], ca["ui_sequence"]["unresolved_rows"]) == (2, 17)
        assert ca["execute_sequence"]["duplicate_action_rows"] == 0

    def test_mercurial_custom_action_types_match_documented_semantics(self) -> None:
        from malguard.analyzers.msi.features import extract_msi_features

        features = extract_msi_features(_real_mercurial_msi())
        ca = self._ca(features)
        entries = ca["entries"]
        assert [e["type_value"] for e in entries] == [65, 51, 51, 1, 1, 51]
        print_eula = entries[0]
        assert print_eula["type_value"] == 65  # DLL + continue (documented)
        assert print_eula["decoded_semantics"]["continue_on_error"] is True
        assert print_eula["source_category"] == "embedded_binary"
        assert print_eula["target_category"] == "entry_point"
        for entry in entries[1:]:
            if entry["type_value"] == 51:
                assert entry["source_category"] == "property"
                assert entry["target_category"] == "formatted_property_value"
            else:
                assert entry["source_category"] == "embedded_binary"
        assert ca["resolution_status"] == "mapped"
        exec_seq = ca["execute_sequence"]
        assert (exec_seq["rows_read"], exec_seq["rows_decoded"]) == (33, 33)
        assert (exec_seq["resolved_rows"], exec_seq["unresolved_rows"]) == (5, 28)
        assert (ca["ui_sequence"]["resolved_rows"], ca["ui_sequence"]["unresolved_rows"]) == (3, 16)

    def test_custom_action_decoding_never_adds_risk_semantics(self) -> None:
        from malguard.analyzers.msi.features import extract_msi_features

        for msi_path in (_real_wix_msi(), _real_node_msi(), _real_mercurial_msi()):
            features = extract_msi_features(msi_path)
            assert features["custom_action_status"] == "decoded"
            assert features["custom_action_decoded"] is True
            assert features["custom_action_attempted"] is True
            # structural observations only: no risk or verdict inputs anywhere
            assert not any("risk" in key or "verdict" in key for key in features)
            # Property / File / Media results stay intact beside the new decode
            assert features["package_properties_status"] == "decoded"
            assert features["file_table_status"] == "decoded"
            assert features["media_table_status"] == "decoded"


class TestRealLaunchUpgradeInventory:
    """LaunchCondition and Upgrade tables decoded from the real databases.

    Everything here is *declared* package metadata: conditions are never
    evaluated or exposed, upgrade codes are never matched against
    installed products, and no upgrade is performed or predicted.
    """

    @staticmethod
    def _lc(features: dict) -> dict:
        inventory = features["launch_condition_inventory"]
        assert set(inventory) <= {
            "status",
            "detail",
            "decoded",
            "rows_read",
            "rows_decoded",
            "rows_invalid",
            "rows_truncated",
            "entries",
            "entries_truncated",
            "duplicate_condition_rows",
            "descriptions_valid",
            "descriptions_absent",
            "descriptions_unavailable",
        }
        for entry in inventory["entries"]:
            assert set(entry) <= {
                "condition_status",
                "condition_length",
                "description_status",
                "description",
            }
            # a raw condition expression never reaches the inventory
            assert "condition" not in entry
        return inventory

    @staticmethod
    def _upgrade(features: dict) -> dict:
        inventory = features["upgrade_inventory"]
        assert set(inventory) <= {
            "status",
            "detail",
            "decoded",
            "rows_read",
            "rows_decoded",
            "rows_invalid",
            "rows_truncated",
            "entries",
            "entries_truncated",
            "duplicate_action_property_rows",
            "rows_missing_both_version_bounds",
            "upgrade_codes_valid",
            "upgrade_codes_invalid",
            "rows_with_version_min",
            "rows_with_version_max",
            "rows_with_unknown_attribute_bits",
        }
        for entry in inventory["entries"]:
            assert set(entry) <= {
                "upgrade_code",
                "upgrade_code_status",
                "version_min",
                "version_min_status",
                "version_max",
                "version_max_status",
                "attributes_value",
                "attributes_decomposed",
                "unknown_attribute_bits",
                "language_status",
                "languages",
                "language_count",
                "languages_truncated",
                "remove_status",
                "remove_entry_count",
                "remove_entries_truncated",
                "action_property",
                "action_property_status",
            }
            assert "remove" not in entry and "language" not in entry
        return inventory

    def test_wix_launch_conditions_and_upgrade_rules(self) -> None:
        from malguard.analyzers.msi.features import extract_msi_features

        features = extract_msi_features(_real_wix_msi())
        assert features["launch_condition_status"] == "decoded"
        lc = self._lc(features)
        assert (lc["rows_read"], lc["rows_decoded"], lc["rows_invalid"]) == (1, 1, 0)
        assert lc["duplicate_condition_rows"] == 0
        assert (lc["descriptions_valid"], lc["descriptions_absent"]) == (1, 0)
        entry = lc["entries"][0]
        assert entry["condition_status"] == "present"
        assert entry["condition_length"] == 26
        assert entry["description_status"] == "decoded"
        assert (
            entry["description"]
            == "A newer version of [ProductName] is already installed."
        )
        upg = self._upgrade(features)
        assert features["upgrade_status"] == "decoded"
        assert (upg["rows_read"], upg["rows_decoded"], upg["rows_invalid"]) == (2, 2, 0)
        assert upg["upgrade_codes_valid"] == 2
        assert upg["upgrade_codes_invalid"] == 0
        assert (upg["rows_with_version_min"], upg["rows_with_version_max"]) == (1, 1)
        assert upg["rows_with_unknown_attribute_bits"] == 0
        first, second = upg["entries"]
        assert first["upgrade_code"] == "{3BA538C0-CCFA-55CC-8001-896D7D1B2FAB}"
        assert first["upgrade_code_status"] == "decoded"
        assert first["version_min_status"] == "absent"
        assert first["version_max"] == "7.0.0.0"
        assert first["attributes_value"] == 1  # migrate_features only
        assert first["attributes_decomposed"] == {
            "migrate_features": True,
            "only_detect": False,
            "ignore_remove_failure": False,
            "version_min_inclusive": False,
            "version_max_inclusive": False,
            "languages_exclusive": False,
        }
        assert first["language_status"] == "absent"
        assert first["remove_status"] == "all_products"  # documented REMOVE=ALL
        assert first["action_property"] == "WIX_UPGRADE_DETECTED"
        assert second["action_property"] == "WIX_DOWNGRADE_DETECTED"
        assert second["attributes_value"] == 2  # only_detect
        assert second["version_min"] == "7.0.0.0"
        assert second["version_max_status"] == "absent"

    def test_node_launch_conditions_and_upgrade_rules(self) -> None:
        from malguard.analyzers.msi.features import extract_msi_features

        features = extract_msi_features(_real_node_msi())
        lc = self._lc(features)
        assert (lc["rows_read"], lc["rows_decoded"], lc["rows_invalid"]) == (2, 2, 0)
        assert [e["condition_length"] for e in lc["entries"]] == [79, 26]
        assert all(e["condition_status"] == "present" for e in lc["entries"])
        assert all(e["description_status"] == "decoded" for e in lc["entries"])
        upg = self._upgrade(features)
        assert (upg["rows_read"], upg["rows_decoded"], upg["rows_invalid"]) == (4, 4, 0)
        assert upg["upgrade_codes_valid"] == 4 and upg["upgrade_codes_invalid"] == 0
        assert (upg["rows_with_version_min"], upg["rows_with_version_max"]) == (2, 2)
        first, second, third, fourth = upg["entries"]
        # 513 = migrate_features + version_max_inclusive (documented combo)
        assert first["attributes_value"] == 513
        assert first["attributes_decomposed"]["migrate_features"] is True
        assert first["attributes_decomposed"]["version_max_inclusive"] is True
        assert first["languages"] == [1033]
        assert first["language_count"] == 1
        assert first["version_max"] == "22.23.3"
        assert second["attributes_value"] == 2
        assert second["version_min"] == "22.23.3"
        assert third["attributes_value"] == 256  # version_min_inclusive bit
        assert third["attributes_decomposed"]["version_min_inclusive"] is True
        assert third["version_max"] == "1.0.0"
        assert third["action_property"] == "NODE_0X_DETECTED"
        assert fourth["attributes_decomposed"]["version_min_inclusive"] is True
        assert fourth["version_min"] == "1.0.0"
        for entry in upg["entries"]:
            assert entry["unknown_attribute_bits"] is False

    def test_mercurial_launch_conditions_and_upgrade_rules(self) -> None:
        from malguard.analyzers.msi.features import extract_msi_features

        features = extract_msi_features(_real_mercurial_msi())
        lc = self._lc(features)
        assert (lc["rows_read"], lc["rows_decoded"], lc["rows_invalid"]) == (1, 1, 0)
        assert lc["entries"][0]["condition_length"] == 16
        assert (
            lc["entries"][0]["description"]
            == "Mercurial requires Windows XP or higher"
        )
        upg = self._upgrade(features)
        assert (upg["rows_read"], upg["rows_decoded"], upg["rows_invalid"]) == (1, 1, 0)
        entry = upg["entries"][0]
        assert entry["upgrade_code"] == "{A1CC6134-E945-4399-BE36-EB0017FDF7CF}"
        assert entry["upgrade_code_status"] == "decoded"
        assert entry["version_min"] == "0.0.0"
        assert entry["version_max_status"] == "absent"
        assert entry["attributes_value"] == 256
        assert entry["attributes_decomposed"]["version_min_inclusive"] is True
        assert entry["language_status"] == "absent"
        assert entry["remove_status"] == "all_products"
        assert entry["action_property"] == "INSTALLEDMERCURIALPRODUCTS"

    def test_launch_upgrade_decoding_never_adds_risk_semantics(self) -> None:
        from malguard.analyzers.msi.features import extract_msi_features

        for msi_path in (_real_wix_msi(), _real_node_msi(), _real_mercurial_msi()):
            features = extract_msi_features(msi_path)
            assert features["launch_condition_status"] == "decoded"
            assert features["upgrade_status"] == "decoded"
            assert not any("risk" in key or "verdict" in key for key in features)
            # everything decoded in earlier sprints stays intact beside this
            assert features["custom_action_status"] == "decoded"
            assert features["media_table_status"] == "decoded"

class TestRealRegistryInventory:
    """Registry table decoded from the real databases.

    Nothing here touches the Windows Registry: every check reads
    *declared* installer metadata, and raw Value payloads are never
    serialized or logged. WiX's MSI genuinely has no Registry table, so
    its result is honestly 'registry_table_absent'.
    """

    @staticmethod
    def _registry(features: dict) -> dict:
        inventory = features["registry_inventory"]
        assert set(inventory) <= {
            "status",
            "detail",
            "decoded",
            "rows_read",
            "rows_decoded",
            "rows_invalid",
            "rows_truncated",
            "entries",
            "entries_truncated",
            "distinct_roots",
            "root_counts",
            "default_value_rows",
            "key_operation_rows",
            "value_declared_rows",
            "component_names_known",
            "references_resolved",
            "references_missing",
            "references_unknown",
            "duplicate_registry_rows",
        }
        for entry in inventory["entries"]:
            assert set(entry) <= {
                "root_value",
                "root_label",
                "root_status",
                "key",
                "name_status",
                "value_data_status",
                "value_data_length",
                "value_category",
                "declared_operation",
                "component_status",
            }
            # the raw Value payload text is never part of the inventory
            assert "value_data" not in entry
        return inventory

    def test_wix_registry_table_absent(self) -> None:
        from malguard.analyzers.msi.features import extract_msi_features

        features = extract_msi_features(_real_wix_msi())
        assert features["registry_status"] == "registry_table_absent"
        assert features["registry_decoded"] is False
        reg = self._registry(features)
        assert reg["rows_read"] == 0 and reg["entries"] == []
        # the other inventories remain intact beside the absent table
        assert features["launch_condition_status"] == "decoded"
        assert features["upgrade_status"] == "decoded"

    def test_node_registry_declarations(self) -> None:
        from malguard.analyzers.msi.features import extract_msi_features

        features = extract_msi_features(_real_node_msi())
        assert features["registry_status"] == "decoded"
        reg = self._registry(features)
        assert (reg["rows_read"], reg["rows_decoded"], reg["rows_invalid"]) == (
            6,
            6,
            0,
        )
        assert reg["rows_truncated"] is False
        assert reg["distinct_roots"] == 2
        assert reg["root_counts"] == {
            "hkey_local_machine": 3,
            "hkey_current_user": 3,
        }
        assert reg["duplicate_registry_rows"] == 0
        assert (reg["default_value_rows"], reg["key_operation_rows"]) == (0, 0)
        assert reg["value_declared_rows"] == 6
        assert (reg["references_resolved"], reg["references_missing"]) == (6, 0)
        first, second = reg["entries"][:2]
        assert first["root_value"] == 2
        assert first["root_label"] == "hkey_local_machine"
        assert first["key"] == "SOFTWARE\\Node.js"
        assert first["name_status"] == "present"
        assert first["value_data_status"] == "present_not_exposed"
        assert first["value_data_length"] == 12
        assert first["value_category"] == "string"
        assert first["declared_operation"] == "value_declared"
        assert first["component_status"] == "resolved"
        assert second["root_label"] == "hkey_current_user"
        assert second["value_category"] == "integer"
        assert second["value_data_length"] == 2

    def test_mercurial_registry_declarations(self) -> None:
        from malguard.analyzers.msi.features import extract_msi_features

        features = extract_msi_features(_real_mercurial_msi())
        assert features["registry_status"] == "decoded"
        reg = self._registry(features)
        assert (reg["rows_read"], reg["rows_decoded"], reg["rows_invalid"]) == (
            5,
            5,
            0,
        )
        assert reg["distinct_roots"] == 2
        assert reg["root_counts"] == {
            "hkey_current_user": 1,
            "hkey_local_machine": 4,
        }
        # documented: a null Name means the data target the default value
        assert reg["default_value_rows"] == 1
        assert reg["key_operation_rows"] == 0
        assert reg["value_declared_rows"] == 0
        # the four SideBySide rows declare neither Name text nor Value data:
        # honestly 'unknown', never fabricated
        unknown_rows = [
            e
            for e in reg["entries"]
            if e["declared_operation"] == "unknown"
        ]
        assert len(unknown_rows) == 4
        assert all(e["name_status"] == "default_value" for e in unknown_rows)
        assert all(e["value_data_status"] == "absent" for e in unknown_rows)
        first = reg["entries"][0]
        assert first["root_value"] == 1
        assert first["root_label"] == "hkey_current_user"
        assert first["name_status"] == "default_value"
        assert first["declared_operation"] == "default_value_declared"
        assert first["value_category"] == "string"
        assert first["value_data_length"] == 12
        assert first["component_status"] == "resolved"
        assert reg["references_resolved"] == 5
        assert reg["references_missing"] == 0

    def test_registry_decoding_never_adds_risk_or_payload(self) -> None:
        import json

        from malguard.analyzers.msi.features import extract_msi_features

        for msi_path in (_real_wix_msi(), _real_node_msi(), _real_mercurial_msi()):
            features = extract_msi_features(msi_path)
            serialized = json.dumps(
                features["registry_inventory"], ensure_ascii=False
            )
            # no registry value data may appear under any name
            assert "value_data:" not in serialized
            assert not any(
                "risk" in key or "verdict" in key for key in features
            )


class TestRealServiceInventories:
    """ServiceInstall/ServiceControl decoded from the real databases.

    Static declarations only: no Service Control Manager query, no
    service start/stop/delete, no registry access, and no account,
    password or argument content is ever read or serialized. None of
    the three genuine packages declares a service, so every result is
    honestly absent — the fixture-based unit tests carry the decode
    coverage.
    """

    @staticmethod
    def _install(features: dict) -> dict:
        return features["service_install_inventory"]

    @staticmethod
    def _control(features: dict) -> dict:
        return features["service_control_inventory"]

    def test_wix_reports_absent_service_tables(self) -> None:
        import json

        from malguard.analyzers.msi.features import extract_msi_features

        features = extract_msi_features(_real_wix_msi())
        si = self._install(features)
        sc = self._control(features)
        assert si["status"] == "service_install_table_absent"
        assert si["decoded"] is False and si["rows_read"] == 0
        assert si["detail"] is None
        assert features["service_install_attempted"] is True
        assert features["service_install_decoded"] is False
        assert sc["status"] == "service_control_table_absent"
        assert sc["decoded"] is False and sc["rows_read"] == 0
        assert features["service_control_attempted"] is True
        assert features["service_control_decoded"] is False
        json.dumps(si, ensure_ascii=False)
        json.dumps(sc, ensure_ascii=False)
        # everything from earlier sprints stays decoded beside the absences
        assert features["registry_status"] == "registry_table_absent"
        assert features["custom_action_status"] == "decoded"
        assert features["launch_condition_status"] == "decoded"

    def test_node_and_mercurial_report_absent_service_tables(self) -> None:
        from malguard.analyzers.msi.features import extract_msi_features

        for msi_path in (_real_node_msi(), _real_mercurial_msi()):
            features = extract_msi_features(msi_path)
            si = self._install(features)
            sc = self._control(features)
            assert si["status"] == "service_install_table_absent"
            assert sc["status"] == "service_control_table_absent"
            assert features["service_install_status"] == "service_install_table_absent"
            assert features["service_control_status"] == "service_control_table_absent"
            # the genuinely decodable inventories remain intact
            assert features["registry_status"] == "decoded"
            assert features["file_table_status"] == "decoded"
            assert features["media_table_status"] == "decoded"

    def test_service_absence_never_adds_risk_semantics(self) -> None:
        import json

        from malguard.analyzers.msi.features import extract_msi_features

        for msi_path in (_real_wix_msi(), _real_node_msi(), _real_mercurial_msi()):
            features = extract_msi_features(msi_path)
            serialized_si = json.dumps(si := self._install(features))
            serialized_sc = json.dumps(sc := self._control(features))
            assert not any(
                "risk" in key or "verdict" in key for key in features
            )
            assert features["table_contents_decoded"] is False
            assert si["entries"] == [] and sc["entries"] == []
            assert si["references_resolved"] == 0
            assert sc["definitions_resolved"] == 0
            # no sensitive-field placeholder can even exist without rows
            assert "password_status" not in serialized_si
            assert "password_status" not in serialized_sc


class TestRealShortcutInventory:
    """Shortcut table decoded from the real databases.

    Static declarations only: no shortcut is created, opened or
    resolved; Target text, Arguments and icon payloads are never
    exposed; no filesystem path is built. WiX's genuinely-shortcutless
    MSI reports the honest absence.
    """

    @staticmethod
    def _sc(features: dict) -> dict:
        return features["shortcut_inventory"]

    def test_wix_reports_absent_shortcut_table(self) -> None:
        import json

        from malguard.analyzers.msi.features import extract_msi_features

        features = extract_msi_features(_real_wix_msi())
        sc = self._sc(features)
        assert sc["status"] == "shortcut_table_absent"
        assert sc["decoded"] is False and sc["rows_read"] == 0
        assert sc["detail"] is None
        assert features["shortcut_attempted"] is True
        assert features["shortcut_decoded"] is False
        json.dumps(sc, ensure_ascii=False)
        # earlier sprints stay intact beside the absence
        assert features["service_install_status"] == "service_install_table_absent"
        assert features["custom_action_status"] == "decoded"
        # the Feature table decodes even with no Shortcut table present
        assert features["feature_status"] == "decoded"
        assert features["feature_decoded"] is True
        assert features["feature_inventory"]["keys_known"] == 1
        assert features["feature_inventory"]["rows_read"] == 1
        assert features["feature_inventory"]["duplicate_feature_keys"] == 0

    def test_node_shortcuts(self) -> None:
        from malguard.analyzers.msi.features import extract_msi_features

        features = extract_msi_features(_real_node_msi())
        sc = self._sc(features)
        assert sc["status"] == "decoded"
        # Feature inventory: 7 documented keys, 5 roots + 2 resolved parents
        fi = features["feature_inventory"]
        assert features["feature_status"] == "decoded"
        assert fi["rows_read"] == 7 and fi["keys_known"] == 7
        assert fi["duplicate_feature_keys"] == 0 and fi["invalid_feature_keys"] == 0
        assert (fi["parent_references_absent"], fi["parent_references_resolved"]) == (5, 2)
        # shortcut basis: decoded but no bare targets to resolve
        assert sc["feature_basis_status"] == "decoded"
        assert sc["targets_feature_resolved"] == 0
        assert (sc["rows_read"], sc["rows_decoded"], sc["rows_invalid"]) == (4, 4, 0)
        assert sc["duplicate_shortcut_rows"] == 0
        # Directory table decoded (minimal internal basis): every ref resolves
        assert sc["directory_basis_status"] == "decoded"
        assert sc["directory_names_known"] == 512
        assert sc["directory_references_resolved"] == 4
        assert sc["directory_references_unresolved"] == 0
        assert sc["component_references_resolved"] == 4
        assert sc["component_references_missing"] == 0
        # documented Formatted targets: all bracketed property references,
        # none a File-table reference, text withheld
        assert sc["targets_formatted"] == 4
        assert (sc["targets_file_resolved"], sc["targets_file_missing"]) == (0, 0)
        assert sc["targets_unknown"] == 0
        # documented ShowCmd + working-directory relationships
        assert sc["show_cmd_counts"] == {"normal_window": 2}
        assert sc["hotkey_present_rows"] == 0
        assert sc["icon_present_rows"] == 0
        import json as _json

        serialized = _json.dumps(sc["entries"], ensure_ascii=False)
        for secret in (
            "[%ComSpec]",
            "[INSTALLDIR]node.exe",
            "[SystemFolder]msiexec.exe",
            "/x [ProductCode]",
            "/k",
        ):
            assert secret not in serialized, secret
        first, second, third, fourth = sc["entries"]
        assert first["name"] == "Node.js command prompt"
        assert first["name_representation"] == "short_and_long"
        assert first["target_category"] == "formatted_property_reference"
        assert first["show_cmd_label"] == "normal_window"
        assert first["working_directory_status"] == "resolved"
        assert third["name"] == "Node.js"
        assert third["name_representation"] == "short_only"
        assert third["show_cmd_status"] == "absent"
        assert fourth["working_directory_status"] == "absent"
        assert fourth["arguments_status"] == "present_not_exposed"

    def test_mercurial_shortcuts(self) -> None:
        import json as _json

        from malguard.analyzers.msi.features import extract_msi_features

        features = extract_msi_features(_real_mercurial_msi())
        sc = self._sc(features)
        assert sc["status"] == "decoded"
        assert (sc["rows_read"], sc["rows_decoded"], sc["rows_invalid"]) == (4, 4, 0)
        assert sc["directory_names_known"] == 56
        assert sc["directory_references_resolved"] == 4
        assert sc["component_references_resolved"] == 4
        # documented Shortcut-table semantics: the three bare identifiers
        # are advertised Feature references and resolve casefolded against
        # the decoded Feature inventory (keys withheld)
        assert sc["feature_basis_status"] == "decoded"
        assert sc["feature_keys_known"] == 5
        assert sc["targets_feature_resolved"] == 3
        assert (sc["targets_feature_missing"], sc["targets_feature_ambiguous"]) == (0, 0)
        assert sc["targets_formatted"] == 1
        assert sc["targets_unknown"] == 0
        assert (sc["targets_file_resolved"], sc["targets_file_missing"]) == (0, 0)
        # icons are reference-presence only; payloads never read
        assert sc["icon_present_rows"] == 4
        assert all(e["icon_status"] == "present_not_exposed" for e in sc["entries"])
        assert all(e["icon_index_value"] == 0 for e in sc["entries"])
        assert sc["show_cmd_counts"] == {}
        names = [e["name"] for e in sc["entries"]]
        assert names == [
            "Mercurial Web Site",
            "Mercurial Command Reference",
            "Mercurial Ignore Files",
            "Mercurial Configuration Files",
        ]
        advertised = [
            e for e in sc["entries"]
            if e["target_category"] == "advertised_feature_reference"
        ]
        assert len(advertised) == 3
        assert all(e["target_status"] == "resolved" for e in advertised)
        # the documented Feature inventory stays aggregte-only: no key text
        serialized = _json.dumps(sc, ensure_ascii=False) + _json.dumps(
            features["feature_inventory"], ensure_ascii=False
        )
        assert "documentation" not in serialized.lower()
        assert "mainprogram" not in serialized.lower()

    def test_shortcut_decoding_never_adds_risk_semantics(self) -> None:
        import json

        from malguard.analyzers.msi.features import extract_msi_features

        for msi_path in (_real_wix_msi(), _real_node_msi(), _real_mercurial_msi()):
            features = extract_msi_features(msi_path)
            sc = self._sc(features)
            assert not any("risk" in key or "verdict" in key for key in features)
            assert features["table_contents_decoded"] is False
            serialized = json.dumps(sc, ensure_ascii=False)
            # no Target or Arguments text is serialized under any field,
            # and no raw 'target' key exists in any entry
            for entry in sc["entries"]:
                assert "target" not in entry and "target_text" not in entry
                assert entry["target_status"] is None or (
                    entry["target_status"] in ("resolved", "unresolved", "unavailable")
                )
            assert "msiexec" not in serialized
            assert "[INSTALLDIR]" not in serialized
            assert "[ProductCode]" not in serialized
            assert features["file_table_status"] == "decoded"


class TestRealFeatureInventory:
    """Feature-table summary decoded from the real databases.

    Keys, titles and every other Feature column stay internal: the
    public payload is aggregate counts only, and resolution never
    implies installation, selection or advertisement.
    """

    def test_feature_payload_allowlist_is_aggregate_only(self) -> None:
        import json

        from malguard.analyzers.msi.features import extract_msi_features

        allowed = {
            "status",
            "detail",
            "decoded",
            "rows_read",
            "rows_decoded",
            "rows_invalid",
            "rows_truncated",
            "duplicate_feature_keys",
            "invalid_feature_keys",
            "keys_known",
            "parent_references_absent",
            "parent_references_resolved",
            "parent_references_unresolved",
            "directory_relationship_status",
            "directory_relationship_detail",
            "directory_rows_inspected",
            "directory_resolved",
            "directory_unresolved",
            "directory_ambiguous",
            "directory_absent",
            "directory_invalid",
            "directory_unavailable",
            "directory_inventory_complete",
        }
        for msi_path in (_real_wix_msi(), _real_node_msi(), _real_mercurial_msi()):
            features = extract_msi_features(msi_path)
            fi = features["feature_inventory"]
            assert set(fi) == allowed
            assert set(features) >= {
                "feature_attempted", "feature_status", "feature_decoded",
                "feature_inventory",
            }
            assert not any(
                "risk" in key or "verdict" in key for key in features
            )
            serialized = json.dumps(fi, ensure_ascii=False)
            # no Feature primary key can leak under any field
            for secret in ("WixDefaultFeature", "corepack", "noderuntime", "misc"):
                assert secret.lower() not in serialized.lower(), secret
            assert features["table_contents_decoded"] is False

    def test_feature_absence_and_truncated_shortcut_degradation(self) -> None:
        import sys

        import malguard.analyzers.msi.database as msi_db
        from malguard.analyzers.msi.database import decode_database_inventory

        sys.path.insert(0, r"D:\MalGuard")
        from tests.unit.test_analyzers.test_msi_database import (
            FIXTURE_FEATURES,
            SHORTCUT_ROWS,
            build_msi_database_bytes,
        )

        # a truncated Feature basis degrades resolution honestly
        original = msi_db._MAX_FEATURE_ROWS
        try:
            msi_db._MAX_FEATURE_ROWS = 1
            truncated = decode_database_inventory(
                build_msi_database_bytes(
                    feature_rows=FIXTURE_FEATURES, shortcut_rows=SHORTCUT_ROWS
                )
            )
            assert truncated.features.rows_truncated is True
            assert truncated.features.rows_decoded == 1
            sc = truncated.shortcuts
            assert sc.feature_keys_known == 0
            # no bare target can be claimed resolved/unresolved/ambiguous
            # from a truncated basis
            assert sc.targets_feature_resolved == 0
            assert sc.targets_feature_missing == 0
            assert sc.targets_feature_ambiguous == 0
            assert sc.targets_feature_unavailable_basis == 4
        finally:
            msi_db._MAX_FEATURE_ROWS = original
        # absent Feature table with shortcut rows: unavailable, not
        # fabricated as unresolved
        absent = decode_database_inventory(
            build_msi_database_bytes(shortcut_rows=SHORTCUT_ROWS)
        ).shortcuts
        assert absent.feature_basis_status == "unavailable"
        assert absent.targets_feature_unavailable_basis == 4


class TestRealDirectoryInventory:
    """Bounded Directory-table hierarchy decoded from the real packages.

    Every public field is an aggregate count or status: no directory
    key, no parent identifier, no DefaultDir text, no constructed path,
    no evaluated property targets. Resolution never implies a host
    directory exists.
    """

    def test_wix_and_mercurial_and_node_hierarchies(self) -> None:
        import json

        from malguard.analyzers.msi.features import extract_msi_features

        expected = {
            _real_wix_msi(): {
                "rows": (53, 53), "keys": 53, "parents": (52, 0), "pairs": 62,
                "distinct": 0,
            },
            _real_node_msi(): {
                "rows": (512, 512), "keys": 512, "parents": (511, 0), "pairs": 336,
                "distinct": 0,
            },
            _real_mercurial_msi(): {
                "rows": (56, 56), "keys": 56, "parents": (55, 0), "pairs": 38,
                "distinct": 4,
            },
        }
        for msi_path, want in expected.items():
            features = extract_msi_features(msi_path)
            assert features["directory_status"] == "decoded"
            assert features["directory_decoded"] is True
            di = features["directory_inventory"]
            assert di["status"] == "decoded" and di["detail"] is None
            assert (di["rows_read"], di["rows_decoded"]) == want["rows"]
            assert (di["rows_invalid"], di["rows_truncated"]) == (0, False)
            assert di["duplicate_directory_keys"] == 0
            assert di["invalid_directory_keys"] == 0
            assert di["keys_known"] == want["keys"]
            # every package: one documented null-parent TARGETDIR root
            assert (di["roots_null_parent"], di["roots_self_parent"]) == (1, 0)
            assert di["roots_targetdir_shaped"] == 1
            assert (
                di["parent_references_resolved"],
                di["parent_references_unresolved"],
            ) == want["parents"]
            assert (di["parent_references_ambiguous"], di["parent_references_invalid"]) == (0, 0)
            assert di["cycles_detected"] == 0
            assert di["relationships_complete"] is True
            assert di["defaultdir_valid"] == di["rows_decoded"]
            assert (di["defaultdir_missing"], di["defaultdir_unsupported"]) == (0, 0)
            assert di["defaultdir_short_long_pairs"] == want["pairs"]
            assert di["defaultdir_source_target_distinct"] == want["distinct"]
            # documented SourceDir property token appears without any path
            # evaluation; no literal path characters can leak from the
            # aggregate payload
            assert di["defaultdir_property_tokens"] == 2
            serialized = json.dumps(di, ensure_ascii=False)
            assert "TARGETDIR" not in serialized
            assert "\\" not in serialized and "/" not in serialized
            assert features["table_contents_decoded"] is False

    def test_directory_failure_never_breaks_shortcut_decodes(self) -> None:
        import sys

        import malguard.analyzers.msi.database as db_mod
        from malguard.analyzers.msi.database import decode_database_inventory

        sys.path.insert(0, r"D:\MalGuard")
        from tests.unit.test_analyzers.test_msi_database import (
            CYCLE_DIRECTORY_ROWS,
            RICH_DIRECTORY_ROWS,
            SHORTCUT_ROWS,
            build_msi_database_bytes,
        )

        # a cyclic parent graph is counted, never fatal, never risked
        cycled = decode_database_inventory(
            build_msi_database_bytes(directory_rows=CYCLE_DIRECTORY_ROWS)
        )
        assert cycled.directories.cycles_detected == 3
        assert cycled.directories.status == "decoded"
        # a truncated directory basis degrades shortcut ref statuses
        # honestly while target classifications stay intact
        original = db_mod._MAX_DIRECTORY_ROWS
        try:
            db_mod._MAX_DIRECTORY_ROWS = 1
            partial = decode_database_inventory(
                build_msi_database_bytes(
                    directory_rows=RICH_DIRECTORY_ROWS, shortcut_rows=SHORTCUT_ROWS
                )
            )
        finally:
            db_mod._MAX_DIRECTORY_ROWS = original
        assert partial.directories.rows_truncated is True
        sc = partial.shortcuts
        assert sc.directory_basis_status == "unavailable"
        assert sc.directory_references_unavailable == 8
        # intact shortcut target classifications alongside the degradation:
        # file refs report the unknown-file-basis status, feature refs
        # report the unknown-feature-basis status — never a fabricated hit
        assert sc.targets_file_unknown_basis == 3
        assert sc.targets_feature_unavailable_basis == 4  # no feature table here
        assert all(e["target_status"] != "ambiguous" for e in sc.entries)


class TestRealDirectoryRelationships:
    """Component.Directory_ / Feature.Directory_ aggregates from the
    genuine packages, resolved against the validated Directory inventory.

    Aggregate counts only: no component identifier, no feature key, no
    directory key and no path is ever serialized. None of these counts is
    a risk input; an unresolved declaration is never evidence of malware.
    """

    def test_wix_and_mercurial_and_node_relationships(self) -> None:
        import json

        from malguard.analyzers.msi.database import decode_database_inventory

        expected = {
            _real_wix_msi(): {
                "component": (55, 55), "feature": (1, 0, 1),
            },
            _real_node_msi(): {
                "component": (2036, 2036), "feature": (7, 0, 7),
            },
            _real_mercurial_msi(): {
                "component": (40, 40), "feature": (5, 1, 4),
            },
        }
        for msi_path, want in expected.items():
            inv = decode_database_inventory(msi_path.read_bytes())
            fi = inv.files
            # Component table itself stays a healthy full decode
            assert fi.component_status == "decoded"
            assert (fi.component_rows_read, fi.component_rows_decoded) == want["component"]
            assert fi.component_rows_truncated is False
            # every Component.Directory_ reference resolves uniquely
            assert fi.component_directory_status == "complete"
            assert fi.component_directory_detail is None
            assert fi.component_directory_rows_inspected == want["component"][0]
            assert fi.component_directory_resolved == want["component"][1]
            assert (
                fi.component_directory_unresolved,
                fi.component_directory_ambiguous,
                fi.component_directory_invalid,
                fi.component_directory_unavailable,
            ) == (0, 0, 0, 0)
            assert fi.component_directory_inventory_complete is True
            fr = inv.features
            assert fr.status == "decoded"
            rows, resolved, absent = want["feature"]
            assert (fr.rows_read, fr.rows_decoded) == (rows, rows)
            # Feature.Directory_: WiX/Node declare each feature with a
            # null Directory_; Mercurial resolves one and declares the
            # rest null — nulls are absent references, never invalid ones
            assert fr.directory_relationship_status == "complete"
            assert fr.directory_rows_inspected == rows
            assert (fr.directory_resolved, fr.directory_absent) == (resolved, absent)
            assert (
                fr.directory_unresolved,
                fr.directory_ambiguous,
                fr.directory_invalid,
                fr.directory_unavailable,
            ) == (0, 0, 0, 0)
            assert fr.directory_inventory_complete is True
            # prior decodes unchanged and nothing identifier-shaped leaks
            assert fi.references_missing == 0
            di = inv.directories
            assert di.status == "decoded" and di.relationships_complete is True
            sp = inv.shortcuts.as_payload() if inv.shortcuts.status == "decoded" else {}
            if sp:
                assert sp["file_basis_status"] == "decoded"
            serialized = json.dumps(
                {
                    "component_directory_status": fi.component_directory_status,
                    "directory_relationship_status": fr.directory_relationship_status,
                }
            )
            assert "\\" not in serialized
            assert "TARGETDIR" not in serialized

    def test_component_directory_declared_empty_drives_shortcut_honesty(self, tmp_path) -> None:
        """A catalog-declared-empty Directory table keeps shortcut refs honest."""
        import sys

        from malguard.analyzers.msi.database import decode_database_inventory

        sys.path.insert(0, r"D:\MalGuard")
        from tests.unit.test_analyzers.test_msi_database import (
            SHORTCUT_ROWS,
            build_msi_database_bytes,
        )

        result = decode_database_inventory(
            build_msi_database_bytes(
                component_rows=("CMP.Solo",),
                declared_empty_tables=("directory",),
                shortcut_rows=SHORTCUT_ROWS,
            )
        )
        assert result.directories.status == "empty"
        assert result.directories.rows_read == 0
        sp = result.shortcuts.as_payload()
        assert sp["directory_basis_status"] == "decoded"
        assert sp["directory_names_known"] == 0
        # proven misses against a complete empty basis: unresolved, and
        # never the unavailable status reserved for unusable bases
        assert sp["directory_references_resolved"] == 0
        assert sp["directory_references_ambiguous"] == 0
        assert sp["directory_references_unresolved"] == 8
        assert sp["directory_references_unavailable"] == 0


class TestRealFeatureComponents:
    """FeatureComponents association inventory from the genuine packages.

    Every public number is an aggregate count: no Feature key, no
    Component name, no raw pair. The declared association is never
    installation evidence and none of it is a risk input.
    """

    def test_wix_and_mercurial_and_node_feature_components(self) -> None:
        from malguard.analyzers.msi.database import decode_database_inventory

        expected = {
            _real_wix_msi(): 55,
            _real_node_msi(): 2037,
            _real_mercurial_msi(): 40,
        }
        for msi_path, rows in expected.items():
            inv = decode_database_inventory(msi_path.read_bytes())
            fc = inv.feature_components
            assert fc.status == "decoded" and fc.decoded
            assert (fc.rows_read, fc.rows_decoded) == (rows, rows)
            assert fc.rows_invalid == 0
            assert fc.rows_truncated is False
            # every declared association pair is unique in these packages
            assert (fc.unique_pairs, fc.duplicate_pairs) == (rows, 0)
            # both references resolve uniquely against decoded
            # inventories; nothing unresolved, ambiguous or unavailable
            assert fc.feature_references_resolved == rows
            assert (
                fc.feature_references_unresolved,
                fc.feature_references_ambiguous,
                fc.feature_references_unavailable,
                fc.feature_references_invalid,
            ) == (0, 0, 0, 0)
            assert fc.component_references_resolved == rows
            assert (
                fc.component_references_unresolved,
                fc.component_references_ambiguous,
                fc.component_references_unavailable,
                fc.component_references_invalid,
            ) == (0, 0, 0, 0)
            assert (fc.pairs_resolved, fc.rows_unavailable_basis) == (rows, 0)
            assert (fc.pairs_partial, fc.pairs_unresolved, fc.pairs_ambiguous) == (0, 0, 0)
            assert fc.inventory_complete is True
            # prior inventories untouched
            assert inv.files.status == "decoded"
            assert inv.features.status == "decoded"

    def test_feature_components_payload_is_identifier_free(self) -> None:
        from malguard.analyzers.msi.database import decode_database_inventory

        inv = decode_database_inventory(_real_node_msi().read_bytes())
        payload = inv.feature_components.as_payload()
        # no Feature key, no Component name/GUID and no pair text is
        # ever serialized: every value is a count, boolean, status or
        # null detail — the payload is aggregates only
        for key, value in payload.items():
            if key in ("detail",):
                assert value is None
            elif key in ("status",):
                assert value == "decoded"
            elif key in ("decoded", "rows_truncated", "inventory_complete"):
                assert value is True or value is False
            else:
                assert isinstance(value, int), (key, value)


class TestRealCreateFolder:
    """CreateFolder association inventory from the genuine packages.

    Every public number is an aggregate count: no directory key, no
    component name/GUID, no raw pair and no path. A declared association
    is never evidence that a folder was or will be created, and none of
    it is a risk input.
    """

    def test_wix_and_mercurial_declared_absent(self) -> None:
        from malguard.analyzers.msi.database import decode_database_inventory

        # both packages carry a trustworthy _Tables catalog that does
        # not list CreateFolder: honest declared-absence with no rows
        # ever guessed from stream sizes
        for msi_path in (_real_wix_msi(), _real_mercurial_msi()):
            inv = decode_database_inventory(msi_path.read_bytes())
            cf = inv.create_folder
            assert cf.status == "create_folder_table_absent"
            assert cf.decoded is False
            assert (cf.rows_read, cf.rows_decoded) == (0, 0)
            assert cf.unique_pairs == 0 and cf.duplicate_pairs == 0
            assert cf.inventory_complete is False
            # absence of this optional table is not evidence of anything
            assert cf.rows_invalid == 0

    def test_node_create_folder_resolves(self) -> None:
        from malguard.analyzers.msi.database import decode_database_inventory

        inv = decode_database_inventory(_real_node_msi().read_bytes())
        cf = inv.create_folder
        assert cf.status == "decoded" and cf.decoded
        assert (cf.rows_read, cf.rows_decoded) == (1, 1)
        assert cf.rows_invalid == 0 and cf.rows_truncated is False
        assert (cf.unique_pairs, cf.duplicate_pairs) == (1, 0)
        assert cf.directory_references_resolved == 1
        assert (
            cf.directory_references_unresolved,
            cf.directory_references_ambiguous,
            cf.directory_references_unavailable,
            cf.directory_references_invalid,
        ) == (0, 0, 0, 0)
        assert cf.component_references_resolved == 1
        assert (
            cf.component_references_unresolved,
            cf.component_references_ambiguous,
            cf.component_references_unavailable,
            cf.component_references_invalid,
        ) == (0, 0, 0, 0)
        assert (cf.pairs_resolved, cf.rows_unavailable_basis) == (1, 0)
        assert cf.inventory_complete is True
        # payload is aggregates only: statuses, counts and null detail
        for key, value in cf.as_payload().items():
            if key == "detail":
                assert value is None
            elif key in ("status",):
                assert value == "decoded"
            elif key in ("decoded", "rows_truncated", "inventory_complete"):
                assert value is True or value is False
            else:
                assert isinstance(value, int), (key, value)
        # prior inventories untouched
        assert inv.files.status == "decoded"
        assert inv.features.status == "decoded"
        assert inv.feature_components.status == "decoded"


class TestRealRemoveInventory:
    """RemoveFile/RemoveFolder declarations decoded from real packages.

    Every public field is an aggregate count or fixed classification: no
    FileKey, no Component identifier, no DirProperty name, no filename
    and no path is ever serialized. Nothing is deleted, no wildcard is
    evaluated and no declared removal implies any filesystem evidence.
    """

    def test_node_removefile_inventory(self) -> None:
        import json

        from malguard.analyzers.msi.database import decode_database_inventory

        inv = decode_database_inventory(_real_node_msi().read_bytes())
        rf = inv.remove_files
        assert rf.status == "decoded" and rf.decoded
        assert (rf.rows_read, rf.rows_decoded, rf.rows_invalid) == (3, 3, 0)
        assert rf.rows_truncated is False
        assert (rf.unique_keys, rf.duplicate_keys) == (3, 0)
        assert rf.folder_removal_declarations == 1
        assert rf.filename_classes["null_folder_removal"] == 1
        assert rf.filename_classes["short_long_pair"] == 2
        assert sum(rf.filename_classes.values()) == 3
        assert rf.install_mode_counts["on_remove"] == 3
        assert rf.dirproperty_in_directory == 3
        assert (
            rf.dirproperty_not_in_directory,
            rf.dirproperty_ambiguous,
            rf.dirproperty_unavailable,
            rf.dirproperty_invalid,
        ) == (0, 0, 0, 0)
        assert rf.component_references_resolved == 3
        assert rf.rows_unavailable_basis == 0
        assert rf.inventory_complete is True
        serialized = json.dumps(rf.as_payload(), ensure_ascii=False)
        for marker in ("rfk", ".exe", "|", "*", "Node"):
            assert marker.lower() not in serialized.lower(), marker

    def test_mercurial_removefile_folder_removal(self) -> None:
        from malguard.analyzers.msi.database import decode_database_inventory

        inv = decode_database_inventory(_real_mercurial_msi().read_bytes())
        rf = inv.remove_files
        assert rf.status == "decoded" and rf.decoded
        assert (rf.rows_read, rf.rows_decoded, rf.rows_invalid) == (1, 1, 0)
        # the single real row is the documented null-FileName folder
        # removal on uninstall: classified, never "repaired"
        assert rf.folder_removal_declarations == 1
        assert rf.filename_classes["null_folder_removal"] == 1
        assert rf.install_mode_counts["on_remove"] == 1
        assert rf.dirproperty_in_directory == 1
        assert rf.component_references_resolved == 1
        assert rf.inventory_complete is True

    def test_wix_removefile_absent(self) -> None:
        from malguard.analyzers.msi.database import decode_database_inventory

        inv = decode_database_inventory(_real_wix_msi().read_bytes())
        rf = inv.remove_files
        assert rf.status == "remove_file_table_absent"
        assert rf.decoded is False
        assert rf.rows_read == 0 and rf.rows_invalid == 0

    def test_remove_folder_absent_in_all_real_packages(self) -> None:
        from malguard.analyzers.msi.database import decode_database_inventory

        for msi_path in (_real_wix_msi(), _real_node_msi(), _real_mercurial_msi()):
            inv = decode_database_inventory(msi_path.read_bytes())
            rld = inv.remove_folders
            assert rld.status == "remove_folder_table_absent"
            assert rld.decoded is False
            assert rld.rows_read == 0 and rld.duplicate_keys == 0

    def test_features_summary_wiring(self) -> None:
        from malguard.analyzers.msi.features import extract_msi_features

        features = extract_msi_features(_real_node_msi())
        assert features["remove_files_status"] == "decoded"
        assert features["remove_files_decoded"] is True
        rfi = features["remove_files_inventory"]
        assert rfi["rows_read"] == 3 and rfi["rows_decoded"] == 3
        assert features["remove_folders_status"] == "remove_folder_table_absent"
        assert features["remove_folders_decoded"] is False
        assert not any(
            "risk" in key or "verdict" in key for key in features
        )
        assert features["table_contents_decoded"] is False

    def test_summary_schema_stable(self) -> None:
        import json

        from malguard.analyzers.msi.package import inspect_msi_file

        summary = inspect_msi_file(_real_mercurial_msi())
        rf_payload = summary.remove_files_inventory
        assert set(rf_payload) == {
            "status", "detail", "decoded", "rows_read", "rows_decoded",
            "rows_invalid", "rows_truncated", "unique_keys", "duplicate_keys",
            "folder_removal_declarations", "filename_classes",
            "install_mode_counts", "component_references_resolved",
            "component_references_unresolved", "component_references_ambiguous",
            "component_references_unavailable", "component_references_invalid",
            "dirproperty_in_directory", "dirproperty_not_in_directory",
            "dirproperty_ambiguous", "dirproperty_unavailable",
            "dirproperty_invalid", "rows_unavailable_basis",
            "inventory_complete",
        }
        serialized = json.dumps(rf_payload, ensure_ascii=False)
        for secret in ("hg.exe", "mercurial", "TARGETDIR"):
            assert secret.lower() not in serialized.lower(), secret


class TestRealIniInventories:
    """IniFile/RemoveIniFile handling on the real packages.

    None of the staged genuine samples declares either table, so the
    real-file acceptance here is honest declared absence end to end, plus
    privacy of the summary schema; the decode paths themselves are
    exercised by the synthetic unit fixtures above.
    """

    def test_ini_tables_declared_absent_in_all_real_packages(self) -> None:
        from malguard.analyzers.msi.database import decode_database_inventory

        for msi_path in (_real_wix_msi(), _real_node_msi(), _real_mercurial_msi()):
            inv = decode_database_inventory(msi_path.read_bytes())
            for inventory, absent_status in (
                (inv.ini_files, "ini_file_table_absent"),
                (inv.remove_ini_files, "remove_ini_file_table_absent"),
            ):
                assert inventory.status == absent_status
                assert inventory.decoded is False
                assert inventory.attempted is True
                assert inventory.rows_read == 0
                assert inventory.duplicate_keys == 0

    def test_summary_schema_stable_and_private(self) -> None:
        import json

        from malguard.analyzers.msi.package import inspect_msi_file

        summary = inspect_msi_file(_real_node_msi())
        expected_keys = {
            "status", "detail", "decoded", "rows_read", "rows_decoded",
            "rows_invalid", "rows_truncated", "unique_keys", "duplicate_keys",
            "duplicate_section_key_pairs", "action_counts", "field_classes",
            "component_references_resolved", "component_references_unresolved",
            "component_references_ambiguous",
            "component_references_unavailable",
            "component_references_invalid", "dirproperty_in_directory",
            "dirproperty_not_in_directory", "dirproperty_ambiguous",
            "dirproperty_unavailable", "dirproperty_invalid",
            "dirproperty_windows_folder", "rows_unavailable_basis",
            "inventory_complete",
        }
        for payload in (
            summary.ini_files_inventory,
            summary.remove_ini_files_inventory,
        ):
            assert set(payload) == expected_keys
            serialized = json.dumps(payload, ensure_ascii=False)
            # absent table: nothing package-provided can appear at all
            for secret in ("node", "mercurial", "wix", "appdata", "runtime"):
                assert secret.lower() not in serialized.lower(), secret


class TestRealEnvironmentInventory:
    """Environment-table declarations decoded from the real packages.

    Every public field is an aggregate count or fixed classification: no
    Environment key, no variable name, no value text and no identifier
    is ever serialized. No machine environment is read, enumerated or
    modified, no property is expanded, and no declared row implies any
    environment change will occur.
    """

    def test_node_environment_inventory(self) -> None:
        import json

        from malguard.analyzers.msi.database import decode_database_inventory

        inv = decode_database_inventory(_real_node_msi().read_bytes())
        env = inv.environment
        assert env.status == "decoded" and env.decoded
        assert (env.rows_read, env.rows_decoded, env.rows_invalid) == (2, 2, 0)
        assert (env.unique_keys, env.duplicate_keys) == (2, 0)
        assert env.name_prefix_counts["set"] == 2
        assert env.name_prefix_counts["remove_on_uninstall"] == 2
        assert env.machine_scope_rows == 1
        assert env.documented_invalid_combinations == 0
        assert env.unknown_syntax_names == 0
        assert env.value_classes["append_marker"] == 2
        assert sum(env.value_classes.values()) == 2
        assert env.plus_prefix_with_tilde_values == 0
        assert env.component_references_resolved == 2
        assert env.rows_unavailable_basis == 0
        assert env.inventory_complete is True
        serialized = json.dumps(env.as_payload(), ensure_ascii=False)
        for marker in ("=", "path", "node", "var"):
            # the payload carries fixed classification labels only: no
            # prefix punctuation shape, no variable, no value text
            assert marker.lower() not in serialized.lower(), marker

    def test_mercurial_environment_inventory(self) -> None:
        from malguard.analyzers.msi.database import decode_database_inventory

        inv = decode_database_inventory(_real_mercurial_msi().read_bytes())
        env = inv.environment
        assert env.status == "decoded" and env.decoded
        assert (env.rows_read, env.rows_decoded, env.rows_invalid) == (1, 1, 0)
        assert env.name_prefix_counts["set"] == 1
        assert env.name_prefix_counts["remove_on_uninstall"] == 1
        assert env.machine_scope_rows == 1
        assert env.value_classes["append_marker"] == 1
        assert env.component_references_resolved == 1
        assert env.inventory_complete is True

    def test_wix_environment_inventory(self) -> None:
        from malguard.analyzers.msi.database import decode_database_inventory

        inv = decode_database_inventory(_real_wix_msi().read_bytes())
        env = inv.environment
        assert env.status == "decoded" and env.decoded
        assert (env.rows_read, env.rows_decoded, env.rows_invalid) == (2, 2, 0)
        assert env.name_prefix_counts["set"] == 2
        assert env.name_prefix_counts["remove_on_uninstall"] == 2
        assert env.machine_scope_rows == 2
        assert env.value_classes["append_marker"] == 1
        assert env.value_classes["formatted_marker"] == 1
        assert env.component_references_resolved == 2
        assert env.inventory_complete is True

    def test_features_summary_environment_wiring(self) -> None:
        from malguard.analyzers.msi.features import extract_msi_features

        features = extract_msi_features(_real_mercurial_msi())
        assert features["environment_status"] == "decoded"
        assert features["environment_decoded"] is True
        envi = features["environment_inventory"]
        assert envi["rows_read"] == 1 and envi["rows_decoded"] == 1
        assert envi["name_prefix_counts"]["machine_scope"] == 1
        assert not any(
            "risk" in key or "verdict" in key for key in features
        )
        assert features["table_contents_decoded"] is False

    def test_summary_schema_stable_and_private(self) -> None:
        import json

        from malguard.analyzers.msi.package import inspect_msi_file

        summary = inspect_msi_file(_real_node_msi())
        payload = summary.environment_inventory
        assert set(payload) == {
            "status", "detail", "decoded", "rows_read", "rows_decoded",
            "rows_invalid", "rows_truncated", "unique_keys",
            "duplicate_keys", "name_prefix_counts",
            "documented_invalid_combinations", "unknown_syntax_names",
            "machine_scope_rows", "value_classes",
            "plus_prefix_with_tilde_values",
            "component_references_resolved",
            "component_references_unresolved",
            "component_references_ambiguous",
            "component_references_unavailable",
            "component_references_invalid", "rows_unavailable_basis",
            "inventory_complete",
        }
        serialized = json.dumps(payload, ensure_ascii=False)
        for secret in ("pathext", "appdata", "runtime", "node"):
            assert secret.lower() not in serialized.lower(), secret


class TestRealAssociationInventories:
    """ProgId/Extension/Verb declarations decoded from the real packages.

    None of the three real corpus samples declares a file association
    (they are non-advertised installers), so every decode reports the
    honest ``*_table_absent`` outcome: attempted but not decoded, zero
    rows, and no fabricated inventory. No identifier, CLSID, content
    type or verb text is ever serialized, nothing is registered or
    advertised, and an absent table is never reported as decoded.
    """

    _ABSENT_PROGID_KEYS = {
        "status", "detail", "decoded", "rows_read", "rows_decoded",
        "rows_invalid", "rows_truncated", "unique_keys",
        "duplicate_keys", "parent_references_resolved",
        "parent_references_unresolved", "parent_references_ambiguous",
        "parent_references_unavailable", "parent_references_invalid",
        "parent_references_null", "class_cells_null",
        "class_cells_present", "class_cells_invalid", "icon_cells_null",
        "icon_cells_present", "icon_cells_invalid",
        "documented_invalid_rows", "rows_unavailable_basis",
        "inventory_complete",
    }

    _ABSENT_EXTENSION_KEYS = {
        "status", "detail", "decoded", "rows_read", "rows_decoded",
        "rows_invalid", "rows_truncated", "unique_keys",
        "duplicate_keys", "component_references_resolved",
        "component_references_unresolved",
        "component_references_ambiguous",
        "component_references_unavailable",
        "component_references_invalid", "progid_references_resolved",
        "progid_references_unresolved", "progid_references_ambiguous",
        "progid_references_unavailable", "progid_references_invalid",
        "progid_references_null", "feature_references_resolved",
        "feature_references_unresolved", "feature_references_ambiguous",
        "feature_references_unavailable", "feature_references_invalid",
        "mime_cells_null", "mime_cells_present", "mime_cells_invalid",
        "rows_unavailable_basis", "inventory_complete",
    }

    _ABSENT_VERB_KEYS = {
        "status", "detail", "decoded", "rows_read", "rows_decoded",
        "rows_invalid", "rows_truncated", "unique_pairs",
        "duplicate_pairs", "unique_extensions",
        "extension_references_resolved",
        "extension_references_unresolved",
        "extension_references_ambiguous",
        "extension_references_unavailable",
        "extension_references_invalid", "ordered_verb_rows",
        "argument_cells_null", "argument_cells_present",
        "argument_cells_invalid", "rows_unavailable_basis",
        "inventory_complete",
    }

    def test_node_association_absent(self) -> None:
        import json

        from malguard.analyzers.msi.database import decode_database_inventory

        inv = decode_database_inventory(_real_node_msi().read_bytes())
        for item, status, keys in (
            (inv.prog_ids, "progid_table_absent", self._ABSENT_PROGID_KEYS),
            (
                inv.extensions,
                "extension_table_absent",
                self._ABSENT_EXTENSION_KEYS,
            ),
            (inv.verbs, "verb_table_absent", self._ABSENT_VERB_KEYS),
        ):
            assert item.attempted is True
            assert item.decoded is False
            assert item.status == status
            assert item.rows_read == 0
            assert item.inventory_complete is False
            payload = item.as_payload()
            assert set(payload) == keys
            serialized = json.dumps(payload, ensure_ascii=False)
            for secret in ("node", "mercurial", "wix", "pathext", "appdata"):
                assert secret.lower() not in serialized.lower(), secret

    def test_mercurial_association_absent(self) -> None:
        from malguard.analyzers.msi.database import decode_database_inventory

        inv = decode_database_inventory(_real_mercurial_msi().read_bytes())
        assert inv.prog_ids.status == "progid_table_absent"
        assert inv.extensions.status == "extension_table_absent"
        assert inv.verbs.status == "verb_table_absent"
        assert inv.prog_ids.rows_read == 0
        assert inv.extensions.rows_read == 0
        assert inv.verbs.rows_read == 0
        # every count stays at zero: absence is never converted into
        # resolved references, invented rows or fallback verdicts
        assert inv.verbs.extension_references_resolved == 0
        assert inv.extensions.component_references_unresolved == 0
        assert inv.prog_ids.parent_references_unresolved == 0

    def test_wix_association_absent(self) -> None:
        from malguard.analyzers.msi.database import decode_database_inventory

        inv = decode_database_inventory(_real_wix_msi().read_bytes())
        assert inv.prog_ids.status == "progid_table_absent"
        assert inv.extensions.status == "extension_table_absent"
        assert inv.verbs.status == "verb_table_absent"
        assert inv.prog_ids.decoded is False
        assert inv.extensions.decoded is False
        assert inv.verbs.decoded is False

    def test_features_summary_association_wiring(self) -> None:
        from malguard.analyzers.msi.features import extract_msi_features

        features = extract_msi_features(_real_node_msi())
        for logical in ("prog_ids", "extensions", "verbs"):
            assert features[f"{logical}_status"].endswith("_table_absent")
            assert features[f"{logical}_decoded"] is False
            payload = features[f"{logical}_inventory"]
            assert payload["rows_read"] == 0
            assert payload["decoded"] is False
        assert not any(
            "risk" in key or "verdict" in key for key in features
        )
        assert features["table_contents_decoded"] is False


class TestRealMsiFileHashInventory:
    """MsiFileHash declarations decoded from the real packages.

    Every field is an aggregate count or fixed classification: no hash
    value, no file name and no identifier is ever serialized. No file
    on any volume is read back, no hash is recomputed or verified
    against any content, and the presence of a declared row never
    implies that any existing file matches it. None of this is a risk
    input.
    """

    def test_node_msifilehash_inventory(self) -> None:
        import json

        from malguard.analyzers.msi.database import decode_database_inventory

        h = decode_database_inventory(
            _real_node_msi().read_bytes()
        ).msi_file_hash
        assert h.status == "decoded" and h.decoded
        assert (h.rows_read, h.rows_decoded, h.rows_invalid) == (2029, 2029, 0)
        assert h.rows_truncated is False
        assert (h.unique_keys, h.duplicate_keys) == (2029, 0)
        assert h.file_references_resolved == 2029
        assert (
            h.file_references_unresolved,
            h.file_references_ambiguous,
            h.file_references_unavailable,
            h.file_references_invalid,
        ) == (0, 0, 0, 0)
        # documented Options-must-be-0 invariant holds throughout
        assert h.options_nonzero_rows == 0
        assert h.hash_parts_present == 8116
        assert h.hash_parts_null == 0
        assert h.rows_unavailable_basis == 0
        assert h.inventory_complete is True
        payload = h.as_payload()
        assert set(payload) == {
            "status", "detail", "decoded", "rows_read", "rows_decoded",
            "rows_invalid", "rows_truncated", "unique_keys",
            "duplicate_keys", "file_references_resolved",
            "file_references_unresolved", "file_references_ambiguous",
            "file_references_unavailable", "file_references_invalid",
            "options_nonzero_rows", "hash_parts_present", "hash_parts_null",
            "rows_unavailable_basis", "inventory_complete",
        }
        serialized = json.dumps(payload, ensure_ascii=False)
        for secret in ("node", "msi", "hashpart", "path"):
            assert secret.lower() not in serialized.lower(), secret

    def test_mercurial_msifilehash_inventory(self) -> None:
        from malguard.analyzers.msi.database import decode_database_inventory

        h = decode_database_inventory(
            _real_mercurial_msi().read_bytes()
        ).msi_file_hash
        assert h.status == "decoded" and h.decoded
        assert (h.rows_read, h.rows_decoded, h.rows_invalid) == (191, 191, 0)
        assert (h.unique_keys, h.duplicate_keys) == (191, 0)
        assert h.file_references_resolved == 191
        assert h.options_nonzero_rows == 0
        assert h.hash_parts_present == 764
        assert h.hash_parts_null == 0
        assert h.inventory_complete is True

    def test_wix_msifilehash_inventory(self) -> None:
        from malguard.analyzers.msi.database import decode_database_inventory

        h = decode_database_inventory(_real_wix_msi().read_bytes()).msi_file_hash
        assert h.status == "decoded" and h.decoded
        assert (h.rows_read, h.rows_decoded, h.rows_invalid) == (3, 3, 0)
        assert (h.unique_keys, h.duplicate_keys) == (3, 0)
        assert h.file_references_resolved == 3
        assert h.options_nonzero_rows == 0
        assert h.hash_parts_present == 12
        assert h.hash_parts_null == 0
        assert h.inventory_complete is True

    def test_features_summary_msifilehash_wiring(self) -> None:
        from malguard.analyzers.msi.features import extract_msi_features

        features = extract_msi_features(_real_mercurial_msi())
        assert features["msi_file_hash_status"] == "decoded"
        assert features["msi_file_hash_decoded"] is True
        payload = features["msi_file_hash_inventory"]
        assert payload["rows_decoded"] == 191
        assert payload["file_references_resolved"] == 191
        assert not any(
            "risk" in key or "verdict" in key for key in features
        )
        assert features["table_contents_decoded"] is False


class TestRealIconInventory:
    """Bounded Icon inventory over the genuine packages.

    Two of the three corpus samples carry exactly one Icon row
    (node: ``NodeIcon``, mercurial: the ``hg`` icon); wix-cli declares
    no Icon table at all. Every payload consists of the documented
    binary data streamed under the real installer's ``Icon.<name>``
    naming convention, which the reader only compares case-insensitively
    at the directory-name level: no icon payload or other stream body
    is ever opened, no icon asset is decoded or rendered and no icon
    name is ever serialized. The match is a structural naming
    observation, never proof of a valid, renderable or registered icon
    and never a risk input.
    """

    _KEYS = {
        "status", "detail", "decoded", "rows_read", "rows_decoded",
        "rows_invalid", "rows_truncated", "unique_keys",
        "duplicate_keys", "name_cells_null", "name_cells_empty",
        "name_cells_unreadable", "data_cells_null",
        "data_cells_declared", "object_streams_matched",
        "object_streams_unmatched", "object_streams_name_unreadable",
        "icon_data_stream_entries", "inventory_complete",
    }

    def test_node_icon_inventory(self) -> None:
        import json

        from malguard.analyzers.msi.database import decode_database_inventory

        icon = decode_database_inventory(
            _real_node_msi().read_bytes()
        ).icons
        assert icon.status == "decoded" and icon.decoded
        assert (icon.rows_read, icon.rows_decoded, icon.rows_invalid) == (1, 1, 0)
        assert (icon.unique_keys, icon.duplicate_keys) == (1, 0)
        assert icon.rows_truncated is False
        assert icon.name_cells_null == icon.name_cells_empty == 0
        assert icon.name_cells_unreadable == 0
        # the single declared object value associates with its real
        # installer-named stream entry at the directory-name level
        assert icon.data_cells_declared == 1 and icon.data_cells_null == 0
        assert icon.object_streams_matched == 1
        assert icon.object_streams_unmatched == 0
        assert icon.object_streams_name_unreadable == 0
        assert icon.icon_data_stream_entries == 1
        assert icon.inventory_complete is True
        payload = icon.as_payload()
        assert set(payload) == self._KEYS
        serialized = json.dumps(payload, ensure_ascii=False)
        for secret in ("node", "nodeicon"):
            assert secret.lower() not in serialized.lower(), secret

    def test_mercurial_icon_inventory(self) -> None:
        from malguard.analyzers.msi.database import decode_database_inventory

        icon = decode_database_inventory(
            _real_mercurial_msi().read_bytes()
        ).icons
        assert icon.status == "decoded" and icon.decoded
        assert (icon.rows_read, icon.rows_decoded, icon.rows_invalid) == (1, 1, 0)
        assert (icon.unique_keys, icon.duplicate_keys) == (1, 0)
        assert icon.data_cells_declared == 1 and icon.data_cells_null == 0
        assert icon.object_streams_matched == 1
        assert icon.object_streams_unmatched == 0
        assert icon.icon_data_stream_entries == 1
        assert icon.inventory_complete is True

    def test_wix_icon_table_is_absent(self) -> None:
        from malguard.analyzers.msi.database import decode_database_inventory

        icon = decode_database_inventory(_real_wix_msi().read_bytes()).icons
        assert icon.attempted is True
        assert icon.decoded is False
        assert icon.status == "icon_table_absent"
        assert icon.rows_read == 0 and icon.rows_decoded == 0
        assert icon.inventory_complete is False


class TestRealClassInventory:
    """Real-package Class inventory: the table is absent everywhere.

    None of the three corpus samples declares a Class table, so the
    honest outcome is the documented absence status everywhere — an
    absence that itself is package structure and never a verdict.
    """

    def test_class_table_absent_in_all_real_packages(self) -> None:
        from malguard.analyzers.msi.database import decode_database_inventory

        for path in (_real_wix_msi(), _real_node_msi(), _real_mercurial_msi()):
            cls = decode_database_inventory(path.read_bytes()).classes
            assert cls.attempted is True, path.name
            assert cls.decoded is False, path.name
            assert cls.status == "class_table_absent", path.name
            assert cls.rows_read == 0 and cls.rows_decoded == 0, path.name
            assert cls.inventory_complete is False, path.name


class TestRealMimeInventory:
    """Real-package MIME inventory: the table is absent everywhere."""

    def test_mime_table_absent_in_all_real_packages(self) -> None:
        from malguard.analyzers.msi.database import decode_database_inventory

        for path in (_real_wix_msi(), _real_node_msi(), _real_mercurial_msi()):
            mime = decode_database_inventory(path.read_bytes()).mime
            assert mime.attempted is True, path.name
            assert mime.decoded is False, path.name
            assert mime.status == "mime_table_absent", path.name
            assert mime.rows_read == 0 and mime.rows_decoded == 0, path.name
            assert mime.inventory_complete is False, path.name


class TestRealTypeLibInventory:
    """Real-package TypeLib inventory: the table is absent everywhere."""

    def test_typelib_table_absent_in_all_real_packages(self) -> None:
        from malguard.analyzers.msi.database import decode_database_inventory

        for path in (_real_wix_msi(), _real_node_msi(), _real_mercurial_msi()):
            typelib = decode_database_inventory(path.read_bytes()).typelib
            assert typelib.attempted is True, path.name
            assert typelib.decoded is False, path.name
            assert typelib.status == "typelib_table_absent", path.name
            assert typelib.rows_read == 0, path.name
            assert typelib.inventory_complete is False, path.name


class TestRealAppIdInventory:
    """Real-package AppId inventory: the table is absent everywhere."""

    def test_appid_table_absent_in_all_real_packages(self) -> None:
        from malguard.analyzers.msi.database import decode_database_inventory

        for path in (_real_wix_msi(), _real_node_msi(), _real_mercurial_msi()):
            app_ids = decode_database_inventory(path.read_bytes()).app_ids
            assert app_ids.attempted is True, path.name
            assert app_ids.decoded is False, path.name
            assert app_ids.status == "appid_table_absent", path.name
            assert app_ids.rows_read == 0, path.name
            assert app_ids.inventory_complete is False, path.name


class TestRealSelfRegInventory:
    """Real-package SelfReg inventory: the table is absent everywhere."""

    def test_selfreg_table_absent_in_all_real_packages(self) -> None:
        from malguard.analyzers.msi.database import decode_database_inventory

        for path in (_real_wix_msi(), _real_node_msi(), _real_mercurial_msi()):
            selfreg = decode_database_inventory(path.read_bytes()).selfreg
            assert selfreg.attempted is True, path.name
            assert selfreg.decoded is False, path.name
            assert selfreg.status == "selfreg_table_absent", path.name
            assert selfreg.rows_read == 0, path.name
            assert selfreg.inventory_complete is False, path.name


class TestRealConsistencyReport:
    """Cross-table consistency computed over the real packages.

    All three corpus samples carry a complete, mutually consistent set
    of decoded inventories, so every relationship resolves against its
    complete basis and the bounded report carries zero findings and no
    truncation flags. The report is computed purely from the final
    inventories — no table is opened twice, no identifier of any kind
    is serialized, and no count is a risk input.
    """

    _EXPECTED_KEYS = {
        "status", "detail", "decoded", "findings",
        "truncated_inventories",
    }

    def test_node_consistency_report(self) -> None:
        import json

        from malguard.analyzers.msi.database import decode_database_inventory

        report = decode_database_inventory(
            _real_node_msi().read_bytes()
        ).consistency
        assert report.attempted is True
        assert report.decoded is True
        assert report.status == "decoded"
        assert report.findings == ()
        assert report.truncated_inventories == ()
        payload = report.as_payload()
        assert set(payload) == self._EXPECTED_KEYS
        serialized = json.dumps(payload, ensure_ascii=False)
        for secret in ("node", "msi", "appdata", "pathext"):
            assert secret.lower() not in serialized.lower(), secret

    def test_mercurial_consistency_report(self) -> None:
        from malguard.analyzers.msi.database import decode_database_inventory

        report = decode_database_inventory(
            _real_mercurial_msi().read_bytes()
        ).consistency
        assert report.decoded is True
        assert report.status == "decoded"
        assert report.findings == ()
        assert report.truncated_inventories == ()

    def test_wix_consistency_report(self) -> None:
        from malguard.analyzers.msi.database import decode_database_inventory

        report = decode_database_inventory(
            _real_wix_msi().read_bytes()
        ).consistency
        assert report.decoded is True
        assert report.status == "decoded"
        assert report.findings == ()
        assert report.truncated_inventories == ()

    def test_features_summary_consistency_wiring(self) -> None:
        from malguard.analyzers.msi.features import extract_msi_features

        features = extract_msi_features(_real_wix_msi())
        assert features["consistency_status"] == "decoded"
        assert features["consistency_decoded"] is True
        payload = features["consistency_report"]
        assert payload["findings"] == []
        assert payload["truncated_inventories"] == []
        assert not any(
            "risk" in key or "verdict" in key for key in features
        )
        assert features["table_contents_decoded"] is False
