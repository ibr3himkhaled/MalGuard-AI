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
        assert done["verdict"] == "inconclusive"
        assert done["risk_score"] == 0.0
        assert done["risk_level"] == "low"
        assert done["is_scored"] is True
        assert done["risk_score_basis"] == (
            "static analysis indicators only; no model prediction was available"
        )
        assert done["breakdown"] == []
        assert done["model_name"] is None and done["model_version"] is None
        assert "was not trained on 'msi' files" in (done["ml_error"] or "")
        assert spy.calls == [
            {"file_type": "msi", "target_analyzer": "universal", "scored": False}
        ]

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
        assert done["verdict"] == "inconclusive"
        assert done["risk_score"] == 0.0
        assert done["risk_level"] == "low"
        assert done["is_scored"] is True
        assert done["risk_score_basis"] == (
            "static analysis indicators only; no model prediction was available"
        )
        assert done["breakdown"] == []
        assert done["model_name"] is None and done["model_version"] is None
        assert "was not trained on 'msi' files" in (done["ml_error"] or "")
        assert spy.calls == [
            {"file_type": "msi", "target_analyzer": "universal", "scored": False}
        ]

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
        assert done["verdict"] == "inconclusive"
        assert done["risk_score"] == 0.0
        assert done["risk_level"] == "low"
        assert done["is_scored"] is True
        assert done["risk_score_basis"] == (
            "static analysis indicators only; no model prediction was available"
        )
        assert done["breakdown"] == []
        assert done["model_name"] is None and done["model_version"] is None
        assert "was not trained on 'msi' files" in (done["ml_error"] or "")
        assert spy.calls == [
            {"file_type": "msi", "target_analyzer": "universal", "scored": False}
        ]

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
