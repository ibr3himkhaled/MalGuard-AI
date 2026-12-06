"""Regression tests for upload path containment in security-intelligence routes.

Stdlib-only: pytest/sqlalchemy are not available in this environment, so the
route module is loaded with mocked collaborators and exercised directly.
"""

from __future__ import annotations

import asyncio
import hashlib
import importlib.util
import io
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

from malguard.core.exceptions import FileTooLarge, PathTraversalDetected

ROOT = Path(__file__).resolve().parents[3]
MODULE_PATH = ROOT / "malguard" / "api" / "routes" / "security_intelligence.py"


class _Upload:
    def __init__(self, filename: str | None, data: bytes) -> None:
        self.filename = filename
        self._stream = io.BytesIO(data)

    async def read(self, size: int = -1) -> bytes:
        return self._stream.read(size)


class _Response:
    def __init__(self, content=None, status_code: int = 200, **kwargs) -> None:
        self.content = content
        self.status_code = status_code


class _Router:
    def __init__(self, *args, **kwargs) -> None:
        pass

    def post(self, *args, **kwargs):
        return lambda fn: fn

    def get(self, *args, **kwargs):
        return lambda fn: fn


def _stub(name: str, **attrs):
    module = types.ModuleType(name)
    module.__path__ = []
    for key, value in attrs.items():
        setattr(module, key, value)
    return module


def _load_routes():
    settings = types.SimpleNamespace(
        max_upload_bytes=10 * 1024 * 1024,
        data_dir=str(ROOT / "data"),
    )
    modules = {
        "fastapi": _stub(
            "fastapi",
            APIRouter=_Router,
            HTTPException=type("HTTPException", (Exception,), {}),
            Request=object,
            UploadFile=object,
        ),
        "fastapi.responses": _stub("fastapi.responses", JSONResponse=_Response),
        "config.settings": _stub("config.settings", settings=settings),
        "malguard.api.analysis_store": _stub(
            "malguard.api.analysis_store", analysis_store=mock.MagicMock()
        ),
        "malguard.common.utils.hash_utils": _stub(
            "malguard.common.utils.hash_utils",
            sha256_bytes=lambda data: hashlib.sha256(data).hexdigest(),
        ),
        "malguard.common.utils.logger": _stub(
            "malguard.common.utils.logger", get_logger=lambda name: mock.MagicMock()
        ),
        "malguard.core.file_type_detector": _stub(
            "malguard.core.file_type_detector", file_type_detector=mock.MagicMock()
        ),
        "malguard.security.authorization": _stub(
            "malguard.security.authorization",
            AuthorizationError=type("AuthorizationError", (Exception,), {}),
            authorize_analysis=mock.MagicMock(),
        ),
        "malguard.security_intelligence": _stub(
            "malguard.security_intelligence",
            Evidence=mock.MagicMock(),
            ExtendedRiskEngine=mock.MagicMock(),
            ModelExplainer=mock.MagicMock(),
            SecurityExplainer=mock.MagicMock(),
        ),
        "malguard.security_intelligence.attack": _stub(
            "malguard.security_intelligence.attack",
            ATTACKDatasetLoader=mock.MagicMock(),
            build_coverage_navigator_layer=mock.MagicMock(),
            build_coverage_report=mock.MagicMock(),
            build_detector_mappings=mock.MagicMock(),
            collect_observed_techniques=mock.MagicMock(),
        ),
        "malguard.security_intelligence.capa": _stub(
            "malguard.security_intelligence.capa", CapaRunner=mock.MagicMock()
        ),
        "malguard.security_intelligence.ioc": _stub(
            "malguard.security_intelligence.ioc",
            ExtractionSource=lambda **kwargs: types.SimpleNamespace(**kwargs),
            IOCExtractor=mock.MagicMock(),
        ),
        "malguard.security_intelligence.stix": _stub(
            "malguard.security_intelligence.stix",
            STIXBuilder=mock.MagicMock(),
            STIXValidator=mock.MagicMock(),
        ),
        "malguard.security_intelligence.threat_intelligence": _stub(
            "malguard.security_intelligence.threat_intelligence",
            MISPService=mock.MagicMock(),
        ),
        "malguard.security_intelligence.yara": _stub(
            "malguard.security_intelligence.yara", YaraScanner=mock.MagicMock()
        ),
        "malguard.security_intelligence.yara.rules": _stub(
            "malguard.security_intelligence.yara.rules",
            build_default_rule_manager=mock.MagicMock(),
        ),
    }
    spec = importlib.util.spec_from_file_location(
        "_si_routes_under_test", str(MODULE_PATH)
    )
    module = importlib.util.module_from_spec(spec)
    with mock.patch.dict(sys.modules, modules):
        spec.loader.exec_module(module)
    return module


class UploadPathContainmentTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.routes = _load_routes()
        cls.routes._yara_scanner.scan.return_value = {"evidence": [], "result": {}}
        cls.routes._ioc_extractor.extract_from_bytes.return_value = []
        cls.routes._capa_runner.is_format_supported.return_value = False
        cls.routes.file_type_detector.detect.return_value = (
            types.SimpleNamespace(file_type="txt")
        )

    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        # Two levels deep so "../../pwn.txt" lands at <root>/pwn.txt.
        self.temp_parent = self.root / "nested" / "inner"
        self.temp_parent.mkdir(parents=True)

    def _call(self, endpoint: str, filename: str | None, payload: bytes = b"PWNED"):
        request = types.SimpleNamespace(headers={}, state=types.SimpleNamespace())
        upload = _Upload(filename, payload)
        written: list[Path] = []
        real_open = Path.open

        def spy_open(path: Path, mode="r", *args, **kwargs):
            if mode == "wb":
                written.append(Path(path).resolve())
            return real_open(path, mode, *args, **kwargs)

        with mock.patch("tempfile.mkdtemp", return_value=str(self.temp_parent)):
            with mock.patch.object(Path, "open", spy_open):
                try:
                    response = asyncio.run(getattr(self.routes, endpoint)(request, upload))
                except PathTraversalDetected:
                    response = None
        return response, written

    def assert_contained(self, written: list[Path]) -> None:
        directory = self.temp_parent.resolve()
        for path in written:
            self.assertTrue(
                path.parent == directory or directory in path.parents,
                f"upload escaped its temp directory: {path}",
            )

    def assert_sentinel_untouched(self, sentinel: Path) -> None:
        self.assertTrue(sentinel.exists(), f"outside file was deleted: {sentinel}")
        self.assertEqual(sentinel.read_bytes(), b"ORIGINAL")

    def test_yara_scan_cannot_write_or_delete_outside_temp_dir(self) -> None:
        sentinel = self.root / "pwn.txt"
        sentinel.write_bytes(b"ORIGINAL")

        _, written = self._call("yara_scan", "../../pwn.txt")

        self.assert_contained(written)
        self.assert_sentinel_untouched(sentinel)

    def test_ioc_extract_cannot_use_windows_absolute_path(self) -> None:
        sentinel = self.root / "windows_abs.txt"
        sentinel.write_bytes(b"ORIGINAL")

        _, written = self._call("ioc_extract", str(sentinel))

        self.assert_contained(written)
        self.assert_sentinel_untouched(sentinel)

    def test_capa_scan_cannot_use_mixed_slash_traversal(self) -> None:
        sentinel = self.root / "mixed.txt"
        sentinel.write_bytes(b"ORIGINAL")

        _, written = self._call("capa_scan", "..\\..\\mixed.txt")

        self.assert_contained(written)
        self.assert_sentinel_untouched(sentinel)

    def test_normal_filename_still_scans_and_removes_only_its_temp_file(self) -> None:
        response, written = self._call("yara_scan", "fixture.txt", b"sample")

        self.assertIsNotNone(response)
        self.assertEqual(response.status_code, 200)
        self.assert_contained(written)
        self.assertEqual(len(written), 1)
        self.assertFalse(written[0].exists())

    def test_empty_and_encoded_filenames_stay_inside_temp_dir(self) -> None:
        for filename in ("", "%2e%2e%2fpwn_encoded.txt"):
            with self.subTest(filename=filename):
                self.temp_parent.mkdir(parents=True, exist_ok=True)
                _, written = self._call("ioc_extract", filename)
                self.assert_contained(written)
                for path in written:
                    self.assertFalse(path.exists())


    def test_streamed_upload_hashes_entire_file_and_preserves_safe_name(self) -> None:
        payload = b"MZ" + (b"A" * (2 * 1024 * 1024))
        upload = _Upload("fixture.exe", payload)
        with mock.patch("tempfile.mkdtemp", return_value=str(self.temp_parent)):
            path, safe_name, size, digest = asyncio.run(
                self.routes._si_write_upload("malguard_stream_", upload)
            )
        try:
            self.assertEqual(safe_name, "fixture.exe")
            self.assertEqual(size, len(payload))
            self.assertEqual(digest, hashlib.sha256(payload).hexdigest())
            self.assertEqual(path.stat().st_size, len(payload))
            self.assertEqual(path.read_bytes(), payload)
        finally:
            self.routes._si_cleanup_temp_upload(path)

    def test_streamed_upload_size_limit_removes_partial_temp_file(self) -> None:
        from malguard.core.exceptions import FileTooLarge

        original_limit = self.routes.settings.max_upload_bytes
        self.routes.settings.max_upload_bytes = 4
        upload = _Upload("too-large.bin", b"12345")

        def create_nested_temp_dir(prefix: str) -> str:
            directory = self.temp_parent / f"{prefix}test"
            directory.mkdir()
            return str(directory)

        try:
            with mock.patch(
                "tempfile.mkdtemp", side_effect=create_nested_temp_dir
            ):
                with self.assertRaises(FileTooLarge):
                    asyncio.run(
                        self.routes._si_write_upload("malguard_rejected_", upload)
                    )
            self.assertTrue(self.temp_parent.is_dir())
            self.assertEqual(list(self.temp_parent.iterdir()), [])
        finally:
            self.routes.settings.max_upload_bytes = original_limit


if __name__ == "__main__":
    unittest.main()


    def test_yara_route_redacts_nested_ruleset_errors(self) -> None:
        self.routes._yara_scanner.scan.return_value = {
            "result": {
                "error": "YARA failed under /tmp/malguard_yara_abcd/upload.exe",
                "errors": ["/app/malguard/rules/private.yar: invalid rule"],
            },
            "evidence": [],
        }
        try:
            response, written = self._call("yara_scan", "fixture.exe", b"sample")
            self.assertEqual(response.status_code, 200)
            body = json.loads(response.body)
            serialized = json.dumps(body)
            self.assertNotIn("/tmp/malguard", serialized)
            self.assertNotIn("/app/malguard", serialized)
            self.assertIn("upload.exe", serialized)
            self.assertIn("private.yar", serialized)
            self.assertTrue(all(not path.exists() for path in written))
        finally:
            self.routes._yara_scanner.scan.return_value = {
                "evidence": [],
                "result": {},
            }
