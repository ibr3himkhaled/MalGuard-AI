"""P5 safe end-to-end demonstration through the real production pipeline.

One documented command:

    D:\\MalGuard\\.venv\\Scripts\\python.exe -X utf8 experiments\\final_release_demo\\run_demo.py

What it does
------------
Runs all 16 demonstration scenarios through the REAL production dispatch path:
the FastAPI application (``malguard.api.server.app``), the real upload
validation + persistence, the real worker/executor, the real model registry and
serving gates. No analyzer or executor is mocked. Fixtures are synthetic and
inert or real benign files; nothing is ever executed.

Scenarios
---------
 1  win32 PE (synthetic PE32)          -> win32_candidate v0.3.0
 2  win64 PE (synthetic PE32+)         -> win64_candidate v0.3.0
 3  managed .NET PE (real benign NuGet assembly) -> dotnet_candidate v0.1.0
 4  legacy .doc (synthetic CFB)        -> word_candidate v0.3.0
 5  .docx (synthetic OOXML)            -> static analysis only, ML withheld
 6  legacy .xls (synthetic CFB)        -> excel_candidate v0.3.0
 7  .xlsx (synthetic OOXML)            -> static analysis only, ML withheld
 8  legacy .ppt (synthetic CFB)        -> ppt_candidate v0.1.0
 9  .pptx (synthetic OOXML)            -> pptx_candidate v0.6.0
10  .pptm macro package (synthetic)    -> pptx_candidate v0.6.0 + macro evidence
11  ELF (synthetic ELF64)              -> elf_candidate v0.2.0
12  APK (real benign corpus file)      -> apk_candidate v0.3.0 (experimental)
13  genuine PowerShell (.ps1)          -> powershell_candidate v0.1.0 (experimental)
14  JavaScript saved as .ps1           -> static analysis only, ML withheld
15  Batch saved as .ps1                -> static analysis only, ML withheld
16  malformed/unsupported input        -> refused 422 before any analysis

Outputs
-------
    experiments/final_release_demo/demo_results.json   (machine-readable)
    experiments/final_release_demo/DEMO_SUMMARY.md     (readable)

Storage is fully isolated (temp dir / temp SQLite database, lifted rate limits,
bootstrap admin) exactly like the established test harness: production history,
the production database and the model directory are never written.
"""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import shutil
import struct
import sys
import tempfile
import time
import zipfile
from datetime import datetime, timezone
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))
sys.path.insert(0, str(REPO / "src"))

# ---------------------------------------------------------------------------
# Storage isolation BEFORE the application is imported (established pattern).
# ---------------------------------------------------------------------------
STORAGE = Path(tempfile.mkdtemp(prefix="malguard_p5_demo_"))
SESSION_DB = STORAGE / "data" / "malguard.db"
SESSION_URL = f"sqlite:///{SESSION_DB.as_posix()}"
os.environ["MALGUARD_DATA_DIR"] = str(STORAGE / "data")
os.environ["MALGUARD_UPLOAD_DIR"] = str(STORAGE / "uploads")
os.environ["MALGUARD_REPORT_DIR"] = str(STORAGE / "reports")
os.environ["MALGUARD_DATABASE_URL"] = SESSION_URL

from config.settings import settings  # noqa: E402

settings.upload_dir = str(STORAGE / "uploads")
settings.report_dir = str(STORAGE / "reports")
settings.data_dir = str(STORAGE / "data")
settings.database_url = SESSION_URL

from malguard.db.bootstrap import create_schema_if_absent  # noqa: E402
from malguard.db.session import dispose_database, use_database  # noqa: E402
from malguard.report.generator import report_generator  # noqa: E402
from malguard.security.api_tokens import api_token_store  # noqa: E402
from malguard.security.rate_limit import rate_limiter  # noqa: E402
from malguard.security.session_store import session_store  # noqa: E402
from malguard.security.user_store import user_store  # noqa: E402

report_generator.report_dir = STORAGE / "reports"
(STORAGE / "data").mkdir(parents=True, exist_ok=True)
use_database(SESSION_URL)
create_schema_if_absent()

user_store.path = STORAGE / "data" / "users.json"
session_store.path = STORAGE / "data" / "sessions.json"
api_token_store.path = STORAGE / "data" / "tokens.json"

_LIMIT_NAMES = (
    "rate_limit_per_minute",
    "login_rate_limit_per_minute",
    "upload_rate_limit_per_minute",
    "analysis_rate_limit_per_minute",
    "report_rate_limit_per_minute",
    "admin_rate_limit_per_minute",
)
_ORIGINAL_LIMITS = {name: getattr(settings, name) for name in _LIMIT_NAMES}
for name in _LIMIT_NAMES:
    setattr(settings, name, 100_000)
rate_limiter.reset()

ADMIN_USERNAME = "test-admin"
ADMIN_PASSWORD = "test-only-passphrase-not-a-real-secret"
user_store.create(ADMIN_USERNAME, ADMIN_PASSWORD, "admin")

# ---------------------------------------------------------------------------
# Fixtures: synthetic + inert, or real benign in-repo/curated files.
# ---------------------------------------------------------------------------

def build_win32_pe() -> bytes:
    """Synthetic PE32 (I386), reproduced from the validated conftest builder."""
    from tests.conftest import _build_minimal_pe

    return _build_minimal_pe()


def build_win64_pe() -> bytes:
    """Synthetic PE64 (AMD64), reproduced from the validated integration builder.

    Source: tests/integration/test_win64_in_process_integration.py
    ::_build_win64_pe (machine 34404, no CLR header).
    """
    e_lfanew = 0x80
    opt_off = e_lfanew + 4 + 20
    opt_size = 0xF0
    headers_size = 0x200
    sect_align = 0x1000
    file_align = 0x200
    sect_raw_ptr = 0x200
    sect_raw_size = 0x200

    buf = bytearray(sect_raw_ptr + sect_raw_size)
    buf[0:2] = b"MZ"
    struct.pack_into("<I", buf, 0x3C, e_lfanew)
    buf[e_lfanew : e_lfanew + 4] = b"PE\0\0"
    coff = e_lfanew + 4
    struct.pack_into("<HHIIIHH", buf, coff, 0x8664, 1, 0x60000000, 0, 0, opt_size, 0x0102)

    def w(fmt: str, off: int, *vals: int) -> None:
        struct.pack_into(fmt, buf, off, *vals)

    o = opt_off
    w("<H", o + 0, 0x20B)
    buf[o + 2] = 14
    buf[o + 3] = 0
    w("<I", o + 4, 0x200)
    w("<I", o + 8, 0x200)
    w("<I", o + 12, 0)
    w("<I", o + 16, 0x1000)
    w("<I", o + 20, 0x1000)
    w("<Q", o + 24, 0x140000000)
    w("<I", o + 32, sect_align)
    w("<I", o + 36, file_align)
    w("<H", o + 40, 6)
    w("<H", o + 42, 0)
    w("<H", o + 44, 0)
    w("<H", o + 46, 0)
    w("<H", o + 48, 6)
    w("<H", o + 50, 0)
    w("<I", o + 52, 0)
    w("<I", o + 56, sect_align * 2)
    w("<I", o + 60, headers_size)
    w("<I", o + 64, 0)
    w("<H", o + 68, 3)
    w("<H", o + 70, 0x8140)
    w("<Q", o + 72, 0x100000)
    w("<Q", o + 80, 0x1000)
    w("<Q", o + 88, 0x100000)
    w("<Q", o + 96, 0x1000)
    w("<I", o + 104, 0)
    w("<I", o + 108, 16)

    sect = opt_off + opt_size
    buf[sect : sect + 8] = b".text\0\0\0"
    w("<I", sect + 8, 0x100)
    w("<I", sect + 12, sect_align)
    w("<I", sect + 16, sect_raw_size)
    w("<I", sect + 20, sect_raw_ptr)
    w("<I", sect + 36, 0x60000020)
    for i in range(sect_raw_ptr, sect_raw_ptr + sect_raw_size, 4):
        buf[i : i + 4] = b"\x90\x90\xc3\x00"  # retired NOP/NOP/RET, never executed
    return bytes(buf)


def build_legacy_office(subtype: str) -> bytes:
    """Synthetic labelled CFB container (doc/xls/ppt) from the validated builder."""
    from tests.conftest import build_legacy_office_cfb_fixture

    return build_legacy_office_cfb_fixture(subtype)


def build_elf() -> bytes:
    """Synthetic structurally-real harmless ELF64 (machine 62)."""
    from tests.conftest import build_elf_bytes

    return build_elf_bytes()


def build_ooxml_package(family: str, *, macro: bool = False) -> bytes:
    """Synthetic inert OOXML package (P4 probe builder, slightly enriched).

    ``family`` is ``word`` | ``xl`` | ``ppt``. ``macro`` adds a ``vbaProject.bin``
    part (CFB signature + zero bytes: recognisable, inert, never parsed or run)
    and the macroEnabled main content type. For ``word`` an external hyperlink
    relationship and an embedded-object part are added so the docx evidence
    path measures external/embedded indicators.
    """
    root = {"word": "word", "xl": "xl", "ppt": "ppt"}[family]
    main = {"word": "document.xml", "xl": "workbook.xml", "ppt": "presentation.xml"}[family]
    main_ct = {
        "word": "application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml",
        "xl": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet+xml",
        "ppt": "application/vnd.openxmlformats-officedocument.presentationml.presentation+xml",
    }[family]
    macro_ct = {
        "word": "application/vnd.ms-word.document.macroEnabled.main+xml",
        "xl": "application/vnd.ms-excel.sheet.macroEnabled.main+xml",
        "ppt": "application/vnd.ms-powerpoint.presentation.macroEnabled.main+xml",
    }[family]

    body = {
        "word": "<?xml version=\"1.0\"?><w:document xmlns:w=\"http://schemas.openxmlformats.org/wordprocessingml/2006/main\"><w:body><w:p><w:r><w:t>Demo static text</w:t></w:r></w:p></w:body></w:document>",
        "xl": "<?xml version=\"1.0\"?><workbook xmlns=\"http://schemas.openxmlformats.org/spreadsheetml/2006/main\"/>",
        "ppt": "<?xml version=\"1.0\"?><p:presentation xmlns:p=\"http://schemas.openxmlformats.org/presentationml/2006/main\"/>",
    }[family]

    types = [
        '<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">',
        '<Default Extension="xml" ContentType="text/xml"/>',
        '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>',
        f'<Override PartName="/{root}/{main}" ContentType="{macro_ct if macro else main_ct}"/>',
    ]
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(f"{root}/{main}", body)
        main_rels = (
            '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/'
            f'relationships/officeDocument" Target="/{root}/{main}"/>'
        )
        if family == "word":
            # external hyperlink relationship + embedded object part: measured as
            # static evidence by the ooxml analyzer, never opened or executed
            types.append('<Default Extension="bin" ContentType="application/vnd.openxmlformats-officedocument.oleobject"/>')
            main_rels += (
                '<Relationship Id="rIdExt" Type="http://schemas.openxmlformats.org/officeDocument/2006/'
                'relationships/hyperlink" Target="https://example.invalid/" TargetMode="External"/>'
            )
            zf.writestr("word/embeddings/oleObject1.bin", b"\xd0\xcf\x11\xe0" + b"\x00" * 60)
        main_rels += "</Relationships>"
        zf.writestr(f"{root}/_rels/{main}.rels", main_rels)
        if macro:
            types.append('<Default Extension="bin" ContentType="application/vnd.ms-office.vbaProject"/>')
            zf.writestr(f"{root}/vbaProject.bin", b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\x00" * 56)
        types.append("</Types>")
        zf.writestr("[Content_Types].xml", "".join(types))
    return buf.getvalue()


def build_malformed_pdf() -> bytes:
    """Plain text with a ``.pdf`` name: no PDF signature -> refused at persist."""
    return b"this is not a PDF document, just text used by the P5 demo\n" * 4


# Real benign fixtures --------------------------------------------------------

def apk_fixture_path() -> Path:
    return REPO / "data" / "external" / "android" / "validation_corpus_v1" / "benign" / "com.philolog.hoplitekeyboard_36.apk"


def dotnet_fixture_path() -> Path:
    """Real benign managed assembly from the curated NuGet holdout corpus.

    The same file the candidate_c2 activation smoke test validated end-to-end
    (experiments/dotnet_model_improvement_2026-11-14/candidate_c_activation/
    app_smoke_isolated.py).
    """
    return Path(
        r"D:\MalGuard-ResearchData\dotnet_improvement\nuget_holdout_v2"
        r"\Newtonsoft.Json_13.0.4\net20__Newtonsoft.Json.dll"
    )


def script_fixture(name: str) -> bytes:
    return (REPO / "tests" / "fixtures" / "script_language_quality" / name).read_bytes()


# ---------------------------------------------------------------------------
# Scenario table. Expected values come from the verified production route
# inventory (sidecar truth), not from wishful claims.
# ---------------------------------------------------------------------------

FIXTURES_DIR = REPO / "experiments" / "final_release_demo" / "fixtures"

SCENARIOS: list[dict] = [
    dict(
        key="win32_pe",
        posted_name="demo_win32_native.exe",
        builder=lambda: build_win32_pe(),
        expected=dict(file_type="pe", subtype="win32", model="win32_candidate", version="0.3.0", outcome="predicted"),
        note="Synthetic PE32; ML eligible via subtype-gated pe routing.",
    ),
    dict(
        key="win64_pe",
        posted_name="demo_win64_native.exe",
        builder=lambda: build_win64_pe(),
        expected=dict(file_type="pe", subtype="win64", model="win64_candidate", version="0.3.0", outcome="predicted"),
        note="Synthetic PE32+ (AMD64); dedicated Win64 route.",
    ),
    dict(
        key="dotnet_pe",
        posted_name="demo_managed_dotnet.dll",
        builder=lambda: dotnet_fixture_path().read_bytes(),
        real_source="dotnet_fixture_path()",
        expected=dict(file_type="pe", subtype="dotnet", model="dotnet_candidate", version="0.1.0", outcome="predicted"),
        note="Real benign managed assembly (curated NuGet holdout corpus).",
    ),
    dict(
        key="legacy_doc",
        posted_name="demo_legacy_word.doc",
        builder=lambda: build_legacy_office("doc"),
        expected=dict(file_type="legacy_office", subtype=None, model="word_candidate", version="0.3.0", outcome="predicted"),
        note="Synthetic CFB container. Detector reports the legacy_office family; the .doc extension gate selects the legacy Word model.",
    ),
    dict(
        key="docx_static_only",
        posted_name="demo_ooxml_word.docx",
        builder=lambda: build_ooxml_package("word"),
        expected=dict(file_type="ooxml", subtype=None, model=None, version=None, outcome="withheld"),
        note="DOCX: static analysis only; Word OOXML is outside every active model's population (P4 decision (a)).",
    ),
    dict(
        key="legacy_xls",
        posted_name="demo_legacy_excel.xls",
        builder=lambda: build_legacy_office("xls"),
        expected=dict(file_type="legacy_office", subtype=None, model="excel_candidate", version="0.3.0", outcome="predicted"),
        note="Synthetic CFB container.",
    ),
    dict(
        key="xlsx_static_only",
        posted_name="demo_ooxml_excel.xlsx",
        builder=lambda: build_ooxml_package("xl"),
        expected=dict(file_type="ooxml", subtype=None, model=None, version=None, outcome="withheld"),
        note="XLSX: static analysis only; Excel OOXML is outside every active model's population (P4 decision (a)).",
    ),
    dict(
        key="legacy_ppt",
        posted_name="demo_legacy_powerpoint.ppt",
        builder=lambda: build_legacy_office("ppt"),
        expected=dict(file_type="legacy_office", subtype=None, model="ppt_candidate", version="0.1.0", outcome="predicted"),
        note="Synthetic CFB container. Detector reports the legacy_office family; the .ppt extension gate selects the legacy PowerPoint model.",
    ),
    dict(
        key="pptx_ml",
        posted_name="demo_ooxml_presentation.pptx",
        builder=lambda: build_ooxml_package("ppt"),
        expected=dict(file_type="ooxml", subtype=None, model="pptx_candidate", version="0.6.0", outcome="predicted"),
        note="PresentationML package scored by the dedicated PowerPoint OOXML model.",
    ),
    dict(
        key="pptm_macro",
        posted_name="demo_ooxml_macro_presentation.pptm",
        builder=lambda: build_ooxml_package("ppt", macro=True),
        expected=dict(file_type="ooxml", subtype=None, model="pptx_candidate", version="0.6.0", outcome="predicted"),
        note="Macro-enabled package: model scores it; macro parts are counted as static evidence.",
    ),
    dict(
        key="elf",
        posted_name="demo_elf_binary.elf",
        builder=lambda: build_elf(),
        expected=dict(file_type="elf", subtype=None, model="elf_candidate", version="0.2.0", outcome="predicted"),
        note="Synthetic ELF64 (machine 62).",
    ),
    dict(
        key="apk",
        posted_name="demo_android_app.apk",
        builder=lambda: apk_fixture_path().read_bytes(),
        real_source="apk_fixture_path()",
        expected=dict(file_type="apk", subtype=None, model="apk_candidate_v0.3.0", version="0.3.0", outcome="predicted"),
        note="Real benign APK from the curated validation corpus; experimental model, extended timeout (apktool). The service reports its name with the version embedded.",
        timeout=700.0,
    ),
    dict(
        key="script_genuine_ps1",
        posted_name="demo_powershell_genuine.ps1",
        builder=lambda: script_fixture("benign_powershell_admin.ps1"),
        real_source="tests/fixtures/script_language_quality/benign_powershell_admin.ps1",
        expected=dict(file_type="script", subtype=None, model="powershell_candidate_v0.1.0", version="0.1.0", outcome="predicted"),
        note="Genuine PowerShell: AI-eligible language for the experimental script candidate (service name embeds the version).",
    ),
    dict(
        key="script_js_as_ps1",
        posted_name="demo_javascript_saved_as_ps1.ps1",
        builder=lambda: script_fixture("benign_javascript_form.js"),
        real_source="tests/fixtures/script_language_quality/benign_javascript_form.js",
        expected=dict(file_type="script", subtype=None, model=None, version=None, outcome="withheld"),
        note="JavaScript content with a .ps1 name: language ineligible for the script model -> honest refusal.",
    ),
    dict(
        key="script_bat_as_ps1",
        posted_name="demo_batch_saved_as_ps1.ps1",
        builder=lambda: script_fixture("benign_batch_sysinfo.bat"),
        real_source="tests/fixtures/script_language_quality/benign_batch_sysinfo.bat",
        expected=dict(file_type="script", subtype=None, model=None, version=None, outcome="withheld"),
        note="Batch content with a .ps1 name: language ineligible for the script model -> honest refusal.",
    ),
    dict(
        key="malformed_unsupported",
        posted_name="demo_unsupported_input.pdf",
        stored_name="demo_unsupported_input.pdf.txt",
        builder=lambda: build_malformed_pdf(),
        expected=dict(file_type=None, subtype=None, model=None, version=None, outcome="refused"),
        note="Text named .pdf: no PDF signature -> refused 422 before persistence; no analysis is created. Stored with a .txt suffix because the repository forbids tracked .pdf files under experiments/; the upload name still ends in .pdf.",
    ),
]


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


# ---------------------------------------------------------------------------
# HTTP client with the real cookie + CSRF flow.
# ---------------------------------------------------------------------------

def build_client():
    from fastapi.testclient import TestClient
    from malguard.api.server import app

    SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}

    class CsrfClient(TestClient):
        """Echoes the session's CSRF token on unsafe methods (dashboard behaviour)."""

        def request(self, method: str, url: str, **kwargs):  # type: ignore[override]
            headers = dict(kwargs.pop("headers", None) or {})
            if method.upper() not in SAFE_METHODS and "X-CSRF-Token" not in headers:
                token = self.cookies.get(settings.csrf_cookie_name)
                if token:
                    headers["X-CSRF-Token"] = token
            kwargs["headers"] = headers
            return super().request(method, url, **kwargs)

    return CsrfClient(app)


def login(client) -> None:
    token = client.get("/api/v1/auth/csrf").json()["csrf_token"]
    response = client.post(
        "/api/v1/auth/login",
        json={"username": ADMIN_USERNAME, "password": ADMIN_PASSWORD},
        headers={"X-CSRF-Token": token},
    )
    assert response.status_code == 200, f"login failed: {response.status_code} {response.text}"


def wait_for_terminal(client, analysis_id: str, timeout: float):
    deadline = time.monotonic() + timeout
    last = None
    while time.monotonic() < deadline:
        response = client.get(f"/api/v1/analyze/{analysis_id}")
        if response.status_code == 200:
            last = response.json()
            if last.get("status") in ("completed", "failed"):
                return "terminal", last
        time.sleep(0.5)
    return "timeout", last


def compact_result(payload: dict) -> dict:
    """The decision-relevant slice of an AnalysisResponse."""
    evidence = payload.get("evidence") or {}
    trace = payload.get("decision_trace") or {}
    breakdown = payload.get("breakdown") or []
    macro_hits = sorted(
        {
            f.get("name", "")
            for f in breakdown
            if any(t in str(f.get("name", "")).lower() for t in ("macro", "vba"))
        }
    )
    return {
        "status": payload.get("status"),
        "verdict": payload.get("verdict"),
        "file_type": payload.get("file_type"),
        "pe_subtype": payload.get("pe_subtype"),
        "model_name": payload.get("model_name"),
        "model_version": payload.get("model_version"),
        "ml_prediction": payload.get("ml_prediction"),
        "ml_confidence": payload.get("ml_confidence"),
        "ml_error": payload.get("ml_error"),
        "feature_schema_id": payload.get("feature_schema_id"),
        "risk_score": payload.get("risk_score"),
        "is_scored": payload.get("is_scored"),
        "risk_level": payload.get("risk_level"),
        "risk_score_basis": payload.get("risk_score_basis"),
        "static_finding_count": len(breakdown),
        "macro_findings": macro_hits,
        "evidence_sections_recorded": sorted(
            k for k, v in evidence.items() if isinstance(v, dict) and v.get("recorded")
        ),
        "decision_trace_stages": len(trace.get("stages", []) or []),
        "explanation": (payload.get("explanation") or "")[:400],
        "error": payload.get("error"),
    }


def route_match(rec: dict) -> tuple[bool, dict]:
    """Compare the expected route against the observed one, field by field."""
    exp = rec["expected"]
    act = rec["actual"]
    if rec["expected"]["outcome"] == "refused":
        ok = rec["submit"]["status_code"] == 422
        detail = {
            "status_code": (rec["submit"]["status_code"] == 422),
            "refusal_error": bool(rec["submit"].get("error_detail")),
        }
        return ok and all(detail.values()), detail

    checks = {
        "file_type": (act.get("file_type") == exp["file_type"]) if act else False,
        "pe_subtype": (
            (act.get("pe_subtype") == exp["subtype"]) if act else False
        ) if exp["subtype"] else True,
        "model": (
            (act.get("model_name") == exp["model"] and (exp["version"] is None or act.get("model_version") == exp["version"]))
            if act
            else False
        ) if exp["model"] else ((act.get("model_name") in (None, "")) if act else False),
        "outcome": (
            (act.get("ml_prediction") is not None)
            if exp["outcome"] == "predicted"
            else ((act.get("ml_prediction") is None) and (act.get("ml_error") not in (None, "")))
            if act
            else False
        ),
        "completed": bool(act and act.get("status") == "completed"),
    }
    return all(checks.values()), checks


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main() -> int:
    parser = argparse.ArgumentParser(description="P5 safe end-to-end demonstration")
    parser.add_argument(
        "--outdir",
        default=str(REPO / "experiments" / "final_release_demo"),
        help="output directory (default: experiments/final_release_demo)",
    )
    args = parser.parse_args()
    outdir = Path(args.outdir)
    outdir.mkdir(parents=True, exist_ok=True)
    fixtures_dir = outdir / "fixtures"
    fixtures_dir.mkdir(parents=True, exist_ok=True)

    started = datetime.now(timezone.utc)
    print(f"P5 demo starting at {started.isoformat()}")
    print(f"isolated storage: {STORAGE}")

    # Persist every fixture for verifiable SHA-256 evidence. A fixture may be
    # stored under a different name than it is uploaded with (the malformed
    # scenario must be uploaded as ".pdf" but the repository forbids tracked
    # .pdf files under experiments/, so it is stored as ".pdf.txt").
    fixture_records: dict[str, dict] = {}
    for spec in SCENARIOS:
        data = spec["builder"]()
        fx_path = fixtures_dir / spec.get("stored_name", spec["posted_name"])
        fx_path.write_bytes(data)
        fixture_records[spec["key"]] = {
            "posted_name": spec["posted_name"],
            "fixture_file": str(fx_path.relative_to(REPO)).replace("\\", "/"),
            "sha256": sha256_bytes(data),
            "size_bytes": len(data),
            "synthetic": spec.get("real_source") is None,
            "real_source": spec.get("real_source"),
            "expected_route": spec["expected"],
            "note": spec["note"],
        }
        print(f"fixture {spec['key']}: {len(data)} bytes  sha256={fixture_records[spec['key']]['sha256'][:16]}…")

    results: list[dict] = []
    client_cm = build_client()
    with client_cm as client:
        login(client)
        print("authenticated (real login endpoint)\n")

        for spec in SCENARIOS:
            key = spec["key"]
            fx = fixture_records[key]
            rec: dict = {
                "scenario": key,
                "posted_name": spec["posted_name"],
                "fixture": fx,
                "expected": spec["expected"],
                "note": spec["note"],
            }
            t0 = time.monotonic()
            try:
                data = (fixtures_dir / spec.get("stored_name", spec["posted_name"])).read_bytes()
                submit = client.post(
                    "/api/v1/analyze/analyze",
                    files={"file": (spec["posted_name"], data, "application/octet-stream")},
                )
                rec["submit"] = {
                    "status_code": submit.status_code,
                    "analysis_id": submit.json().get("analysis_id") if submit.status_code < 300 else None,
                    "error_detail": (submit.json().get("detail") if submit.status_code >= 300 else None)
                    or (submit.text[:300] if submit.status_code >= 300 else None),
                }
                if submit.status_code >= 300:
                    rec["actual"] = None
                    print(f"[{key}] refused: HTTP {submit.status_code}")
                else:
                    status, payload = wait_for_terminal(
                        client, rec["submit"]["analysis_id"], float(spec.get("timeout", 300.0))
                    )
                    if status == "timeout":
                        rec["actual"] = {"status": "timeout", "last_payload_status": (payload or {}).get("status")}
                        print(f"[{key}] TIMEOUT waiting for terminal status")
                    else:
                        rec["actual"] = compact_result(payload)
                        a = rec["actual"]
                        print(
                            f"[{key}] {a['file_type']} subtype={a['pe_subtype']} model={a['model_name']} "
                            f"v{a['model_version']} pred={a['ml_prediction']} verdict={a['verdict']}"
                        )
            except Exception as exc:  # noqa: BLE001 - record honestly, keep going
                rec["actual"] = None
                rec["scenario_error"] = f"{type(exc).__name__}: {exc}"
                print(f"[{key}] SCENARIO ERROR: {type(exc).__name__}: {exc}")
            rec["elapsed_seconds"] = round(time.monotonic() - t0, 2)
            ok, detail = route_match(rec)
            rec["route_match"] = ok
            rec["route_check"] = detail
            results.append(rec)

    matched = sum(1 for r in results if r["route_match"])
    finished = datetime.now(timezone.utc)

    summary = {
        "run_started_utc": started.isoformat(),
        "run_finished_utc": finished.isoformat(),
        "command": "python -X utf8 experiments/final_release_demo/run_demo.py",
        "python": sys.version.split()[0],
        "scenarios_total": len(results),
        "routes_matched": matched,
        "routes_mismatched": len(results) - matched,
        "per_scenario": results,
        "honesty_notes": [
            "Every fixture is synthetic and inert or a real benign file; nothing is executed by the demo or the pipeline.",
            "A 'predicted' outcome is a model inference on static features; a static-only/inconclusive result is NOT an ML prediction.",
            "APK v0.3.0 and PowerShell v0.1.0 are experimental candidates served outside the production registry.",
            "The benign predictions here do NOT measure real-world accuracy; detection rates come from the documented validation sets only.",
            "Some inert synthetic fixtures (win32, win64, legacy .xls, macro-enabled .pptm) are scored above their model's threshold and reported as malicious. That is the model's honest output on a minimal synthetic image: the demo does not treat it as a detection-accuracy claim, and real-world rates come from the documented validation sets.",
            "The macro-enabled .pptm fixture crosses the pptx v0.6.0 threshold (probability 0.9961 vs threshold 0.9959) because a vbaProject.bin part is present: an honest demonstration that macro presence is weighed, on a synthetic package.",
            "Storage is isolated to a temp directory; production history, database and model artifacts are never written.",
        ],
    }
    (outdir / "demo_results.json").write_text(json.dumps(summary, indent=1), encoding="utf-8")

    # ------------------------------------------------------------------
    # Markdown summary
    # ------------------------------------------------------------------
    lines = [
        "# P5 Safe End-to-End Demonstration — Summary",
        "",
        f"- Run started: {started.isoformat()}  |  finished: {finished.isoformat()}",
        f"- Command: `python -X utf8 experiments/final_release_demo/run_demo.py`",
        f"- Scenarios: {len(results)}  |  route matches: {matched}/{len(results)}",
        "- Pipeline: real FastAPI app → real upload validation/persistence → real worker/executor → real registry serving.",
        "- All fixtures synthetic+inert or real benign files; nothing is ever executed.",
        "",
        "| # | Scenario | Posted name | Detected type | PE subtype | Model (version) | ML outcome | Verdict | Route match |",
        "|---|----------|-------------|---------------|------------|-----------------|------------|---------|-------------|",
    ]
    for i, r in enumerate(results, 1):
        a = r.get("actual") or {}
        sub = r["submit"]
        if r["expected"]["outcome"] == "refused":
            model_cell = "—"
            outcome_cell = f"refused HTTP {sub['status_code']}"
            verdict_cell = "—"
        else:
            if a.get("ml_prediction") is not None:
                outcome_cell = f"predicted (p={a.get('ml_confidence')})"
            elif a.get("ml_error"):
                outcome_cell = "withheld: " + str(a.get("ml_error"))[:80]
            else:
                outcome_cell = "no ML result recorded"
            model_cell = (
                f"{a.get('model_name')} ({a.get('model_version')})" if a.get("model_name")
                else ("static-only / no model" if a.get("status") == "completed" else str(a.get("status")))
            )
            verdict_cell = str(a.get("verdict"))
        lines.append(
            f"| {i} | {r['scenario']} | {r['posted_name']} | {a.get('file_type', '—')} "
            f"| {a.get('pe_subtype') or '—'} | {model_cell} | {outcome_cell} | {verdict_cell} "
            f"| {'✓' if r['route_match'] else '✗ MISMATCH'} |"
        )
    lines += [
        "",
        "## Reading the results honestly",
        "",
        "- **static-only / withheld is not ML**: DOCX, XLSX, JS-as-.ps1 and Batch-as-.ps1 receive measured static evidence with the verdict remaining `inconclusive`.",
        "- **Experimental models**: APK v0.3.0 and PowerShell v0.1.0 are served as experimental candidates with disclaimers; their independent real-world validation is incomplete.",
        "- **No accuracy claim**: benign predictions on synthetic/benign fixtures say nothing about malware detection rates; see the documented validation reports for measured metrics.",
        "- Full machine-readable detail: `demo_results.json`; per-fixture SHA-256 recorded under `fixtures/`.",
    ]
    (outdir / "DEMO_SUMMARY.md").write_text("\n".join(lines), encoding="utf-8")

    print(f"\nroute matches: {matched}/{len(results)}")
    for r in results:
        if not r["route_match"]:
            print(f"  MISMATCH {r['scenario']}: expected={r['expected']} actual={(r.get('actual') or {}).get('status') if r.get('actual') else r.get('scenario_error')}")

    # Teardown: drain, release the engine, restore settings/env (best effort).
    try:
        from malguard.execution.executor import analysis_executor

        deadline = time.monotonic() + 120.0
        while analysis_executor.in_flight > 0 and time.monotonic() < deadline:
            time.sleep(0.05)
        dispose_database()
    except Exception:  # noqa: BLE001 - teardown must never mask results
        pass
    for name, value in _ORIGINAL_LIMITS.items():
        setattr(settings, name, value)
    rate_limiter.reset()

    shutil.rmtree(STORAGE, ignore_errors=True)
    print(f"outputs: {outdir / 'demo_results.json'} and {outdir / 'DEMO_SUMMARY.md'}")
    return 0 if matched == len(results) else 1


if __name__ == "__main__":
    sys.exit(main())
