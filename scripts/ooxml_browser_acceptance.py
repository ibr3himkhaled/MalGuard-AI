"""Acceptance: real OOXML files through the actual MalGuard browser workflow.

Valid standard Office documents (built with the installed Office libraries)
are carried through the real application -- login form, upload screen, real
file selection, submission, progress, result detail page, history -- by
disposable headless Chrome driven over the DevTools Protocol. The browser
harness primitives (page driver, disposable uvicorn instance, fixture-seeded
scratch data store, login flow, per-case recorder, leak scan) come from
``scripts/live_gui_acceptance.py``; this module defines only the OOXML sample
set, the negative controls and the OOXML-specific page assertions.

Nothing sensitive is committed: samples, screenshots, the Chrome profile and
the scratch data store live in an external scratch directory. Every Office
document is treated as untrusted input and is only ever *parsed*; no sample is
executed, opened in Word/Excel/PowerPoint, or rendered as a document.
"""

from __future__ import annotations

import argparse
import asyncio
import io
import json
import shutil
import subprocess
import sys
import time
import zipfile
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from scripts.live_gui_acceptance import (  # noqa: E402
    _INNER_TEXT,
    Browser,
    _login,
    _prepare_instance,
    _presentational_issue,
    _run_case,
    _sensitive_markers,
    _sha256,
    _stable_facts,
)
from scripts.verify_browser_workflows import _free_port, _wait_for_health  # noqa: E402

#: Scratch root for this acceptance (outside the repository).
BASE_DIR = Path("E:/MalGuard-data/ooxml_real_file_acceptance")

#: id, label, sample key, expected detected family, expected terminal path
CASE_SPECS: tuple[tuple[str, str, str, str, str], ...] = (
    ("O1", "generated DOCX (library-built)", "docx",
     "ooxml", "ooxml-static-path"),
    ("O2", "generated XLSX (library-built)", "xlsx",
     "ooxml", "ooxml-static-path"),
    ("O3", "generated PPTX (library-built)", "pptx",
     "ooxml", "ooxml-static-path"),
    ("O4", "synthetic macro fixture DOCM (labelled)", "docm_fixture",
     "ooxml", "ooxml-static-path"),
    ("N1", "generic ZIP renamed .docx", "zip_renamed_docx",
     "archive", "archive-static-path"),
    ("N2", "empty file named .docx", "empty_docx",
     "rejected", "rejected-before-inference"),
    ("N3", "malformed OOXML named .docx", "malformed_docx",
     "archive", "archive-static-path"),
    ("N4", "valid DOCX renamed .pdf (content decides)", "docx_renamed_pdf",
     "archive", "archive-static-path"),
    ("N5", "valid PDF content named .docx", "pdf_renamed_docx",
     "pdf", "production-ml-path"),
    ("N6", "unsupported extension", "mystery_xyz",
     "rejected", "rejected-before-inference"),
)

_OOXML_PAGE_MARKERS = """(() => {
    const text = document.body.innerText;
    return {
        static_rule_engine: text.indexOf('rule-based risk engine only.') >= 0,
        static_indicators_basis: text.indexOf('static analysis indicators') >= 0,
        no_model_verdict_block:
            text.indexOf('No model verdict for this file.') >= 0,
        vba_factor_shown: text.indexOf('Office Macro Project (VBA)') >= 0,
        vba_not_a_verdict:
            text.indexOf('not a verdict of malicious behaviour') >= 0,
    };
})()"""

HISTORY_ROWS_JS = (
    "Array.from("
    "document.querySelectorAll('a[href*=\"/dashboard/analysis/\"]'))"
    ".map(a => ({text: a.innerText.trim(), href: a.getAttribute('href')}))"
)

SAMPLE_TEXT = (
    "MalGuard AI acceptance sample: ordinary Office content, generated locally."
)


# --------------------------------------------------------------------- samples


def _generate_docx(path: Path) -> None:
    import docx  # python-docx

    document = docx.Document()
    document.add_paragraph(SAMPLE_TEXT)
    document.save(str(path))


def _generate_xlsx(path: Path) -> None:
    import openpyxl

    workbook = openpyxl.Workbook()
    sheet = workbook.active
    sheet.title = "acceptance"
    sheet["A1"] = "sample_id"
    sheet["B1"] = "note"
    sheet["A2"] = "mg-xlsx-acceptance"
    sheet["B2"] = SAMPLE_TEXT
    workbook.save(str(path))


def _generate_pptx(path: Path) -> None:
    from pptx import Presentation
    from pptx.util import Inches

    deck = Presentation()
    slide = deck.slides.add_slide(deck.slide_layouts[1])
    slide.shapes.title.top = Inches(0.5)
    slide.shapes.title.text = "MalGuard AI acceptance"
    slide.placeholders[1].text = SAMPLE_TEXT
    deck.save(str(path))


def _prepare_samples(sample_dir: Path) -> dict[str, dict[str, Any]]:
    """Create this run's samples from scratch; record identity, never paths."""
    sample_dir.mkdir(parents=True, exist_ok=True)
    samples: dict[str, dict[str, Any]] = {}

    def keep(key: str, name: str, provenance: str, build) -> None:
        path = sample_dir / name
        build(path)
        samples[key] = {
            "available": True,
            "file_name": name,
            "sha256": _sha256(path),
            "bytes": path.stat().st_size,
            "path": path,
            "sample_origin": provenance,
        }

    keep("docx", "mg-intro.docx", "generated_with_office_library", _generate_docx)
    keep("xlsx", "mg-sheet.xlsx", "generated_with_office_library", _generate_xlsx)
    keep("pptx", "mg-deck.pptx", "generated_with_office_library", _generate_pptx)

    def build_docm_fixture(path: Path) -> None:
        """Labelled synthetic fixture: a macro-enabled package shell."""
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as archive:
            archive.writestr(
                "[Content_Types].xml",
                '<?xml version="1.0"?><Types><Override PartName="/word/document.xml" '
                'ContentType="application/vnd.ms-word.document.macroEnabled.12"/></Types>',
            )
            archive.writestr("word/document.xml", '<?xml version="1.0"?><w:document/>')
            archive.writestr(
                "word/vbaProject.bin",
                b"SYNTHETIC FIXTURE: inert vbaProject stand-in; never executed",
            )
        path.write_bytes(buffer.getvalue())

    keep("docm_fixture", "mg-fixture.docm", "synthetic_structural_fixture",
         build_docm_fixture)

    def build_zip_renamed_docx(path: Path) -> None:
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as archive:
            archive.writestr("notes.txt", "plain archive contents\n")
            archive.writestr("a.csv", "1,2,3\n")
        path.write_bytes(buffer.getvalue())

    keep("zip_renamed_docx", "zip-renamed.docx", "locally_built_zip",
         build_zip_renamed_docx)
    keep("empty_docx", "empty.docx", "empty_file_control",
         lambda path: path.write_bytes(b""))

    def build_malformed_docx(path: Path) -> None:
        path.write_bytes(b"PK\x03\x04" + b"\xff" * 80)

    keep("malformed_docx", "malformed.docx", "corrupt_zip_control",
         build_malformed_docx)

    def build_docx_renamed_pdf(path: Path) -> None:
        # Generated DOCX bytes under a .pdf name: content decides, not the
        # extension. A ZIP container is a valid archive family member, so the
        # package is analysed as an archive -- never claimed to be a PDF.
        shutil.copyfile(sample_dir / "mg-intro.docx", path)

    keep("docx_renamed_pdf", "renamed.pdf", "generated_content_mislabeled",
         build_docx_renamed_pdf)

    def build_pdf_renamed_docx(path: Path) -> None:
        # Real PDF bytes under a lying .docx name: content detection must win
        # (rule 1 -- magic decides the family, not the extension).
        staged = Path("E:/MalGuard-data/real_file_validation/samples/0001-pdf.pdf")
        if not staged.is_file():
            raise FileNotFoundError("staged real PDF sample not available")
        shutil.copyfile(staged, path)

    keep("pdf_renamed_docx", "pdf-renamed.docx", "existing_local_file_renamed",
         build_pdf_renamed_docx)

    keep("mystery_xyz", "mystery.xyz", "unsupported_extension_control",
         lambda path: path.write_bytes(b"plain text, unknown type\n"))
    return samples


def _structural_precheck(samples: dict[str, dict[str, Any]]) -> dict[str, Any]:
    """Offline static measurements backing the browser run (parse-only)."""
    from malguard.core.file_type_detector import file_type_detector

    results: dict[str, Any] = {}
    for key, sample in samples.items():
        path: Path = sample["path"]
        try:
            verdict = file_type_detector.detect_from_bytes(path.read_bytes(), path.name)
            entry: dict[str, Any] = {
                "detector_family": verdict.file_type,
                "subtype": None,
            }
            if verdict.file_type == "ooxml":
                from malguard.analyzers.ooxml.features import extract_ooxml_features

                features = extract_ooxml_features(path)
                entry["subtype"] = features.get("ooxml_subtype")
                entry["analysis_mode"] = features.get("analysis_mode")
                entry["has_vba_project"] = features.get("has_vba_project")
            results[key] = entry
        except Exception as exc:  # noqa: BLE001 - recorded, never raised
            results[key] = {"detector_family": f"error: {type(exc).__name__}: {exc}"[:120]}
    return results


# ------------------------------------------------------------------------ run


async def _visit_history(page, base: str, shots_dir: Path, markers) -> dict[str, Any]:
    """History rows for this run and the detail page reachable from one row."""
    await page.goto(f"{base}/dashboard/history")
    rows = await page.evaluate(HISTORY_ROWS_JS)
    leaked = _leak_scan_ext((await page.evaluate(_INNER_TEXT)) or "", markers)
    outcome: dict[str, Any] = {
        "history_rows_total": len(rows),
        "history_leaked_sensitive_content": leaked,
        "row_names": sorted({r["text"] for r in rows if r["text"]}),
    }
    row = next((r for r in rows if r["text"].startswith("mg-intro.docx")), None)
    if row:
        click = (
            "Array.from(document.querySelectorAll("
            "'a[href*=\"/dashboard/analysis/\"]'))"
            ".find(a => a.innerText.trim().indexOf('mg-intro.docx') === 0)"
            ".click()"
        )
        await page.evaluate(click)
        await page.wait_js(
            "(() => location.pathname.indexOf('/dashboard/analysis/') === 0 "
            "|| !!document.querySelector('[role=\"alert\"]'))()",
            timeout=30,
        )
        facts = await _stable_facts(page)
        outcome["detail_from_history"] = {
            "row": row["text"],
            "path": facts.get("path"),
            "format_line": facts.get("format"),
            "verdict_line": facts.get("verdict"),
            "model_line": facts.get("model"),
            "leaked_sensitive_content": _leak_scan_ext(
                (await page.evaluate(_INNER_TEXT)) or "", markers
            ),
        }
        await page.screenshot(shots_dir / "ooxml-detail-from-history.png")
    return outcome


def _leak_scan(text: str, markers: tuple[str, ...]) -> list[str]:
    return [marker for marker in markers if marker in text]


# alias kept for the helper name used inside _visit_history
_leak_scan_ext = _leak_scan


async def _terminal_truth(page, case_record: dict[str, Any]) -> None:
    """Replace the case's ML snapshot with the terminal API state.

    ``_run_case`` polls with ``is_scored is not None``, which a *processing*
    response already satisfies (``is_scored=False``): a slow analysis (the
    served PDF takes tens of seconds) can end the race with a pre-terminal
    body even though the rendered page is the finished one. This pass polls
    the same documented endpoint until the row is terminal and re-checks the
    page/API presentation agreement against the terminal state.
    """
    path = case_record.get("detail_path") or ""
    if not path or case_record.get("expected_path") == "rejected-before-inference":
        return
    analysis_id = path.rsplit("/", 1)[-1]
    api: dict[str, Any] | None = None
    for _ in range(60):
        candidate = await page.page_json(f"/api/v1/analyze/{analysis_id}")
        if isinstance(candidate, dict) and candidate.get("status") in (
            "completed",
            "failed",
        ):
            api = candidate
            break
        await asyncio.sleep(0.5)
    if not api:
        case_record["terminal_state_poll"] = "no terminal API state within 30s"
        return
    case_record["ml"] = {
        "is_scored": api.get("is_scored"),
        "ml_prediction": api.get("ml_prediction"),
        "ml_confidence": api.get("ml_confidence"),
        "model_name": api.get("model_name"),
        "model_version": api.get("model_version"),
        "ml_error_present": bool(api.get("ml_error")),
    }
    case_record["risk_score"] = api.get("risk_score")
    case_record["model_matches_active_universal"] = (
        api.get("model_name") == "xgboost" if api.get("model_name") else None
    )
    issue = _presentational_issue(api, case_record.get("rendered") or {})
    if issue is None:
        case_record["presentation_issue"] = None
        if case_record.get("status") == "failed" and not case_record.get("reason"):
            case_record["status"] = "passed"
            case_record["note"] = (
                "the harness's first ML snapshot was a processing-era body; "
                "the terminal API state and the rendered page agree"
            )
    else:
        case_record["presentation_issue"] = issue


async def main() -> int:  # noqa: C901 - flat case loop, readable on purpose
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=8843)
    parser.add_argument(
        "--output", default="experiments/ooxml_browser_acceptance.json"
    )
    args = parser.parse_args()

    stamp = time.strftime("%Y%m%dT%H%M%S")
    run_dir = BASE_DIR / f"run-{stamp}"
    data_dir = run_dir / "data"
    shots_dir = run_dir / "screenshots"
    data_dir.mkdir(parents=True, exist_ok=True)
    chrome_profile = run_dir / "chrome-profile"

    samples = _prepare_samples(run_dir / "samples")
    record: dict[str, Any] = {
        "started_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "browser": {
            "engine": "Google Chrome, system install",
            "protocol": "chromedevtools",
            "headless": True,
        },
        "sample_dir": "external scratch directory, outside the repository",
        "samples": {
            key: {k: v for k, v in sample.items() if k != "path"}
            for key, sample in samples.items()
        },
        "structural_precheck": _structural_precheck(samples),
        "support": {},
        "cases": [],
    }
    leak_markers = _sensitive_markers(BASE_DIR)
    port = _free_port(args.port)
    server, base, instance = _prepare_instance(port, data_dir)
    record["instance"] = {
        "entry_point": "uvicorn malguard.api.server:app (documented browser start)",
        "base_url": base,
        "data_store": "external scratch run directory, isolated from production data",
        "disposable_guards": [
            "MALGUARD_REQUIRE_DISPOSABLE_DB=1",
            "MALGUARD_REQUIRE_DISPOSABLE_STORES=1",
        ],
        "fixture_account": instance.get("fixture_admin_user"),
        "health": instance.get("health"),
    }
    browser = Browser(_free_port(9341), chrome_profile)
    browser.start()
    try:
        page = await browser.new_page()
        record["support"]["login"] = await _login(page, base, instance)
        await page.close()

        for case_id, label, sample_key, expected, expected_path in CASE_SPECS:
            case = {
                "id": case_id,
                "label": label,
                "expected_detected": expected,
                "expected_path": expected_path,
            }
            page = await browser.new_page()
            case_record = await _run_case(
                page, base, case, samples[sample_key], shots_dir, leak_markers
            )
            await _terminal_truth(page, case_record)
            # OOXML honesty markers, read on the page the case ended on (the
            # detail page for every analysed form; the upload screen for the
            # rejected controls).
            try:
                case_record["ooxml_page_markers"] = await page.evaluate(
                    _OOXML_PAGE_MARKERS
                )
            except Exception:  # noqa: BLE001 - page may be mid-state on a rejection
                case_record["ooxml_page_markers"] = None
            try:
                case_record["leaked_sensitive_content"] = _leak_scan(
                    (await page.evaluate(_INNER_TEXT)) or "", leak_markers
                )
            except Exception:  # noqa: BLE001
                pass
            record["cases"].append(case_record)
            await page.close()

        history_page = await browser.new_page()
        record["support"]["history_and_detail"] = await _visit_history(
            history_page, base, shots_dir, leak_markers
        )
        await history_page.close()
        record["support"]["health_after"] = _wait_for_health(base, timeout=20)

        row_blob = " ".join(
            record["support"]["history_and_detail"].get("row_names") or []
        )
        successful = [
            case["sample"]["file_name"]
            for case in record["cases"]
            if case["status"] == "passed" and case["expected_path"] != "rejected-before-inference"
        ]
        rejected = [
            case["sample"]["file_name"]
            for case in record["cases"]
            if case["expected_path"] == "rejected-before-inference"
        ]
        record["support"]["successful_files_in_history"] = {
            name: (name in row_blob) for name in successful
        }
        record["support"]["rejected_files_absent_from_history"] = {
            name: (name not in row_blob) for name in rejected
        }
        record["screenshots"] = {
            "location": "external scratch run directory, outside the repository",
            "count": len([p for p in shots_dir.glob("*.png")]),
        }
        record["ended_at"] = time.strftime("%Y-%m-%dT%H:%M:%S%z")
        output = Path(args.output)
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(json.dumps(record, indent=2), encoding="utf-8")
        _print_summary(record)
    finally:
        browser.stop()
        server.terminate()
        try:
            server.wait(timeout=15)
        except subprocess.TimeoutExpired:  # pragma: no cover
            server.kill()
    return 0


def _print_summary(record: dict[str, Any]) -> None:
    login = record["support"].get("login", {})
    print()
    print(f"[ooxml] login            : {login.get('status')}")
    for case in record["cases"]:
        line = f"[ooxml] {case['id']:4} {case['label']:36} -> {case['status']}"
        if case.get("detected_file_type"):
            line += f"  detected={case['detected_file_type']!r}"
        if case.get("failure"):
            line += f"  | {case['failure'][:90]}"
        print(line)
    history = record["support"].get("history_and_detail", {})
    print(f"[ooxml] history rows     : {history.get('history_rows_total')}")
    print(
        f"[ooxml] health after     : {record['support'].get('health_after', {}).get('status')}"
    )


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
