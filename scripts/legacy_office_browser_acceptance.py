"""Acceptance: legacy Office files (.doc/.xls/.ppt) through the real workflow.

Real valid legacy-format documents (converted locally with the installed
Microsoft Office suite's own SaveAs filters from harmless self-authored
content) are carried through the actual application -- login form, upload
screen, real file selection, submission, progress, result detail page,
history -- by disposable headless Chrome driven over the DevTools Protocol.
The browser harness primitives (page driver, disposable uvicorn instance,
fixture-seeded scratch store, login flow, per-case recorder, terminal-state
truth re-poll) come from ``scripts/live_gui_acceptance.py`` and the OOXML
acceptance script; this module defines only the legacy sample set, the
negative controls and the legacy-specific page assertions.

Nothing sensitive is committed: samples, screenshots, the Chrome profile and
the scratch data store live in external scratch directories. Every Office
document is treated as untrusted input and is only ever *parsed* by name;
no sample is executed, opened in Word/Excel/PowerPoint during the run, or
rendered as a document. Converted samples were produced from harmless local
content before the run and are never reopened.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from scripts.live_gui_acceptance import (  # noqa: E402
    _INNER_TEXT,
    Browser,
    _leak_scan,
    _login,
    _prepare_instance,
    _run_case,
    _sensitive_markers,
    _sha256,
    _stable_facts,
)
from scripts.ooxml_browser_acceptance import _terminal_truth  # noqa: E402
from scripts.verify_browser_workflows import _free_port, _wait_for_health  # noqa: E402

#: Scratch root for this acceptance (outside the repository).
BASE_DIR = Path("E:/MalGuard-data/legacy_office_acceptance")

#: The pre-generated corpus (MS Office SaveAs conversion of harmless content).
GENERATED_DIR = BASE_DIR / "run-20261019-041955" / "samples"

#: id, label, sample key, expected detected family, expected terminal path
CASE_SPECS: tuple[tuple[str, str, str, str, str], ...] = (
    ("L1", "generated DOC (MS Word SaveAs 97-2003)", "doc",
     "legacy_office", "legacy-static-path"),
    ("L2", "generated XLS (MS Excel SaveAs 97-2003)", "xls",
     "legacy_office", "legacy-static-path"),
    ("L3", "generated PPT (MS PowerPoint SaveAs 97-2003)", "ppt",
     "legacy_office", "legacy-static-path"),
    ("N1", "plain text named .doc", "text_doc",
     "rejected", "rejected-before-inference"),
    ("N2", "empty file named .xls", "empty_xls",
     "rejected", "rejected-before-inference"),
    ("N3", "truncated CFB named .doc", "truncated_doc",
     "rejected", "rejected-before-inference"),
    ("N4", "valid CFB without Office markers named .doc", "unknown_cfb_doc",
     "rejected", "rejected-before-inference"),
    ("N5", "conflicting Office markers named .doc", "conflict_doc",
     "legacy_office", "legacy-static-path"),
    ("N6", "real PDF renamed .doc (content decides)", "pdf_renamed_doc",
     "pdf", "production-ml-path"),
    ("N7", "unsupported extension", "mystery_xyz",
     "rejected", "rejected-before-inference"),
)

_LEGACY_PAGE_MARKERS = """(() => {
    const text = document.body.innerText;
    return {
        legacy_format_shown: text.indexOf('LEGACY_OFFICE') >= 0,
        static_rule_engine: text.indexOf('rule-based risk engine only.') >= 0,
        static_indicators_basis: text.indexOf('static analysis indicators') >= 0,
        no_model_verdict_block:
            text.indexOf('No model verdict for this file.') >= 0,
        vba_not_a_verdict:
            text.indexOf('not a verdict of malicious behaviour') >= 0,
    };
})()"""

HISTORY_ROWS_JS = (
    "Array.from("
    "document.querySelectorAll('a[href*=\"/dashboard/analysis/\"]'))"
    ".map(a => ({text: a.innerText.trim(), href: a.getAttribute('href')}))"
)

#: The three files whose presence in history is required, name-prefix shared.
GENERIC_PREFIXES = ("mg-legacy.doc", "mg-legacy.xls", "mg-legacy.ppt")


# --------------------------------------------------------------------- samples


def _prepare_samples(sample_dir: Path) -> dict[str, dict[str, Any]]:
    """Map the pre-generated corpus plus locally built controls into cases."""
    sample_dir.mkdir(parents=True, exist_ok=True)
    samples: dict[str, dict[str, Any]] = {}

    def keep(key: str, name: str, provenance: str, source: Path | None, build=None) -> None:
        target = sample_dir / name
        if source is not None:
            shutil.copyfile(source, target)
        else:
            build(target)
        samples[key] = {
            "available": True,
            "file_name": name,
            "sha256": _sha256(target),
            "bytes": target.stat().st_size,
            "path": target,
            "sample_origin": provenance,
        }

    keep("doc", "mg-legacy.doc", "ms_word_saveas_generated",
         GENERATED_DIR / "malguard-format-validation.doc")
    keep("xls", "mg-legacy.xls", "ms_excel_saveas_generated",
         GENERATED_DIR / "malguard-format-validation.xls")
    keep("ppt", "mg-legacy.ppt", "ms_powerpoint_saveas_generated",
         GENERATED_DIR / "malguard-format-validation.ppt")

    keep("text_doc", "notes.doc", "locally_built_masquerade_control",
         None, lambda p: p.write_text("plain text, not a document\n"))
    keep("empty_xls", "empty.xls", "empty_file_control",
         None, lambda p: p.write_bytes(b""))
    keep("truncated_doc", "truncated.doc", "truncated_cfb_control",
         None, lambda p: p.write_bytes(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\x00" * 20))
    keep("unknown_cfb_doc", "unknown-cfb.doc", "synthetic_unknown_cfb_fixture",
         None, lambda p: _write_cfb(p, (("SummaryInformation", 2),)))
    keep("conflict_doc", "conflicting-cfb.doc", "synthetic_conflicting_cfb_fixture",
         None, lambda p: _write_cfb(p, (("WordDocument", 2), ("PowerPoint Document", 2))))

    def build_pdf_renamed_doc(path: Path) -> None:
        # Real PDF bytes under a lying .doc name: content detection must win
        # (rule 1 -- magic decides the family, not the extension).
        staged = Path("E:/MalGuard-data/real_file_validation/samples/0001-pdf.pdf")
        if not staged.is_file():
            raise FileNotFoundError("staged real PDF sample not available")
        shutil.copyfile(staged, path)

    keep("pdf_renamed_doc", "pdf-renamed.doc", "existing_local_file_renamed",
         None, build_pdf_renamed_doc)
    keep("mystery_xyz", "mystery.xyz", "unsupported_extension_control",
         None, lambda p: p.write_text("plain text, unknown type\n"))
    return samples


def _write_cfb(path: Path, entries: tuple[tuple[str, int], ...]) -> None:
    """Minimal synthetic CFB (labelled by provenance) for the control cases.

    Same deterministic layout as ``tests.conftest.build_legacy_office_cfb``:
    header, one FAT sector, chained directory sectors with entry names only.
    """
    import struct

    header = bytearray(512)
    header[0:8] = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
    struct.pack_into("<H", header, 30, 9)
    struct.pack_into("<I", header, 44, 1)
    struct.pack_into("<I", header, 48, 1)
    struct.pack_into("<I", header, 76, 0)
    dir_sectors = (1 + len(entries) + 3) // 4
    fat = bytearray(512)
    for index in range(128):
        struct.pack_into("<I", fat, 4 * index, 0xFFFFFFFF)
    struct.pack_into("<I", fat, 0, 0xFFFFFFFD)
    directory = bytearray(dir_sectors * 512)
    for ds in range(dir_sectors):
        chain = 1 + ds
        struct.pack_into(
            "<I", fat, 4 * chain,
            0xFFFFFFFE if ds == dir_sectors - 1 else chain + 1,
        )

    def put(slot: int, name: str, otype: int) -> None:
        enc = name.encode("utf-16-le") + b"\x00\x00"
        base = slot * 128
        directory[base : base + len(enc)] = enc
        struct.pack_into("<H", directory, base + 64, len(enc))
        directory[base + 66] = otype
        struct.pack_into("<I", directory, base + 116, 0xFFFFFFFE)

    put(0, "Root Entry", 5)
    slot = 1
    for name, otype in entries:
        put(slot, name, otype)
        slot += 1
    path.write_bytes(bytes(header) + bytes(fat) + bytes(directory))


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
            if verdict.file_type == "legacy_office":
                from malguard.analyzers.legacy_office.features import (
                    extract_legacy_office_features,
                )

                features = extract_legacy_office_features(path)
                entry["subtype"] = features.get("legacy_subtype")
                entry["analysis_mode"] = features.get("analysis_mode")
                entry["has_vba_project"] = features.get("has_vba_project")
                entry["embedded_object_count"] = features.get("embedded_object_count")
            results[key] = entry
        except Exception as exc:  # noqa: BLE001 - recorded, never raised
            results[key] = {"detector_family": f"error: {type(exc).__name__}: {exc}"[:120]}
    return results


# ------------------------------------------------------------------------ run


async def _visit_history(page, base: str, shots_dir: Path, markers) -> dict[str, Any]:
    """History rows for this run and a detail page reachable from one row."""
    await page.goto(f"{base}/dashboard/history")
    rows = await page.evaluate(HISTORY_ROWS_JS)
    outcome: dict[str, Any] = {
        "history_rows_total": len(rows),
        "row_names": sorted({r["text"] for r in rows if r["text"]})
        [:60],
    }
    blob = " ".join(r["text"] for r in rows)
    outcome["generated_names_in_history"] = {
        prefix: any(r["text"].startswith(prefix) for r in rows) for prefix in GENERIC_PREFIXES
    }
    outcome["rejected_files_absent"] = {
        name: (name not in blob)
        for name in ("notes.doc", "empty.xls", "truncated.doc",
                     "unknown-cfb.doc", "mystery.xyz")
    }
    row = next((r for r in rows if r["text"].startswith("mg-legacy")), None)
    if row:
        click = (
            "Array.from(document.querySelectorAll("
            "'a[href*=\"/dashboard/analysis/\"]'))"
            ".find(a => a.innerText.trim().indexOf('mg-legacy') === 0).click()"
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
            "leaked_sensitive_content": _leak_scan(
                (await page.evaluate(_INNER_TEXT)) or "", markers
            ),
        }
        await page.screenshot(shots_dir / "legacy-detail-from-history.png")
    return outcome


async def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=8855)
    parser.add_argument(
        "--output", default="experiments/legacy_office_browser_acceptance.json"
    )
    args = parser.parse_args()

    stamp = time.strftime("%Y%m%dT%H%M%S")
    run_dir = BASE_DIR / f"browser-run-{stamp}"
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
            try:
                case_record["legacy_page_markers"] = await page.evaluate(
                    _LEGACY_PAGE_MARKERS
                )
            except Exception:  # noqa: BLE001 - page may be mid-state on a rejection
                case_record["legacy_page_markers"] = None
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
    print(f"[legacy] login            : {login.get('status')}")
    for case in record["cases"]:
        line = f"[legacy] {case['id']:4} {case['label'][:40]:40} -> {case['status']}"
        if case.get("detected_file_type"):
            line += f"  detected={case['detected_file_type']!r}"
        if case.get("failure"):
            line += f"  | {case['failure'][:90]}"
        print(line)
    history = record["support"].get("history_and_detail", {})
    print(f"[legacy] history rows     : {history.get('history_rows_total')}")
    print(
        f"[legacy] health after     : {record['support'].get('health_after', {}).get('status')}"
    )


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))

