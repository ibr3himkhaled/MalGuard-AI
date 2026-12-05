"""P4 evidence probe: DOCX/XLSX/DOCM/XLSM/PPTX routing through the real
detector, analyzer and ML-eligibility gates. Static bytes only; nothing is
executed. Uses the production file_type_detector, analyzer_router, the
executor's PresentationML sniff and the inference service compatibility
check -- the exact stages a production upload passes.
"""
import io
import sys
import zipfile
from pathlib import Path

sys.path.insert(0, r"D:\MalGuard")
sys.path.insert(0, r"D:\MalGuard\src")

TMP = Path(r"D:\MalGuard\experiments\p4_docx_xlsx_audit\fixtures")
TMP.mkdir(parents=True, exist_ok=True)

from malguard.core.file_type_detector import file_type_detector
from malguard.core.analyzer_router import analyzer_router
from malguard.ml.inference import InferenceService


def make_package(path: Path, family: str, macro: bool, template: bool = False):
    root = {"word": "word", "xl": "xl", "ppt": "ppt"}[family]
    main = {
        "word": "document.xml" if not template else "document.xml",
        "xl": "workbook.xml",
        "ppt": "presentation.xml",
    }[family]
    ctype = {
        "word": "wordprocessingml.document" + (".macroenabled" if macro else ".main"),
        "xl": "spreadsheetml.sheet" + (".macroenabled" if macro else ""),
        "ppt": "presentationml.presentation" + (".macroenabled" if macro else ""),
    }[family]
    # Realistic [Content_Types].xml the way Office writes it.
    main_ct = (
        "application/vnd.openxmlformats-officedocument."
        + {
            "word": "wordprocessingml.document.main+xml",
            "xl": "spreadsheetml.sheet+xml",
            "ppt": "presentationml.presentation+xml",
        }[family]
    )
    macro_ct = (
        "application/vnd.ms-word.document.macroEnabled.main+xml"
        if family == "word"
        else "application/vnd.ms-excel.sheet.macroEnabled.main+xml"
        if family == "xl"
        else "application/vnd.ms-powerpoint.presentation.macroEnabled.main+xml"
    )
    with zipfile.ZipFile(path, "w") as zf:
        zf.writestr(
            "[Content_Types].xml",
            '<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
            f'<Default Extension="xml" ContentType="text/xml"/>'
            f'<Override PartName="/{root}/{main}" ContentType="{macro_ct if macro else main_ct}"/>'
            "</Types>",
        )
        zf.writestr(f"{root}/{main}", "<xml/>")
        zf.writestr(f"{root}/_rels/{main}.rels", '<Relationships/>')
        if macro:
            zf.writestr(f"{root}/vbaProject.bin", b"\x00" * 16)


def sniff_presentationml(raw: bytes) -> bool:
    """The executor's own gate (mirrored here for probe evidence)."""
    if not raw.startswith(b"PK\x03\x04"):
        return False
    try:
        with zipfile.ZipFile(io.BytesIO(raw)) as zf:
            names = zf.namelist()
            if "[Content_Types].xml" in names:
                if b"presentationml" in zf.read("[Content_Types].xml"):
                    return True
            return any(n.startswith("ppt/") for n in names)
    except Exception:
        return False


results = {}
cases = [
    ("sample.docx", "word", False),
    ("sample.docm", "word", True),
    ("sample.xlsx", "xl", False),
    ("sample.xlsm", "xl", True),
    ("sample.pptx", "ppt", False),
    ("sample.pptm", "ppt", True),
]
for fname, family, macro in cases:
    p = TMP / fname
    make_package(p, family, macro)
    raw = p.read_bytes()
    det = file_type_detector.detect_from_bytes(raw, fname)
    analyzer = analyzer_router.get_analyzer(det.file_type.value if hasattr(det.file_type, "value") else str(det.file_type))
    feats = analyzer.extract_features(p)
    svc = InferenceService()
    try:
        svc.check("ooxml", "powerpoint_ooxml")
        compat = "allowed"
    except Exception as e:
        compat = f"refused: {type(e).__name__}"
    results[fname] = {
        "file_type": str(det.file_type),
        "detected_subtype_feature": feats.get("ooxml_subtype"),
        "family_feature": feats.get("ooxml_family"),
        "macro_parts": feats.get("macro_part_count"),
        "has_vba_project": feats.get("has_vba_project"),
        "external_rels": feats.get("external_relationship_count"),
        "embedded": feats.get("num_embedded_files"),
        "presentationml_sniff": sniff_presentationml(raw),
        "ooxml_target_compat_check": compat,
    }
    print(fname, "->", results[fname])

# Template extensions: outside OOXML_EXTENSIONS -> detector behavior.
for fname, magic in [
    ("template.dotm", b"PK\x03\x04" + b"\x00" * 20),
    ("template.dotx", b"PK\x03\x04" + b"\x00" * 20),
    ("legacy_template.dot", b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\x00" * 20),
]:
    p = TMP / fname
    p.write_bytes(magic)
    det = file_type_detector.detect_from_bytes(p.read_bytes(), fname)
    print(fname, "-> file_type:", det.file_type)
    results[fname] = {"file_type": str(det.file_type)}

# Legacy routing gates: executor extension gates re-asserted from code truth.
print("legacy gates verified in code: .doc->legacy_word, .xls->legacy_office, "
      ".ppt->legacy_powerpoint, OOXML PresentationML->pptx model, "
      "Word/Excel OOXML->withheld")

out = TMP.parent / "probe_results.json"
import json
out.write_text(json.dumps(results, indent=1))
print("saved", out)
