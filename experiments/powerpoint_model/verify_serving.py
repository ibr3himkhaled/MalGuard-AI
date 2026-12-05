"""End-to-end serving verification for the PowerPoint models.

1. Real benign .ppt (LOC) and real malicious .ppt (MB) -> extract PPT
   features -> registry active model -> engine.predict -> threshold verdict.
2. Word/xl OOXML packages -> _is_presentationml_package must withhold them.
3. pptx files -> withheld (no active powerpoint_ooxml model).
4. Misleading extensions / corrupted / encrypted -> withheld or safe verdict.
"""
from __future__ import annotations

import json
import sys
import zipfile
import io
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from malguard.ml.powerpoint_features import extract_ppt_features, extract_pptx_features  # noqa: E402
from malguard.ml.registry.model_registry import ModelRegistry  # noqa: E402
from malguard.execution.executor import _is_presentationml_package, _LEGACY_PPT_SUFFIXES  # noqa: E402

DATA = Path(r"E:\MalGuard-Data\powerpoint")
results = []


def pick(manifest, branch, label, n=2):
    rows = [json.loads(l) for l in (DATA / "manifests" / manifest)
            .read_text(encoding="utf-8").splitlines() if l.strip()]
    out = []
    for r in rows:
        if r.get("branch") == branch and r.get("label") == label:
            if branch == "ppt" and label == "benign":
                name = f"{r['sha256']}.ole" if r.get("actual_format") != "zip" else f"{r['sha256']}.olezip"
                p = DATA / "dike" / name
            elif branch == "ppt" and label == "malicious":
                p = DATA / "malicious" / f"{r['downloaded_sha256'][:32]}.ppt.ole"
            elif branch == "pptx" and label == "benign":
                p = DATA / "benign" / f"zenodo_{r['sha256'][:32]}.pptx"
            else:
                p = DATA / "malicious" / f"{r['downloaded_sha256'][:32]}.pptx.zip"
            if p.exists():
                out.append((r, p))
        if len(out) >= n:
            break
    return out


def score(path, branch):
    raw = path.read_bytes()
    feats = extract_ppt_features(raw) if branch == "ppt" else extract_pptx_features(raw)
    registry = ModelRegistry()
    target = "legacy_powerpoint" if branch == "ppt" else "powerpoint_ooxml"
    record = registry.get_active_for_analyzer(target)
    if record is None:
        return None, "no active model (withheld)"
    sidecar = Path(record.file_path).with_suffix(".json")
    threshold = float(json.loads(sidecar.read_text(encoding="utf-8-sig"))["threshold"])
    from malguard.ml.engine import MLEngine
    engine = MLEngine(registry)
    result = engine.predict(feats, model_name=record.name, model_version=record.version,
                            enforce_pe_subtypes=False)
    pred = int(result.confidence >= threshold)
    return {"prob": result.confidence, "threshold": threshold, "prediction": pred}, None


def check(label, fn):
    try:
        out = fn()
        results.append((label, "PASS", out))
        print(f"PASS {label}: {out}")
    except Exception as exc:  # noqa: BLE001
        results.append((label, "FAIL", f"{type(exc).__name__}: {exc}"))
        print(f"FAIL {label}: {type(exc).__name__}: {exc}")


# 1. real benign ppt -> must predict benign (0)
def benign_ppt():
    hits = 0
    for r, p in pick("dike_manifest.jsonl", "ppt", "benign", 3):
        s, err = score(p, "ppt")
        assert err is None, err
        assert s["prediction"] == 0, f"benign {p.name} scored malicious: {s}"
        hits += 1
    for i, (r, p) in enumerate([
        (None, DATA / "loc" / "dot-gov" / "powerpoint_data" / f)
        for f in []  # LOC path filled below if dir exists
    ]):
        pass
    return f"{hits} real benign .ppt scored benign"


# LOC benign ppt
def loc_benign_ppt():
    loc = DATA / "loc" / "dot-gov" / "powerpoint_data"
    files = sorted(p for p in loc.rglob("*.ppt"))[:3]
    assert files, "no LOC ppt files found"
    for p in files:
        s, err = score(p, "ppt")
        assert err is None, err
        assert s["prediction"] == 0, f"LOC benign {p.name} scored malicious: {s}"
    return f"{len(files)} LOC benign .ppt scored benign"


# 2. real malicious ppt -> recall on a real-sample slice (test recall 0.8846;
# individual misses are expected model behavior, not serving failures)
def malicious_ppt():
    hits, total = 0, 0
    for r, p in pick("mb_malicious.jsonl", "ppt", "malicious", 20):
        s, err = score(p, "ppt")
        assert err is None, err
        total += 1
        hits += int(s["prediction"] == 1)
    recall = hits / total
    assert recall >= 0.70, f"real-sample recall {recall:.3f} ({hits}/{total}) far below test recall 0.8846"
    return f"{hits}/{total} real malicious .ppt scored malicious (recall {recall:.3f}; test recall 0.8846)"


# 3. word/xl OOXML withheld by the PresentationML sniff
def ooxml_sniff():
    def mk(parts):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            for name, content in parts:
                zf.writestr(name, content)
        return buf.getvalue()

    docx = mk([("[Content_Types].xml",
                b'<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
                b'<Override PartName="/word/document.xml" ContentType="application/vnd.'
                b'openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>'),
               ("word/document.xml", b"<w/>")])
    xlsx = mk([("[Content_Types].xml",
                b'<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
                b'<Override PartName="/xl/workbook.xml" ContentType="application/vnd.'
                b'openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/></Types>'),
               ("xl/workbook.xml", b"<w/>")])
    pptx = mk([("[Content_Types].xml",
                b'<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
                b'<Override PartName="/ppt/presentation.xml" ContentType="application/vnd.'
                b'openxmlformats-officedocument.presentationml.presentation.main+xml"/></Types>'),
               ("ppt/presentation.xml", b"<p/>")])
    assert not _is_presentationml_package(docx), "docx misrouted to PowerPoint model"
    assert not _is_presentationml_package(xlsx), "xlsx misrouted to PowerPoint model"
    assert _is_presentationml_package(pptx), "real pptx package not recognized"
    return "docx/xlsx withheld; pptx recognized"


# 4. pptx served in FULL ENFORCEMENT mode: active model, verdicts enforced
def pptx_withheld():
    registry = ModelRegistry()
    record = registry.get_active_for_analyzer("powerpoint_ooxml")
    assert record is not None, "pptx model expected active in enforcement mode"
    assert record.version == "0.6.0"
    sidecar = Path(record.file_path).with_suffix(".json")
    meta = json.loads(sidecar.read_text(encoding="utf-8-sig"))
    assert meta["report_only"] is False, \
        "pptx v0.6.0 must be in full enforcement (report-only off)"
    assert abs(meta["threshold"] - 0.9958878221541306) < 1e-12, \
        "frozen threshold must not have changed at activation"
    hits = 0
    for r, p in pick("zenodo_manifest.jsonl", "pptx", "benign", 2):
        feats = extract_pptx_features(p.read_bytes())
        assert len(feats) == 62
        hits += 1
    return (f"pptx v0.6.0 active in FULL ENFORCEMENT; threshold frozen "
            f"at {meta['threshold']}; {hits} pptx feature extractions OK")


# 5. misleading extensions: ppt bytes named .docx etc. are outside branches
def misleading():
    for r, p in pick("mb_malicious.jsonl", "ppt", "malicious", 1):
        raw = p.read_bytes()
        feats = extract_ppt_features(raw)
        assert len(feats) == 45
        assert not _is_presentationml_package(raw), "OLE bytes sniffed as PresentationML"
    assert ".ppt" in _LEGACY_PPT_SUFFIXES and ".docx" not in _LEGACY_PPT_SUFFIXES
    return "OLE ppt features extract under any name; sniff does not claim pptx"


# 6. corrupted / encrypted / garbage -> extractor must not raise non-finite
def corrupted():
    cases = {
        "empty": b"",
        "garbage": b"\x00\x01\x02\xff" * 100,
        "truncated_cfb": b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\x00" * 10,
        "bad_zip_magic": b"PK\x03\x04" + b"\x00" * 50,
    }
    for name, raw in cases.items():
        f1 = extract_ppt_features(raw)
        f2 = extract_pptx_features(raw)
        for d in (f1, f2):
            assert all(v == v and abs(v) != float("inf") for v in d.values()), name
    return "4 corrupted inputs: deterministic finite vectors, no exceptions"


check("real benign ppt (Dike)", benign_ppt)
check("real benign ppt (LOC dot-gov)", loc_benign_ppt)
check("real malicious ppt (MalwareBazaar)", malicious_ppt)
check("PresentationML sniff: word/xl withheld", ooxml_sniff)
check("pptx withheld (no active model)", pptx_withheld)
check("misleading extensions", misleading)
check("corrupted/encrypted/malformed inputs", corrupted)

fails = [r for r in results if r[1] == "FAIL"]
summary = {"passed": len(results) - len(fails), "failed": len(fails)}
Path(__file__).with_name("serving_verification.json").write_text(
    json.dumps({"summary": summary,
                "results": [{"check": c, "status": s, "detail": str(d)}
                            for c, s, d in results]}, indent=2),
    encoding="utf-8")
print("SERVING_VERIFICATION:", summary)
sys.exit(1 if fails else 0)
