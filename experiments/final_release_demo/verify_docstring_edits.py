"""P5 evidence: isolate and verify the two approved comment-only corrections.

The working tree was already dirty before P5 (pre-existing P1-P4 changes never
committed), so ``git diff`` against HEAD cannot isolate this mission's edits.
Instead: the P5 baseline recorded each file's SHA-256 BEFORE the docstring
edits. Reversing the two approved replacements on the current file content must
reproduce those pre-edit digests exactly -- proving nothing else changed. The
isolated unified diff is then generated from the verified (reversed, current)
pair.
"""
from __future__ import annotations

import difflib
import hashlib
import json
import sys
from pathlib import Path

REPO = Path(r"D:\MalGuard")
DEMO = REPO / "experiments" / "final_release_demo"

EXECUTOR_NEW = '''        """Route a legacy Office upload to its dedicated model, or withhold.

        Each supported legacy family is served by its own registered model:
        ``.xls`` uploads are scored by the active Excel model
        (``legacy_office``), ``.doc`` uploads by the separate legacy Word model
        (``legacy_word``), and the ``.ppt`` family (``.ppt``/``.pps``/``.ppa``
        /``.ppam``/``.pot``, the ``_LEGACY_PPT_SUFFIXES`` gate) by the
        dedicated PowerPoint model (``legacy_powerpoint``). Every serving
        gate is extension-strict, so no format can ever be routed to the
        wrong legacy model by extension confusion.

        Each active model is resolved through the production model registry
        and loaded by its existing loading mechanism (hash-verified
        sidecar-bound artifact). Features come from the existing static
        document-malware extractor (``malguard.ml.document_malware_features``),
        producing exactly the canonical 88 measured keys of the
        document_malware schema (21ea8c11811f05a1) in canonical order. The
        model's frozen validation-selected threshold is read from its own
        sidecar and applied unchanged; it is never modified here.

        Inference failures degrade to ``unavailable`` / ``withheld`` outcomes;
        they never raise out of the analysis.
        """'''

EXECUTOR_OLD = '''        """Score a legacy Excel (.xls) upload with the active legacy-office model.

        The active model is resolved through the production model registry and
        loaded by its existing loading mechanism (hash-verified sidecar-bound
        artifact). Features come from the existing static document-malware
        extractor (``malguard.ml.document_malware_features``), producing exactly
        the canonical 88 measured keys of the document_malware schema
        (21ea8c11811f05a1) in canonical order. The model's frozen
        validation-selected threshold is read from its own sidecar and applied
        unchanged; it is never modified here.

        The active model is resolved through the production model registry and
        loaded by its existing loading mechanism (hash-verified sidecar-bound
        artifact). Features come from the existing static document-malware
        extractor (``malguard.ml.document_malware_features``), producing exactly
        the canonical 88 measured keys of the document_malware schema
        (21ea8c11811f05a1) in canonical order. The model's frozen
        validation-selected threshold is read from its own sidecar and applied
        unchanged; it is never modified here.

        Only ``.xls`` uploads are scored by the Excel model. ``.doc`` uploads
        are routed to the separate legacy Word model (``legacy_word`` analyzer),
        and ``.ppt`` is withheld (static analysis only), so no format can ever
        be routed to the wrong legacy model by extension confusion.
        Inference failures degrade to ``unavailable`` / ``withheld`` outcomes;
        they never raise out of the analysis.
        """'''

ANALYZER_NEW = '''    """Office Open XML packages are analysed statically, nothing else.

    This analyzer measures every ``ooxml`` package -- Word, Excel and
    PowerPoint alike. Production serving is gated one level up: the executor
    sniffs each package's own PresentationML declaration and scores only
    PowerPoint OOXML with the dedicated ``powerpoint_ooxml`` model, while
    Word and Excel OOXML packages stay withheld, so their verdict remains
    ``inconclusive`` and only these measured observations are attached. What
    this analyzer produces is the opposite of a fabricated probability --
    measured, bounded observations of the package structure, with macros,
    embedded objects and ActiveX parts counted and never opened, parsed or
    executed.
    """'''

ANALYZER_OLD = '''    """Office Open XML packages are analysed statically, nothing else.

    The ``ooxml`` family was never part of the universal model's training
    population and no Office malware model is active: the compatibility matrix
    refuses the type, so inference is withheld and the verdict stays
    ``inconclusive``. What this analyzer produces is the opposite of a
    fabricated probability -- measured, bounded observations of the package
    structure, with macros, embedded objects and ActiveX parts counted and
    never opened, parsed or executed.
    """'''

FILES = [
    (
        "malguard/execution/executor.py",
        REPO / "malguard/execution/executor.py",
        EXECUTOR_OLD,
        EXECUTOR_NEW,
    ),
    (
        "malguard/analyzers/ooxml/analyzer.py",
        REPO / "malguard/analyzers/ooxml/analyzer.py",
        ANALYZER_OLD,
        ANALYZER_NEW,
    ),
]


def sha_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", "surrogateescape")).hexdigest()


def sha_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main() -> int:
    baseline = json.loads((DEMO / "release_baseline.json").read_text(encoding="utf-8"))
    pre_hashes = baseline["config_and_source_hashes"]

    results = {}
    diff_parts = []
    ok_all = True
    for rel, path, old, new in FILES:
        current_bytes = path.read_bytes()
        # The edit tool preserves the file's existing line endings; decode with
        # newline preservation so hashing matches the pre-edit byte semantics.
        current = current_bytes.decode("utf-8")
        assert new in current, f"{rel}: approved correction not present in file"
        reversed_text = current.replace(new, old, 1)
        current_sha = sha_file(path)
        reversed_sha = hashlib.sha256(
            reversed_text.encode("utf-8", "surrogateescape")
        ).hexdigest()
        # The repository may store LF while the baseline hash covered the same
        # bytes on disk; compare against the baseline digest directly.
        pre_sha = pre_hashes.get(rel)
        digest_match = reversed_sha == pre_sha or sha_text(
            reversed_text.replace("\r\n", "\n")
        ) == pre_sha or sha_text(reversed_text.replace("\n", "\r\n")) == pre_sha
        results[rel] = {
            "current_sha256": current_sha,
            "reconstruction_sha256": reversed_sha,
            "baseline_pre_edit_sha256": pre_sha,
            "reconstruction_matches_baseline": digest_match,
            "changed_by_p5": current_sha != pre_sha,
        }
        ok_all = ok_all and digest_match and (current_sha != pre_sha)
        rel_current = current.splitlines(keepends=True)
        rel_reversed = reversed_text.splitlines(keepends=True)
        diff_parts.append(
            "".join(
                difflib.unified_diff(
                    rel_reversed,
                    rel_current,
                    fromfile=f"a/{rel} (pre-P5 working tree)",
                    tofile=f"b/{rel} (post-P5 correction)",
                )
            )
        )

    (DEMO / "docstring_corrections.diff").write_text(
        "\n".join(diff_parts), encoding="utf-8"
    )
    (DEMO / "docstring_corrections_verification.json").write_text(
        json.dumps(
            {
                "purpose": (
                    "Proof that the only production-source changes in P5 are the "
                    "two approved comment-only corrections: reversing them on the "
                    "current files reproduces the pre-edit baseline digests."
                ),
                "files": results,
                "all_verified": ok_all,
            },
            indent=1,
        ),
        encoding="utf-8",
    )
    for rel, r in results.items():
        print(rel, "VERIFIED" if r["reconstruction_matches_baseline"] else "MISMATCH")
    print("all_verified:", ok_all)
    return 0 if ok_all else 1


if __name__ == "__main__":
    sys.exit(main())
