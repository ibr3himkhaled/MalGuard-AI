"""The browser harness's own evidence, asserted so it cannot quietly lie.

Every assertion in ``scripts/verify_browser_workflows.py`` passed while three of
its screenshots were byte-identical to one another. ``analyst_history.png`` and
``auth_expiry_recovered.png`` had been captured from ``self.page`` -- the
main admin page -- because ``shot()`` ignored which page it was supposed to
photograph, and ``history_filtered.png`` had been taken at the end of a method
that left the browser on ``?page_size=99999``. So the file named for the
analyst's history showed the admin's, and the file named for a filtered view
showed a malformed bookmark.

This is the same shape of defect as the three the milestone found in the
application: the checks are green because they query the right objects, while
the artifact shipped as proof shows something else entirely. A screenshot that
does not show what its name claims is worse than no screenshot, because it is
believed.

These tests read the harness source and the checked-in evidence. They do not
drive Chrome; the run that produced the evidence did that.
"""

from __future__ import annotations

import ast
import hashlib
import json
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "verify_browser_workflows.py"
RESULT = Path(__file__).resolve().parents[2] / "docs" / "frontend" / "BROWSER_WORKFLOW_RESULT.json"
SHOTS = Path(__file__).resolve().parents[2] / "docs" / "frontend" / "screenshots"


def _source() -> str:
    return SCRIPT.read_text(encoding="utf-8")


def test_script_exists() -> None:
    assert SCRIPT.is_file(), f"{SCRIPT} is missing"


def _shot_fn() -> ast.FunctionDef:
    tree = ast.parse(_source())
    fn = next(
        (n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name == "shot"),
        None,
    )
    assert fn is not None, "Workflows.shot is gone"
    return fn


def test_shot_defaults_to_the_main_page_but_accepts_an_explicit_one() -> None:
    """`shot` must be able to photograph a page other than `self.page`."""
    fn = _shot_fn()
    params = [a.arg for a in fn.args.args]
    assert "page" in params, f"shot() cannot take a page: {params}"

    # It must fall back to self.page *and* use whatever page it is handed.
    # Checked on the AST: neither "self.page" nor "page" survives as source
    # text once the body is dumped, so a string search here proves nothing.
    attrs = {n.attr for n in ast.walk(fn) if isinstance(n, ast.Attribute)}
    assert "page" in attrs, "shot() never reads a .page attribute"
    assert "screenshot" in attrs, "shot() no longer takes a screenshot"

    names = {n.id for n in ast.walk(fn) if isinstance(n, ast.Name)}
    assert "self" in names, "shot() no longer falls back to self.page"

    # The fallback must be a real `page or self.page`, not a hard-coded page.
    ors = [n for n in ast.walk(fn) if isinstance(n, ast.BoolOp) and isinstance(n.op, ast.Or)]
    assert ors, "shot() does not fall back to the main page when none is given"


def test_every_named_shot_passes_the_page_it_names() -> None:
    """No shot may rely on the default page unless the default is the right one.

    The four navigation-only workflows (upload completed, unscored, failed,
    pending recovery) drive ``self.page`` throughout, so leaving them on the
    default is correct. Anything photographing a *second* browser page has to
    name it.
    """
    defaults_ok = {
        "upload_completed",
        "unscored",
        "failed",
        "pending_recovery",
    }
    tree = ast.parse(_source())
    calls = [
        n
        for n in ast.walk(tree)
        if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr == "shot"
    ]
    named = 0
    for call in calls:
        # The name is the only string literal in these calls; the directory is
        # `self.r.get("_shots")`, which is a call, not a literal.
        literals = [str(a.value) for a in call.args if isinstance(a, ast.Constant)]
        if not literals:
            continue
        name = literals[0]
        named += 1
        # Three positional arguments means (shots, name, page): the page is
        # named. Two means it fell back to self.page, which is only correct for
        # the workflows that drive self.page throughout.
        if len(call.args) == 2 and name not in defaults_ok:
            pytest.fail(
                f"shot {name!r} takes no page argument; it will photograph "
                f"self.page regardless of which page the check inspected"
            )
    assert named >= 7, f"only {named} named screenshot calls found; the parse is wrong"


def test_evidence_json_states_its_own_verdict() -> None:
    """A result file whose pass/fail the reader must re-derive is not evidence."""
    assert RESULT.is_file(), f"{RESULT} is missing"
    data = json.loads(RESULT.read_text(encoding="utf-8"))
    summary = data["summary"]
    assert "result" in summary, f"summary has no verdict: {sorted(summary)}"
    assert summary["result"] in {"PASS", "FAIL"}
    # The recorded verdict must agree with the evidence it is derived from,
    # or the field is decoration.
    expect = summary["failed"] == 0 and not data["page_errors"] and not data["external_requests"]
    assert (summary["result"] == "PASS") is expect


#: Screenshots that are *expected* to be byte-identical, and why. Two views can
#: legitimately render the same pixels; what cannot be acceptable is an
#: undeclared duplicate, because that is what a wrong-page capture looks like.
EXPECTED_DUPLICATES = {
    frozenset({"admin_history", "auth_expiry_recovered_history"}): (
        "session-expiry recovery re-logs in through the preserved next= URL, "
        "which is /dashboard/history, so this is the admin's history page"
    ),
}


@pytest.mark.skipif(not SHOTS.is_dir(), reason="no screenshots checked in")
def test_no_undeclared_duplicate_screenshots() -> None:
    """The defect this file exists for: three names, one image.

    ``analyst_history.png``, ``admin_history.png`` and ``auth_expiry_recovered.png``
    once shared one digest, because ``shot()`` photographed ``self.page`` whatever
    page the check had just inspected. Duplicates are allowed where the two views
    really are the same page -- but only if the test says so, with a reason.
    """
    seen: dict[str, str] = {}
    for png in sorted(SHOTS.glob("*.png")):
        digest = hashlib.sha256(png.read_bytes()).hexdigest()
        prior = seen.get(digest)
        if prior is not None:
            pair = frozenset({Path(prior).stem, png.stem})
            reason = EXPECTED_DUPLICATES.get(pair)
            assert reason is not None, (
                f"{png.name} is byte-identical to {prior} with no declared reason; "
                f"one of them does not show what its name claims"
            )
            print(f"\n  declared duplicate: {prior} == {png.name} ({reason})")
        seen[digest] = png.name


@pytest.mark.skipif(not SHOTS.is_dir(), reason="no screenshots checked in")
def test_screenshots_are_not_placeholders() -> None:
    for png in sorted(SHOTS.glob("*.png")):
        body = png.read_bytes()
        assert body[:8] == b"\x89PNG\r\n\x1a\n", f"{png.name} is not a PNG"
        # A blank full-page capture is a few KB; anything under 20 KB is a
        # stub, an error page, or an empty frame.
        assert len(body) > 20_000, f"{png.name} is only {len(body)} bytes"
