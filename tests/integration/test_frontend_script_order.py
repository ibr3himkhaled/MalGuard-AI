"""Script load order in the dashboard templates, asserted so it cannot regress.

Both bugs this file locks down were found by driving a real Chrome, not by any
existing test. They share a shape: the markup is correct, the URLs are local,
the templates render, and every assertion about *content* passes. What is wrong
is only the order in which the browser executes scripts, and nothing in a static
scan or a Node harness of ``app.js`` can see that.

* ``base.html`` used to emit ``{% block extra_scripts %}`` *before* ``app.js``.
  ``upload.html`` does ``var MG = window.MalGuard;`` at the top of its inline
  script, so ``MG`` was ``undefined`` and ``MG.recallPending()`` threw on every
  page load. The resume-a-pending-upload path was dead, silently, because the
  rest of the page still rendered.

* ``index.html`` called ``new Chart(...)`` while the document was still parsing,
  but Chart.js is loaded with ``defer`` and therefore runs *after* parsing. The
  dashboard's two charts never drew. Again silent: the tables around them had
  data, so the page looked healthy.

The assertions below are deliberately about order and about the deferral, not
about rendering, because rendering is what the browser run covers.
"""

from __future__ import annotations

import re
from pathlib import Path

TEMPLATES = Path(__file__).resolve().parents[2] / "malguard" / "dashboard" / "templates"
BASE = TEMPLATES / "base.html"
INDEX = TEMPLATES / "index.html"
UPLOAD = TEMPLATES / "upload.html"


def _source(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def _balanced_brace_block(source: str, start: int) -> str:
    """Return the ``{ ... }`` block that begins at or after ``start``.

    Slicing to the end of the file would silently swallow whatever comes after
    the function -- which is how a test ends up asserting on code it is trying to
    prove is *not* in the function.
    """
    open_at = source.index("{", start)
    depth = 0
    for pos in range(open_at, len(source)):
        char = source[pos]
        if char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0:
                return source[open_at : pos + 1]
    raise AssertionError(f"unbalanced braces starting at offset {start}")


def _js_code(source: str) -> str:
    """Strip JS comments so assertions cannot pass on prose.

    These templates carry comments explaining exactly the bugs being asserted
    against -- and a naive ``"DOMContentLoaded" in index`` check is satisfied by
    that comment even after the code is mutated to not wait for the event. The
    first version of this test had that hole; it is closed here rather than
    hoping nobody reintroduces the mutation.
    """
    without_blocks = re.sub(r"/\*.*?\*/", " ", source, flags=re.DOTALL)
    # Only strip a line comment at the start of a line, so that a "//" inside a
    # URL is left alone.
    return re.sub(r"(?m)^[ \t]*//[^\n]*$", " ", without_blocks)


class TestBaseScriptOrder:
    def test_app_js_precedes_the_page_script_block(self) -> None:
        base = _source(BASE)
        app_js = base.index("/static/js/app.js")
        extra = base.index("{% block extra_scripts %}")
        assert app_js < extra, (
            "app.js must be emitted before {% block extra_scripts %}: the page "
            "scripts in that block read window.MalGuard, and load order is not "
            "visible in either template on its own"
        )

    def test_the_ordering_carries_a_comment_explaining_why(self) -> None:
        """A bare reorder is one careless edit away from being undone.

        The reason lives next to the code so the next person editing this file
        knows it is load-bearing and not just style.
        """
        base = _source(BASE)
        window = base[: base.index("{% block extra_scripts %}")]
        assert "app.js" in window
        assert "window.MalGuard" in window, (
            "the comment explaining the ordering requirement is missing"
        )


class TestChartDeferral:
    def test_chartjs_is_still_deferred(self) -> None:
        """Pins the constraint the index.html fix works around.

        If Chart.js stops being deferred, the DOMContentLoaded wrapper in
        index.html becomes unnecessary -- harmless, but worth noticing, because
        someone may then "simplify" it back into the bug this file prevents.
        """
        base = _source(BASE)
        match = re.search(r"<script[^>]*chartjs[^>]*>", base, re.IGNORECASE)
        assert match is not None, "Chart.js is no longer loaded from base.html"
        assert "defer" in match.group(0), (
            f"Chart.js is no longer deferred: {match.group(0)} -- if this is "
            "intentional, revisit the DOMContentLoaded wrapper in index.html"
        )

    def test_chart_creation_is_guarded_against_an_undefined_chart(self) -> None:
        index = _js_code(_source(INDEX))
        assert "new Chart(" in index, "the dashboard no longer draws charts"
        assert "typeof Chart" in index, (
            "index.html must check that Chart exists before calling it; Chart.js "
            "is deferred and runs after this script is parsed"
        )

    def test_chart_creation_waits_for_the_document(self) -> None:
        index = _js_code(_source(INDEX))
        assert "DOMContentLoaded" in index, (
            "index.html must defer chart creation to DOMContentLoaded, because a "
            "deferred Chart.js has not executed while this inline script parses"
        )
        assert re.search(r"document\.addEventListener\(\s*'DOMContentLoaded'", index), (
            "DOMContentLoaded must be listened for, not merely mentioned -- a "
            "comment or an unrelated reference satisfies a bare substring check"
        )

    def test_chart_creation_is_inside_the_deferred_function(self) -> None:
        """Guarding the call site is not enough if the call still runs first.

        A `typeof Chart` check placed around a bare top-level `new Chart(...)`
        passes a grep for the guard and still renders nothing. The call has to be
        inside the function the listener invokes.
        """
        index = _source(INDEX)
        start = index.index("function renderCharts")
        body = _balanced_brace_block(index, start)

        assert "new Chart(" in body, "renderCharts does not create the charts"
        assert "DOMContentLoaded" not in body, (
            "renderCharts itself must not re-register a listener; it is called "
            "once, by the listener in the same block"
        )
        assert "typeof Chart" in body, (
            "the undefined-Chart guard belongs inside renderCharts, where the call actually happens"
        )

    def test_the_deferred_function_is_actually_invoked(self) -> None:
        """A correct function that nothing calls is the original bug again."""
        index = _js_code(_source(INDEX))
        assert "renderCharts" in index, "renderCharts is defined but never invoked"
        body = _balanced_brace_block(index, index.index("function renderCharts"))
        after = index[index.index("function renderCharts") + len(body) :]
        assert re.search(r"renderCharts\s*\(\s*\)", after), (
            "nothing calls renderCharts -- the charts would never be drawn"
        )


class TestUploadDependency:
    def test_upload_reads_malguard_from_the_global(self) -> None:
        upload = _source(UPLOAD)
        assert "window.MalGuard" in upload, (
            "upload.html no longer depends on the app.js global; if that is "
            "intentional, TestBaseScriptOrder's ordering assertion may be stale"
        )

    def test_upload_calls_through_the_alias(self) -> None:
        upload = _source(UPLOAD)
        alias = re.search(r"var MG\s*=\s*window\.MalGuard", upload)
        assert alias is not None, "upload.html lost its window.MalGuard alias"
        alias_line = upload[: alias.start()].count("\n") + 1
        first_use = upload.index("MG.")
        first_use_line = upload[:first_use].count("\n") + 1
        assert first_use_line > alias_line, (
            "upload.html uses MG before it is assigned; the alias would be "
            "undefined and every call through it throws"
        )
