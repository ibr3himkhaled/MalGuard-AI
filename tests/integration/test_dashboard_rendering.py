"""What the dashboard says, and what it must never say.

Rendering tests usually assert that something appears. These assert two
different things, which is why they are worth having separately:

**Reachability.** A control the CSP refuses, or a file input removed from the
tab order, is not a working control however correct the markup looks. A dead
button and a missing label both pass a snapshot test.

**Honesty.** The M6 change that made a risk score optional exists because
"0/100" and "not measured" are different facts and the page was rendering them
the same way. These tests assert the *absence* of the claim, which is why they
are written as "not in" rather than "in".
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from malguard.dashboard.routes import UPLOAD_TYPE_GROUPS

TEMPLATES = Path(__file__).resolve().parents[2] / "malguard" / "dashboard" / "templates"

#: Any inline event handler attribute. CSP script-src is nonce-only with no
#: 'unsafe-inline', so the browser refuses to run these: the markup renders and
#: the control silently does nothing.
INLINE_HANDLER = re.compile(
    r"""\son(?:click|error|load|change|submit|input|mouseover|focus|blur)\s*=""", re.I
)


class TestNoInlineEventHandlers:
    """A handler the CSP blocks is a control that does not work.

    This is not a style preference. ``build_csp`` emits
    ``script-src 'self' 'nonce-...'`` with no ``'unsafe-inline'``, so every
    ``onclick=`` in a template is inert in a real browser while looking correct
    in a test. Two such controls shipped: the upload page's "remove file"
    button and the models page's admin "Activate" button.
    """

    @pytest.mark.parametrize(
        "template",
        sorted(p.name for p in TEMPLATES.glob("*.html")),
        ids=lambda name: name,
    )
    def test_no_template_uses_an_inline_handler(self, template: str) -> None:
        source = (TEMPLATES / template).read_text(encoding="utf-8")
        assert not INLINE_HANDLER.search(source), f"{template} has an inline handler"

    def test_the_policy_really_would_have_refused_them(self) -> None:
        """Guard the guard: if 'unsafe-inline' is ever added, the reason for
        removing the handlers disappears and they would come back unnoticed."""
        from malguard.security.headers import build_csp

        policy = build_csp("test-nonce")
        script_src = next(d for d in policy.split("; ") if d.startswith("script-src"))
        assert "unsafe-inline" not in script_src
        assert "'nonce-test-nonce'" in script_src


class TestTheUploadPageIsOperable:
    @pytest.fixture
    def html(self, client) -> str:
        response = client.get("/dashboard/upload")
        assert response.status_code == 200
        return response.text

    def test_the_file_input_is_labelled(self, html: str) -> None:
        """A file input with no label announces only "edit text box"."""
        assert 'for="fileInput"' in html
        assert 'id="fileInput"' in html

    def test_the_file_input_is_reachable_by_keyboard(self, html: str) -> None:
        """sr-only, not hidden.

        The input used to carry ``class="hidden"``, which is ``display: none``:
        removed from the tab order entirely. The only other way to choose a file
        was clicking a div, which no keyboard or screen-reader user can operate.
        """
        input_tag = re.search(r'<input[^>]*id="fileInput"[^>]*>', html)
        assert input_tag, "no file input"
        classes = re.search(r'class="([^"]*)"', input_tag.group(0))
        assert classes is not None
        assert "hidden" not in classes.group(1).split()
        assert "sr-only" in classes.group(1)

    def test_progress_is_announced_to_assistive_tech(self, html: str) -> None:
        """The stage text is rewritten as work advances.

        Without a live region the change is silent: a screen-reader user has no
        way to learn the analysis finished.
        """
        assert 'aria-live="polite"' in html
        assert 'role="status"' in html

    def test_the_clear_button_is_a_real_button(self, html: str) -> None:
        assert 'id="clearBtn"' in html
        assert "onclick" not in html
        # Named for assistive tech: an icon-only button otherwise announces
        # nothing at all.
        assert 'aria-label="Remove the selected file"' in html

    def test_the_submit_button_names_its_purpose_when_busy(self, html: str) -> None:
        """The spinner replaces the label, so the busy state needs a name."""
        assert 'id="btnSpinner"' in html
        assert "aria-busy" in html or "aria-live" in html

    def test_every_inline_script_carries_the_nonce(self, html: str) -> None:
        """A nonced <script> in a nonce-only policy; without it, nothing runs.

        External scripts are exempt: the policy allowlists the two CDN origins
        by host, so ``<script src=...>`` is authorised by its origin and a
        nonce on it would be inert. Only an inline block needs the nonce.
        """
        scripts = re.findall(r"<script([^>]*)>", html)
        assert scripts, "no script block on the upload page"
        for attributes in scripts:
            if "src=" in attributes:
                continue
            assert "nonce=" in attributes, attributes

    def test_the_page_never_claims_success_without_asking_the_server(self, html: str) -> None:
        """No unconditional redirect after a fixed wait.

        The old loop redirected to the result page after 120 attempts whatever
        the state, and its ``catch`` was empty, so a dropped connection and a
        finished analysis were indistinguishable.
        """
        assert "for (let i = 0; i < 120" not in html
        assert "catch (err) {}" not in html
        assert "trackAnalysis" in html


class TestTheUploadPageListsSupportedTypes:
    """The upload page shows the input types it recognises -- nothing louder.

    This list is *presentation*, deliberately decoupled from the upload
    sanitizer: ``ALL_EXTENSIONS`` (and therefore what the backend actually
    accepts) is untouched. Nothing is planned today: every listed name,
    including ``.msi``, has landed a static-analysis capability.
    """

    CHIP = re.compile(r'<span class="px-3 py-1.5 bg-surface-100[^"]*">([^<]+)</span>')

    @pytest.fixture
    def html(self, client) -> str:
        response = client.get("/dashboard/upload")
        assert response.status_code == 200
        return response.text

    def _chips(self, html: str) -> list[str]:
        return self.CHIP.findall(html)

    def test_the_section_is_named_supported_file_types(self, html: str) -> None:
        assert "Supported File Types" in html
        assert "Supported Formats" not in html

    def test_every_listed_type_renders_exactly_once(self, html: str) -> None:
        chips = self._chips(html)
        assert len(chips) == len(set(chips)), "a listed type is rendered twice"
        expected = {item for _, types in UPLOAD_TYPE_GROUPS for item in types}
        assert set(chips) == expected

    def test_every_group_heading_renders(self, html: str) -> None:
        for label, _ in UPLOAD_TYPE_GROUPS:
            assert label in html, f"group {label!r} is missing"

    def test_document_formats_are_planned_inputs(self, html: str) -> None:
        """The office/RTF/ODF/ELF/MSI names all graduated into accepted,
        analysed groups; nothing remains planned."""
        chips = set(self._chips(html))
        for graduated in (".doc", ".docx", ".rtf", ".odt", ".elf", ".so", ".msi"):
            assert graduated in chips
        assert ".pdf" in chips
        assert "Planned (not analysable yet)" not in html

    def test_msi_is_listed_with_its_accepted_extension(self, html: str) -> None:
        chips = set(self._chips(html))
        assert ".msi" in chips
        assert "Windows Installer (static analysis)" in html

    def test_elf_is_listed_with_its_accepted_extensions(self, html: str) -> None:
        chips = set(self._chips(html))
        assert {".elf", ".so"} <= chips
        assert "ELF" not in chips

    def test_the_page_does_not_claim_ml_for_every_type(self, html: str) -> None:
        lowered = html.lower()
        for claim in ("ml supported", "ai supported", "fully supported"):
            assert claim not in lowered

    def test_the_description_keeps_its_meaning(self, html: str) -> None:
        assert "Maximum file size:" in html
        assert "deleted after analysis" in html
        assert "metadata is retained in history" in html


class TestResultPagesDoNotInventMeasurements:
    """The M6 honesty rule, at the level a user reads it.

    The per-row behaviour needs a seeded row to be meaningful, so the rendered
    claims themselves are pinned in ``test_history_rendering.py`` against real
    unscored and unsupported records. What belongs here is the rule that a
    template cannot hardcode a measurement, which holds with an empty database
    too.
    """

    def test_no_template_renders_a_score_as_zero(self) -> None:
        """A hardcoded 0/100 is a measurement claim for a file never measured."""
        for template in sorted(TEMPLATES.glob("*.html")):
            source = template.read_text(encoding="utf-8")
            assert not re.search(r"risk_score[^}\n]{0,40}\bor\b\s*0\b", source), (
                f"{template.name} appears to default a risk score to zero"
            )

    def test_the_history_template_has_a_not_scored_state(self) -> None:
        """Present in the template, so an unscored row has something to show."""
        source = (TEMPLATES / "reports.html").read_text(encoding="utf-8")
        assert "Not scored" in source

    def test_the_history_template_distinguishes_no_ml_verdict(self) -> None:
        source = (TEMPLATES / "reports.html").read_text(encoding="utf-8")
        assert "No ML verdict available" in source
