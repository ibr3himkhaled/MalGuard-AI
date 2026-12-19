"""M5 security-header regression tests (SEC-13).

The G5 gate names two headers explicitly -- ``X-Content-Type-Options`` and a
Content Security Policy. These tests pin the parts of the policy that are easy to
weaken by accident, above all the absence of ``'unsafe-inline'`` in
``script-src``: a CSP that permits inline script is close to no CSP at all, and
that regression would not fail a naive "is there a CSP?" assertion.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest
from starlette.testclient import TestClient

from malguard.security.headers import build_csp, build_headers

NONCE_RE = re.compile(r"'nonce-([A-Za-z0-9_-]{16,})'")

TEMPLATES_DIR = Path(__file__).resolve().parents[3] / "malguard/dashboard/templates"

#: A ``style=`` attribute on any element. Commented-out and Jinja-interpolated
#: occurrences are still matched on purpose: the file is small and audited by
#: hand, and a false positive is a one-line fix.
STYLE_ATTR_RE = re.compile(r"<[a-zA-Z][^>]*?\sstyle\s*=", re.DOTALL)
STYLE_BLOCK_RE = re.compile(r"<style\b[^>]*>.*?</style>", re.DOTALL)


def _templates_with_inline_style_attributes() -> list[str]:
    offenders: list[str] = []
    for path in sorted(TEMPLATES_DIR.glob("*.html")):
        source = path.read_text(encoding="utf-8")
        for match in STYLE_ATTR_RE.finditer(source):
            line = source.count("\n", 0, match.start()) + 1
            offenders.append(f"{path.name}:{line}")
    return offenders


def _template_style_blocks() -> list[tuple[Path, str]]:
    blocks: list[tuple[Path, str]] = []
    for path in sorted(TEMPLATES_DIR.glob("*.html")):
        blocks.extend(
            (path, block) for block in STYLE_BLOCK_RE.findall(path.read_text(encoding="utf-8"))
        )
    return blocks


def _csp(response) -> str:
    header = response.headers.get("content-security-policy")
    assert header, "every response must carry a Content-Security-Policy"
    return header


def _directive(csp: str, name: str) -> str:
    for part in csp.split(";"):
        part = part.strip()
        if part.startswith(name + " ") or part == name:
            return part
    raise AssertionError(f"directive {name!r} missing from CSP: {csp!r}")


class TestRequiredHeaders:
    def test_nosniff_is_present(self, client: TestClient) -> None:
        response = client.get("/dashboard")
        assert response.status_code in (200, 303)
        assert response.headers["x-content-type-options"] == "nosniff"

    def test_csp_is_present_on_html(self, client: TestClient) -> None:
        csp = _csp(client.get("/login"))
        assert csp.startswith("default-src 'self'")

    def test_clickjacking_and_referrer_headers(self, client: TestClient) -> None:
        headers = client.get("/login").headers
        assert headers["x-frame-options"] == "DENY"
        assert headers["referrer-policy"] == "same-origin"
        assert "camera=()" in headers["permissions-policy"]

    def test_headers_survive_cross_origin_isolation(self, client: TestClient) -> None:
        headers = client.get("/login").headers
        assert headers["cross-origin-opener-policy"] == "same-origin"
        assert headers["cross-origin-resource-policy"] == "same-origin"


class TestCspDirectives:
    def test_object_and_base_are_locked_down(self, client: TestClient) -> None:
        csp = _csp(client.get("/login"))
        assert _directive(csp, "object-src") == "object-src 'none'"
        assert _directive(csp, "base-uri") == "base-uri 'self'"
        assert _directive(csp, "form-action") == "form-action 'self'"
        assert _directive(csp, "frame-ancestors") == "frame-ancestors 'none'"

    def test_script_src_never_permits_inline_script(self, client: TestClient) -> None:
        """The directive that actually governs XSS must stay strict."""
        script_src = _directive(_csp(client.get("/login")), "script-src")
        assert "'unsafe-inline'" not in script_src
        assert "'unsafe-eval'" not in script_src
        assert "'nonce-" in script_src

    def test_style_src_never_permits_inline_style(self, client: TestClient) -> None:
        """``style-src`` carries a nonce, so ``'unsafe-inline'`` is inert anyway.

        Keeping the literal in the header after the last inline-style attribute
        was removed was not merely dead weight: a nonce causes ``'unsafe-inline'``
        to be *ignored*, so the header advertised a permission it did not grant
        while the styles it was written for were refused. The flag
        ``STYLE_REQUIRES_UNSAFE_INLINE`` documents the last reason for it and is
        now ``False``; if that flag ever comes back, this test should fail with
        it rather than quietly match the header again.
        """
        style_src = _directive(_csp(client.get("/login")), "style-src")
        assert "'unsafe-inline'" not in style_src
        assert "'nonce-" in style_src
        assert "'self'" in style_src

    def test_no_template_carries_an_inline_style_attribute(self) -> None:
        """A ``style=`` attribute cannot render under the current CSP.

        The failure mode is silent: the element renders unstyled at its default
        width, the page still looks like a page, and the number beside the bar is
        the only thing still true. This is how the additivity and feature-
        importance bars were found to be broken. Per-row computed widths belong
        in a nonce'd ``<style>`` block, not in an attribute.
        """
        offenders = _templates_with_inline_style_attributes()
        assert offenders == [], (
            "inline style attributes are refused by the CSP: "
            f"{offenders}. Use a nonce'd <style> block, or add the class to "
            "malguard/dashboard/static/css/malguard.src.css and rebuild app.css."
        )

    def test_every_template_style_block_carries_the_nonce(self) -> None:
        """A ``<style>`` element without the nonce is refused, just as silently."""
        for path, block in _template_style_blocks():
            assert re.search(r'<style[^>]*\bnonce="[^"]+"', block), (
                f"{path}: <style> element without a nonce attribute"
            )

    def test_wildcard_is_absent_everywhere(self, client: TestClient) -> None:
        assert "*" not in _csp(client.get("/login"))

    def test_no_external_origin_is_permitted(self, client: TestClient) -> None:
        """FE-14: every frontend dependency is served from this origin.

        This is the assertion that makes the offline requirement enforceable.
        It is deliberately stronger than the old test, which asserted that the
        two CDN hosts were *present* in script-src: that test was a description
        of current state, and it would have kept passing if a *new* external
        origin were added. This one fails if any origin other than 'self' and
        the nonce appears, so adding a dependency now has to be a deliberate
        edit here.
        """
        csp = _csp(client.get("/login"))
        for directive in ("script-src", "style-src", "font-src", "img-src", "connect-src"):
            value = _directive(csp, directive)
            assert "https://" not in value, f"{directive} permits an external origin: {value}"
            assert "http://" not in value, f"{directive} permits an external origin: {value}"

    def test_the_vendored_assets_are_the_only_script_and_style_sources(
        self, client: TestClient
    ) -> None:
        """The exact directive, not just the absence of a CDN.

        Combined with test_script_src_never_permits_inline_script this pins the
        whole of script-src: 'self' plus one nonce and nothing else.
        """
        script_src = _directive(_csp(client.get("/login")), "script-src")
        match = NONCE_RE.search(script_src)
        assert match, f"script-src must advertise a nonce, got: {script_src}"
        assert script_src == f"script-src 'self' 'nonce-{match.group(1)}'"


class TestNonceBinding:
    def test_the_console_shell_has_no_inline_block_to_authorise(
        self, client: TestClient
    ) -> None:
        """The shell needs no nonce because it carries no inline code.

        While the server rendered pages this test proved the nonce reached the
        inline blocks. There are none now: the only script is the hashed module
        the build emitted, so the property worth pinning is that this stays
        true. A future inline block would need the nonce, and this fails first.
        """
        response = client.get("/login")
        csp = _csp(response)
        assert NONCE_RE.search(_directive(csp, "script-src")), "script-src must keep a nonce"
        assert "unsafe-inline" not in _directive(csp, "script-src")
        assert not re.search(r"<script(?![^>]*\bsrc=)", response.text, re.I), (
            "the console shell must not introduce an inline script"
        )

    def test_every_inline_block_is_nonced(self, client: TestClient) -> None:
        body = client.get("/login").text
        for tag in re.findall(r"<(?:script|style)(?![^>]*\bsrc=)([^>]*)>", body, re.I):
            assert "nonce=" in tag, f"inline block without a nonce: <{tag}>"

    def test_nonce_is_unpredictable_per_response(self, client: TestClient) -> None:
        first = NONCE_RE.search(_directive(_csp(client.get("/login")), "script-src"))
        second = NONCE_RE.search(_directive(_csp(client.get("/login")), "script-src"))
        assert first and second
        assert first.group(1) != second.group(1), (
            "a reused nonce would let a cached page execute a later injection"
        )

    def test_scripts_come_from_the_build_or_are_external(self, client: TestClient) -> None:
        body = client.get("/login").text
        sources = re.findall(r"<script[^>]*\bsrc=\"([^\"]+)\"", body)
        assert sources, "the console shell must load its bundle"
        for src in sources:
            assert src.startswith("/assets/") or src.startswith("https://"), src


class TestHeadersOnEveryResponseKind:
    def test_json_api_response(self, client: TestClient) -> None:
        response = client.get("/api/v1/health/live")
        assert response.headers["x-content-type-options"] == "nosniff"
        _csp(response)

    def test_authenticated_json_response(self, client: TestClient) -> None:
        response = client.get("/api/v1/auth/me")
        assert response.status_code == 200
        _csp(response)

    def test_unauthenticated_rejection_still_has_headers(
        self, anonymous_client: TestClient
    ) -> None:
        response = anonymous_client.get("/api/v1/models")
        assert response.status_code == 401
        assert response.headers["x-content-type-options"] == "nosniff"
        _csp(response)

    def test_not_found_still_has_headers(self, client: TestClient) -> None:
        response = client.get("/api/v1/does-not-exist")
        _csp(response)

    def test_policy_denial_still_has_headers(self, analyst_client: TestClient) -> None:
        """A 403 raised by the security layer, not by a route, is still covered."""
        from config.settings import settings

        response = analyst_client.post(
            "/api/v1/auth/tokens",
            json={"name": "csp-probe"},
            headers={"origin": settings.cors_origins[0]},
        )
        assert response.status_code == 403
        assert response.headers["x-content-type-options"] == "nosniff"
        _csp(response)

    def test_static_asset_response(self, client: TestClient) -> None:
        response = client.get("/static/js/app.js")
        assert response.status_code == 200
        assert response.headers["x-content-type-options"] == "nosniff"
        _csp(response)

    def test_preflight_response(self, anonymous_client: TestClient) -> None:
        from config.settings import settings

        response = anonymous_client.options(
            "/api/v1/analyze/upload",
            headers={
                "origin": settings.cors_origins[0],
                "access-control-request-method": "POST",
            },
        )
        assert response.headers["x-content-type-options"] == "nosniff"
        _csp(response)

    def test_redirect_response(self, anonymous_client: TestClient) -> None:
        response = anonymous_client.get(
            "/dashboard/models",
            headers={"accept": "text/html"},
            follow_redirects=False,
        )
        assert response.status_code == 303
        assert "/login" in response.headers["location"]
        _csp(response)

    def test_unauthenticated_html_redirect_has_headers(self, anonymous_client: TestClient) -> None:
        """The 401 that non-browser clients get must be protected as well."""
        response = anonymous_client.get("/dashboard")
        assert response.status_code == 401
        assert response.headers["x-content-type-options"] == "nosniff"
        _csp(response)


class TestHstsIsConditional:
    def test_absent_over_plain_http(self, monkeypatch) -> None:
        from config.settings import settings

        monkeypatch.setattr(settings, "cookie_secure", False)
        headers = dict(build_headers("test-nonce"))
        assert b"strict-transport-security" not in headers

    def test_present_once_https_is_configured(self, monkeypatch) -> None:
        from config.settings import settings

        monkeypatch.setattr(settings, "cookie_secure", True)
        headers = dict(build_headers("test-nonce"))
        assert b"max-age=" in headers[b"strict-transport-security"]


class TestHeaderConstruction:
    def test_csp_is_a_single_line(self) -> None:
        assert "\n" not in build_csp("abc123")

    def test_headers_are_bytes_for_asgi(self) -> None:
        for name, value in build_headers("abc123"):
            assert isinstance(name, bytes)
            assert isinstance(value, bytes)

    def test_nonce_is_embedded_verbatim(self) -> None:
        assert "'nonce-abc123'" in build_csp("abc123")

    def test_header_names_are_lowercase(self) -> None:
        for name, _ in build_headers("abc123"):
            assert name == name.lower()


class TestNoExternalRuntimeReferences:
    """FE-14: the dashboard must not reach the network for its own assets.

    A CSP is only a second line of defence here. The primary guarantee the M10.1
    gate asks for is that the UI works with external network access blocked, and
    that property is asserted directly by the Playwright run in
    ``docs/frontend/BROWSER_VERIFICATION.md``. This test guards the *source*:
    it is a cheap check that catches a reintroduced CDN link at review time
    rather than only in a browser.
    """

    #: XML namespaces and schema locations are identifiers, not fetches. An SVG
    #: in a template must declare its namespace, so these are not violations.
    _NOT_A_REQUEST = re.compile(
        r"""(["'])(https?://(?:www\.)?(?:w3\.org|purl\.org|schemas\.[a-z]+)/[^"']*)\1"""
    )

    def _runtime_sources(self) -> list[Path]:
        base = Path(__file__).resolve().parents[3] / "malguard/dashboard"
        return sorted([*(base / "templates").glob("*.html"), *(base / "static/js").glob("*.js")])

    def test_no_external_url_in_templates_or_js(self) -> None:
        offenders: list[str] = []
        for path in self._runtime_sources():
            for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
                scrubbed = self._NOT_A_REQUEST.sub("", line)
                for match in re.finditer(r"https?://\S+", scrubbed):
                    offenders.append(f"{path.name}:{lineno}: {match.group(0)}")
        assert not offenders, "external runtime reference(s) reintroduced:\n" + "\n".join(offenders)

    def test_every_asset_the_build_references_exists(self) -> None:
        """A 404 on the bundle looks identical to a blocked CDN and reads as "offline works".

        Checks the entry document and every chunk the bundles import, because a
        build that emits index.html but loses its page chunks serves a shell
        whose entry script 404s.
        """
        import subprocess

        frontend = Path(__file__).resolve().parents[3] / "frontend" / "dist"
        index = frontend / "index.html"
        assert index.is_file(), "the committed console build is missing"

        chunk = re.compile(
            r"(?<![A-Za-z0-9_\-])([A-Za-z0-9_]+(?:-[A-Za-z0-9_]+)*-[A-Za-z0-9_\-]{8}\.(?:js|css|woff2))"
        )
        on_disk = {path.name for path in (frontend / "assets").iterdir()}
        referenced: set[str] = set()
        for path in [index, *(frontend / "assets").glob("*.js"), *(frontend / "assets").glob("*.css")]:
            referenced |= set(chunk.findall(path.read_text(encoding="utf-8", errors="ignore")))
        assert referenced, "the console build references no assets"
        missing = sorted(name for name in referenced if name not in on_disk)
        assert missing == [], f"the build references assets it did not emit: {missing}"

        # And they must be in the commit, not only in the working tree: the
        # deployed console is the committed build.
        tracked = set(
            subprocess.run(  # noqa: S603 - fixed argv, no shell
                ["git", "ls-tree", "-r", "--name-only", "HEAD", "frontend/dist"],
                cwd=frontend.parents[1],
                capture_output=True,
                text=True,
                check=False,
            ).stdout.split()
        )
        if tracked:
            untracked = sorted(
                name for name in referenced
                if f"frontend/dist/assets/{name}" not in tracked
            )
            assert untracked == [], (
                "the committed build is missing assets it references: "
                f"{untracked}"
            )


@pytest.mark.parametrize("method", ["get", "head", "options"])
def test_safe_methods_are_also_protected(client: TestClient, method: str) -> None:
    response = getattr(client, method)("/login")
    assert response.headers["x-content-type-options"] == "nosniff"
    _csp(response)
