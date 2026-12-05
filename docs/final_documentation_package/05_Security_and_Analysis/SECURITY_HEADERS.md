# Security headers

Status: implemented in M5 (SEC-13); third-party origins removed in M10.1 (FE-14)
and `'unsafe-inline'` removed from `style-src` in M10.1. Verified by
`tests/integration/security/test_security_headers.py` and, for what a browser
actually applied, by `scripts/verify_browser_workflows.py`.

`SecurityHeadersMiddleware` in `malguard/security/headers.py` is registered
**last**, which makes it the **outermost** layer, so the headers are attached to
every response regardless of which layer produced it — including a CORS
preflight, a `401` from the security layer, a policy `403`, and a `404` from the
deny-by-default route matcher. A header that is only present on `200` responses
is a header that is absent exactly when an attacker is probing.

| Header | Value | Why |
| --- | --- | --- |
| `X-Content-Type-Options` | `nosniff` | Stops a browser second-guessing a declared `Content-Type`; this is what prevents an artifact served through the API being sniffed as HTML. Required by the G5 gate. |
| `Content-Security-Policy` | see below | Limits where script, style and font code may come from. Required by the G5 gate. |
| `X-Frame-Options` | `DENY` | Clickjacking. Redundant with `frame-ancestors` but honoured by older browsers. |
| `Referrer-Policy` | `same-origin` | Keeps internal paths and analysis ids out of third-party `Referer` headers. |
| `Permissions-Policy` | `camera=(), microphone=(), geolocation=(), payment=(), usb=()` | MalGuard needs none of these; deny explicitly rather than rely on defaults. |
| `Cross-Origin-Opener-Policy` | `same-origin` | Prevents a hostile page from grabbing a handle on the dashboard window. |
| `Cross-Origin-Resource-Policy` | `same-origin` | Prevents other origins from embedding or reading our responses. |
| `Strict-Transport-Security` | `max-age=31536000; includeSubDomains` | **Only** sent when `MALGUARD_COOKIE_SECURE=true`. |

HSTS is conditional on purpose. It is meaningless over plain HTTP (browsers
ignore it), so sending it while the deployment is not yet on TLS would be
cargo-cult. Once `cookie_secure` is turned on for a TLS deployment it goes out.

## The policy

```
default-src 'self';
script-src 'self' 'nonce-<per-response>';
style-src  'self' 'nonce-<per-response>';
font-src   'self';
img-src    'self' data:;
connect-src 'self';
object-src 'none';
base-uri   'self';
frame-ancestors 'none';
form-action 'self';
```

Every origin is `'self'`. FE-14 vendored Chart.js, Tailwind (compiled to
`static/css/app.css`) and the Inter subsets, so the three external origins this
policy used to allow are gone, and the dashboard renders with the network
blocked.

`object-src 'none'` and `base-uri 'self'` close off `<object>`/`<embed>`
plugin content and `<base>`-tag hijacking, which `default-src` alone does not
cover. `form-action 'self'` stops a form being posted to an attacker's host.
`img-src data:` is needed for inline SVG/canvas previews.

## Nonces, not `'unsafe-inline'`

The dashboard has ~13 KB of inline `<script>` and `<style>` across seven
templates. There are two ways to deal with that under a CSP:

1. allow `'unsafe-inline'` — which makes `script-src` no better than absent, since
   an injected inline `<script>` still runs; or
2. authorise each inline block with a **nonce**.

This milestone uses (2). `SecurityHeadersMiddleware` generates
`secrets.token_urlsafe(16)` per HTTP request, publishes it on
`scope["state"]["csp_nonce"]`, and advertises it in the header. The templates
render `nonce="{{ csp_nonce(request) }}"` on every inline block via a Jinja
global registered in `malguard/dashboard/routes.py`. An injected `<script>`
without that exact nonce is refused by the browser.

The nonce is per-response and unpredictable, which is what makes it safe: it
cannot be reused by an attacker who can inject HTML but not read the response
headers of the request their payload is being served in.

Tests pin the parts of this that are easy to weaken by accident —
specifically `test_script_src_never_permits_inline_script` and
`test_style_src_never_permits_inline_style`, because a regression that added
`'unsafe-inline'` back would still satisfy a naive "is there a CSP?" check.

## `'unsafe-inline'` is absent from `style-src` too

As of M10.1 both directives are `'self'` plus a nonce. The last reason for the
style exception was three `style="width: N%"` attributes in
`analysis_detail.html` whose values are computed per finding at render time.
Those moved into a per-request nonce'd `<style>` block, which is the mechanism
the nonce exists for.

The reason this was worth doing properly is that the combination was silently
broken before it was ever measured. A nonce in `style-src` causes
`'unsafe-inline'` to be **ignored** by the browser, so those three attributes
were refused while the page still rendered. Nothing looked wrong: the numbers
beside the bars were correct, and only the bars themselves fell back to their
default width. The additivity and feature-importance charts showed a value with
no bar behind it. Static and unit tests could not see it — the markup was
valid, the header was merely stricter than a reader would assume, and it took
measuring a bar's real width in real Chrome to find it
(`scripts/verify_browser_workflows.py`, check `data bars honour their declared
width`).

The rule now, for anyone adding a template: **an inline `style` attribute will
not render.** That is the intended outcome. Use a nonce'd `<style>` block, or
add the class to `malguard/dashboard/static/css/malguard.src.css` and rebuild
`app.css`. Two static tests enforce it — no template may carry a `style=`
attribute, and every `<style>` element must carry a nonce.

## Known weaknesses, stated plainly

- **Style injection remains a lesser risk than script injection, and the gap is
  now smaller rather than closed.** Removing `'unsafe-inline'` blocks inline
  `style` attributes, but `style-src 'self'` still permits any stylesheet served
  from this origin. An attacker who can inject markup cannot add a stylesheet
  of their own; one who can write into `static/css/` already has code
  execution. The primary control remains output encoding and the auth boundary,
  not this header.
- **`'unsafe-eval'` is not granted.** Nothing in the vendored bundle needs it.
  If a future change does, the right response is to drop the dependency, not to
  add the directive.
- **CSP is defence in depth.** It is now verified in a real browser
  (`scripts/verify_browser_workflows.py` measures what Chrome actually applied,
  and `scripts/verify_browser_offline.py` renders all six pages with external
  requests blocked at the driver), but the primary controls are still output
  encoding and the auth boundary.
