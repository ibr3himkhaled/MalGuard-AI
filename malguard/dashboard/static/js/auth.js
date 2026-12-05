/* MalGuard AI - shared auth behaviour for /login and /signup.
 *
 * One module replaces the inline scripts that used to live in both templates.
 * Which page this runs on comes from `data-auth-mode` on <body> ("login" or
 * "signup"), set by the template; there is no inline JavaScript at all.
 *
 * The behaviour is exactly what the two inline scripts did -- only the
 * location and the ARIA attributes changed.
 */

/** Token palette shared by both pages. */
var TONES = {
    error: 'bg-red-50 text-red-700 border-red-200',
    info: 'bg-brand-50 text-brand-700 border-brand-200',
    warn: 'bg-amber-50 text-amber-800 border-amber-200'
};

/** Read the malguard_csrf cookie (non-HttpOnly, set by the security middleware). */
function readCsrf() {
    var prefix = 'malguard_csrf=';
    var parts = document.cookie ? document.cookie.split(';') : [];
    for (var i = 0; i < parts.length; i++) {
        var part = parts[i].trim();
        if (part.indexOf(prefix) === 0) {
            return decodeURIComponent(part.substring(prefix.length));
        }
    }
    return null;
}

/** Base headers for a JSON POST to an auth endpoint. */
function csrfHeaders() {
    var headers = { 'Content-Type': 'application/json' };
    var token = readCsrf();
    if (token) { headers['X-CSRF-Token'] = token; }
    return headers;
}

/** Write the banner, tone it, show it, and move focus to it. */
function showBanner(banner, message, tone) {
    banner.textContent = message;
    banner.className = 'mt-5 rounded-lg border px-4 py-3 text-sm ' + tone;
    banner.classList.remove('hidden');
    banner.focus();
}

/** Disable/re-enable the form while a request is in flight. */
function setBusy(elements, busy, label) {
    Object.keys(elements).forEach(function (key) { elements[key].disabled = busy; });
    if (elements.submit) { elements.submit.textContent = label; }
}

/** Parse a JSON response, tolerating a non-JSON body. */
function parse(response) {
    return response.json().catch(function () { return {}; })
        .then(function (body) {
            return { status: response.status, body: body };
        });
}

/** Constrain ?next= to a same-site path (mirrors safe_next_redirect). */
function safeNext(next) {
    if (!next || next.charAt(0) !== '/' || next.charAt(1) === '/') {
        return '/dashboard';
    }
    return next;
}

function init(options) {
    var mode = options.mode;
    if (mode !== 'login' && mode !== 'signup') {
        throw new Error('MalGuardAuth.init: mode must be "login" or "signup"');
    }

    var body = document.body;
    var next = safeNext(new URLSearchParams(window.location.search).get('next'));
    var banner = document.getElementById('banner');

    /* Already signed in? Go straight through. */
    fetch('/api/v1/auth/me', { credentials: 'same-origin' })
        .then(function (r) { if (r.ok) { window.location.replace(next); } })
        .catch(function () { /* not signed in: stay here */ });

    if (mode === 'login') {
        var form = document.getElementById('login-form');
        var submit = document.getElementById('submit');
        var username = document.getElementById('username');
        var password = document.getElementById('password');
        var elements = { submit: submit, username: username, password: password };

        form.addEventListener('submit', function (event) {
            event.preventDefault();
            banner.classList.add('hidden');

            if (!username.value.trim() || !password.value) {
                showBanner(banner, 'Enter both a username and a password.', TONES.error);
                return;
            }

            setBusy(elements, true, 'Signing in…');

            fetch('/api/v1/auth/login', {
                method: 'POST',
                credentials: 'same-origin',
                headers: csrfHeaders(),
                body: JSON.stringify({
                    username: username.value.trim(),
                    password: password.value
                })
            }).then(parse).then(function (result) {
                if (result.status === 200) {
                    if (result.body.csrf_token) {
                        document.cookie = 'malguard_csrf=' +
                            encodeURIComponent(result.body.csrf_token) + '; path=/; SameSite=Lax';
                    }
                    setBusy(elements, true, 'Signed in — redirecting…');
                    window.location.replace(next);
                    return;
                }
                setBusy(elements, false, 'Sign in');

                if (result.status === 429) {
                    showBanner(banner,
                        'Too many sign-in attempts. Wait a minute and try again.',
                        TONES.warn);
                    return;
                }
                if (result.status === 403) {
                    showBanner(banner,
                        result.body.detail || 'Sign-in blocked. Reload the page and try again.',
                        TONES.error);
                    return;
                }
                // Deliberately vague: the server does not say whether the
                // username or the password was wrong.
                showBanner(banner,
                    result.body.detail || 'Sign-in failed. Check your credentials.',
                    TONES.error);
                password.value = '';
                password.focus();
            }).catch(function () {
                setBusy(elements, false, 'Sign in');
                showBanner(banner,
                    'Could not reach the server. Check that it is running.',
                    TONES.error);
            });
        });

        username.focus();
        return;
    }

    /* ---- signup ---- */
    var form = document.getElementById('signup-form');
    var submit = document.getElementById('submit');
    var username = document.getElementById('username');
    var password = document.getElementById('password');
    var confirm = document.getElementById('confirm');
    var elements = { submit: submit, username: username, password: password, confirm: confirm };

    /* Set once the account exists, so a click that follows a failed
       auto-login goes to sign-in instead of POSTing /setup again --
       which would only produce a 409. */
    var created = false;

    /* Setup creates the account but does not start a session, so sign in
       with the credentials just proved to work rather than asking for the
       password a second time. */
    function signInThen(user, pass) {
        fetch('/api/v1/auth/login', {
            method: 'POST',
            credentials: 'same-origin',
            headers: csrfHeaders(),
            body: JSON.stringify({ username: user, password: pass })
        }).then(parse).then(function (result) {
            if (result.status === 200) {
                if (result.body.csrf_token) {
                    document.cookie = 'malguard_csrf=' +
                        encodeURIComponent(result.body.csrf_token) +
                        '; path=/; SameSite=Lax';
                }
                setBusy(elements, true, 'Signed in — redirecting…');
                window.location.replace(next);
                return;
            }
            // Created, but auto-login did not follow (rate limit, a
            // race). Say so plainly rather than silently landing them
            // somewhere they did not expect.
            created = true;
            setBusy(elements, false, 'Continue to sign in');
            showBanner(banner,
                'Account created. It could not sign you in automatically — ' +
                'continue on the login page.',
                TONES.info);
        });
    }

    form.addEventListener('submit', function (event) {
        event.preventDefault();
        banner.classList.add('hidden');

        if (created) {
            window.location.replace('/login?next=' + encodeURIComponent(next));
            return;
        }

        var user = username.value.trim();
        var pass = password.value;

        if (!user || !pass) {
            showBanner(banner, 'Enter both a username and a password.', TONES.error);
            return;
        }
        if (pass.length < 12) {
            showBanner(banner, 'The password must be at least 12 characters.', TONES.error);
            password.focus();
            return;
        }
        if (pass === pass.trim() && /^\d+$/.test(pass)) {
            showBanner(banner, 'The password must not be only digits.', TONES.error);
            password.focus();
            return;
        }
        if (pass !== confirm.value) {
            showBanner(banner, 'The passwords do not match.', TONES.error);
            confirm.focus();
            return;
        }

        setBusy(elements, true, 'Creating account…');

        fetch('/api/v1/auth/setup', {
            method: 'POST',
            credentials: 'same-origin',
            headers: csrfHeaders(),
            body: JSON.stringify({ username: user, password: pass })
        }).then(parse).then(function (result) {
            if (result.status === 201) {
                signInThen(user, pass);
                return;
            }
            setBusy(elements, false, 'Create account');

            if (result.status === 409) {
                showBanner(banner,
                    'Setup is already complete. Sign in instead.',
                    TONES.warn);
                return;
            }
            if (result.status === 429) {
                showBanner(banner,
                    'Too many attempts. Wait a minute and try again.',
                    TONES.warn);
                return;
            }
            if (result.status === 422) {
                showBanner(banner, result.body.detail || 'That account could not be created.', TONES.error);
                password.value = '';
                confirm.value = '';
                password.focus();
                return;
            }
            // 403 covers both "setup disabled" and a CSRF rejection;
            // the server's own detail is the useful part either way.
            showBanner(banner,
                result.body.detail || 'Sign-up is blocked. Reload the page and try again.',
                TONES.error);
        }).catch(function () {
            setBusy(elements, false, 'Create account');
            showBanner(banner,
                'Could not reach the server. Check that it is running.',
                TONES.error);
        });
    });

    username.focus();
}

window.MalGuardAuth = { init: init };

(function () {
    'use strict';
    var mode = document.body && document.body.dataset.authMode;
    if (mode) {
        window.MalGuardAuth.init({ mode: mode });
    }
})();
