/* MalGuard AI - shared browser helpers.
 *
 * Every state-changing request must carry the X-CSRF-Token header, because the
 * session cookie alone is not proof that MalGuard's own page initiated the
 * request. The token is read from the non-HttpOnly malguard_csrf cookie that
 * the server sets on the first response.
 *
 * A 401 means the session expired. Redirecting to /login (rather than showing
 * a raw error) is what keeps an expired session from silently breaking an
 * upload or an analysis submission.
 */
(function () {
    'use strict';

    function readCookie(name) {
        var prefix = name + '=';
        var parts = document.cookie ? document.cookie.split(';') : [];
        for (var i = 0; i < parts.length; i++) {
            var part = parts[i].trim();
            if (part.indexOf(prefix) === 0) {
                return decodeURIComponent(part.substring(prefix.length));
            }
        }
        return null;
    }

    function csrfToken() {
        return readCookie('malguard_csrf');
    }

    function currentPath() {
        return window.location.pathname + window.location.search;
    }

    function redirectToLogin() {
        window.location.href = '/login?next=' + encodeURIComponent(currentPath());
    }

    function handleResponse(response) {
        if (response.status === 401) {
            redirectToLogin();
            return Promise.reject(new Error('session_expired'));
        }
        return response;
    }

    /* csrfFetch: drop-in replacement for fetch() on MalGuard endpoints. */
    function csrfFetch(url, options) {
        var opts = options || {};
        var headers = new Headers(opts.headers || {});
        var token = csrfToken();
        if (token) {
            headers.set('X-CSRF-Token', token);
        }
        if (opts.credentials === undefined) {
            opts.credentials = 'same-origin';
        }
        opts.headers = headers;
        return fetch(url, opts).then(handleResponse);
    }

    /* remember a fresh token after login, so the next POST matches the
     * session-bound CSRF secret rather than the pre-login one. */
    function setCsrfToken(token) {
        if (token) {
            document.cookie = 'malguard_csrf=' + encodeURIComponent(token) +
                '; path=/; SameSite=' + ((window.location.protocol === 'https:') ? 'Strict' : 'Lax');
        }
    }

    async function logout() {
        try {
            await csrfFetch('/api/v1/auth/logout', { method: 'POST' });
        } catch (err) {
            /* fall through to /login regardless: the cookie is cleared either
             * way once the server has processed the request. */
        }
        window.location.href = '/login';
    }

    /* ---- Analysis progress tracking -------------------------------------
     *
     * The previous implementation polled a fixed 120 times and then navigated
     * to the result page no matter what had happened, with every poll error
     * swallowed by an empty catch. Three separate lies came out of that:
     *
     *   - a network blip, a 500, or a server restart looked identical to
     *     "still processing", so a user waited through the full timeout and was
     *     then sent to a page that had nothing to show;
     *   - hitting the attempt limit redirected as though the work were done,
     *     which is a success state the page had not established;
     *   - a failed analysis was never distinguished from a slow one.
     *
     * trackAnalysis therefore reports an *outcome* and never a verdict it did
     * not observe. Only 'completed' -- a status the server actually reported --
     * may be treated as finished.
     */

    var OUTCOME = {
        COMPLETED: 'completed',
        FAILED: 'failed',
        SLOW: 'slow',
        UNREACHABLE: 'unreachable',
        UNAUTHORIZED: 'unauthorized'
    };

    /* Consecutive failed polls tolerated before the server is called
     * unreachable. One blip should not abandon a running analysis; a
     * persistent outage should not be reported as progress. */
    var MAX_CONSECUTIVE_FAILURES = 5;

    /* A poll that returns a non-2xx *is* an answer (the analysis is not
     * running), so only transport errors and 5xx count as failures. A 404 or a
     * 403 is data, and is reported to the caller rather than retried. */
    function classifyPollError(error) {
        if (error && error.name === 'HttpError') {
            return error.status >= 500 ? 'retryable' : 'fatal';
        }
        return 'retryable';
    }

    function HttpError(status, body) {
        this.name = 'HttpError';
        this.status = status;
        this.body = body;
        this.message = 'request failed with status ' + status;
    }
    HttpError.prototype = Object.create(Error.prototype);

    /**
     * Poll one analysis until it reaches a terminal state, the attempt budget
     * runs out, or the server stops answering.
     *
     * @param {string} analysisId
     * @param {object} deps
     * @param {function(string): Promise<object>} deps.fetchResult returns a
     *     parsed result body, or rejects with an HttpError.
     * @param {function(number): Promise<void>} [deps.sleep] injected so tests
     *     do not have to wait in real time.
     * @param {function(object): void} [deps.onUpdate] called with each
     *     observed body, for the progress display.
     * @param {number} [deps.maxAttempts]
     * @param {number} [deps.intervalMs]
     * @returns {Promise<{outcome: string, status: ?string, error: ?string,
     *     attempts: number, body: ?object}>}
     */
    async function trackAnalysis(analysisId, deps) {
        var fetchResult = deps.fetchResult;
        var sleep = deps.sleep || function (ms) {
            return new Promise(function (resolve) { setTimeout(resolve, ms); });
        };
        var onUpdate = deps.onUpdate || function () {};
        var maxAttempts = deps.maxAttempts || 120;
        var intervalMs = deps.intervalMs === undefined ? 500 : deps.intervalMs;
        var consecutiveFailures = 0;
        var lastBody = null;

        for (var attempt = 1; attempt <= maxAttempts; attempt++) {
            try {
                var body = await fetchResult(analysisId);
                consecutiveFailures = 0;
                lastBody = body;
                onUpdate(body);
                if (body && body.status === 'completed') {
                    return {
                        outcome: OUTCOME.COMPLETED, status: 'completed',
                        error: null, attempts: attempt, body: body
                    };
                }
                if (body && body.status === 'failed') {
                    return {
                        outcome: OUTCOME.FAILED, status: 'failed',
                        /* The server's reason, not a generic string: "the engine
                         * crashed" and "the sample was rejected" are different
                         * things to tell a user. */
                        error: (body && (body.error || body.detail)) || null,
                        attempts: attempt, body: body
                    };
                }
            } catch (error) {
                if (classifyPollError(error) === 'fatal') {
                    return {
                        outcome: OUTCOME.UNAUTHORIZED, status: null,
                        error: error.message, attempts: attempt, body: null
                    };
                }
                consecutiveFailures += 1;
                if (consecutiveFailures >= MAX_CONSECUTIVE_FAILURES) {
                    return {
                        outcome: OUTCOME.UNREACHABLE, status: null,
                        error: 'Lost contact with the server while the analysis was running.',
                        attempts: attempt, body: lastBody
                    };
                }
            }
            if (attempt < maxAttempts) {
                await sleep(intervalMs);
            }
        }

        /* Budget exhausted. This is the case the old code reported as done: the
         * analysis may well still be running, and saying so is the honest
         * answer. The caller shows a link rather than a success. */
        return {
            outcome: OUTCOME.SLOW, status: null, error: null,
            attempts: maxAttempts, body: lastBody
        };
    }

    /* Where an in-flight analysis is remembered, so a refresh mid-analysis does
     * not lose track of it. sessionStorage, not localStorage: the id is only
     * meaningful for this tab, and it must not outlive the session on a shared
     * machine. */
    var PENDING_KEY = 'malguard_pending_analysis';

    function rememberPending(analysisId) {
        try {
            window.sessionStorage.setItem(PENDING_KEY, analysisId);
        } catch (err) {
            /* Private browsing modes can refuse storage. Losing resume-after-
             * refresh is a degraded experience, not a failure to analyse. */
        }
    }

    function recallPending() {
        try {
            return window.sessionStorage.getItem(PENDING_KEY);
        } catch (err) {
            return null;
        }
    }

    function forgetPending() {
        try {
            window.sessionStorage.removeItem(PENDING_KEY);
        } catch (err) {
            /* nothing to do */
        }
    }

    window.MalGuard = {
        csrfFetch: csrfFetch,
        csrfToken: csrfToken,
        setCsrfToken: setCsrfToken,
        redirectToLogin: redirectToLogin,
        logout: logout,
        OUTCOME: OUTCOME,
        HttpError: HttpError,
        trackAnalysis: trackAnalysis,
        rememberPending: rememberPending,
        recallPending: recallPending,
        forgetPending: forgetPending
    };
})();
