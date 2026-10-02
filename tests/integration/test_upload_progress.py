"""Progress tracking for an in-flight analysis.

The behaviour under test is not the page's styling but a promise the page used
to break: **the UI only ever reports a state the server actually reported.**

The previous implementation polled a fixed 120 times and then navigated to the
result page regardless of what had happened, with every poll error swallowed by
an empty ``catch``. That produced three distinct lies, all invisible to a
snapshot test because the page still rendered:

* a network blip, a 500 or a server restart looked exactly like "still
  processing", so the user waited out the full timeout and landed on a result
  page with nothing to show;
* exhausting the attempt budget redirected as though the work had finished;
* a failed analysis was never told apart from a slow one.

The polling state machine now lives in ``malguard/dashboard/static/js/app.js``
as ``MalGuard.trackAnalysis`` so it can be driven directly. ``node`` is used as
an interpreter rather than adding a JavaScript test framework: this repository
pins a Python lockfile for its G10 gate, and pulling an npm toolchain in to test
one file would have put a second dependency ecosystem next to the first. Tests
skip when ``node`` is absent, so the Python suite does not gain a hard
dependency on it.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import textwrap
from pathlib import Path

import pytest

APP_JS = Path(__file__).resolve().parents[2] / "malguard" / "dashboard" / "static" / "js" / "app.js"

node = shutil.which("node")
requires_node = pytest.mark.skipif(node is None, reason="node is not installed")

#: Drives the real shipped app.js. Each scenario returns the value the browser
#: would have acted on, so the assertions are about decisions, not internals.
HARNESS = """
const fs = require('fs');

// app.js is an IIFE that only assigns window.MalGuard at load time, so a bare
// window stub is enough to load it. The stubs below exist for the helpers the
// UI layer calls, not for the code under test.
const store = {};
global.window = {
    location: { pathname: '/dashboard/upload', search: '', href: '' },
    sessionStorage: {
        getItem: (k) => (k in store ? store[k] : null),
        setItem: (k, v) => { store[k] = String(v); },
        removeItem: (k) => { delete store[k]; }
    }
};
global.document = { cookie: '' };
global.Headers = function () { this.set = function () {}; };
global.fetch = function () { return Promise.reject(new Error('fetch unused')); };

eval(fs.readFileSync(process.argv[2], 'utf8'));
const MG = window.MalGuard;

const instant = () => Promise.resolve();

/** Build a fetchResult from a script of responses, consumed one per poll. */
function scripted(responses) {
    let call = 0;
    const seen = [];
    const fn = async () => {
        seen.push(call);
        const step = responses[Math.min(call, responses.length - 1)];
        call += 1;
        if (typeof step === 'function') return step();
        if (step && step.throw) throw Object.assign(new Error(step.throw), { name: step.name });
        return step;
    };
    fn.calls = () => call;
    return fn;
}

const scenarios = {};

scenarios.completes = async () => {
    const r = await MG.trackAnalysis('a', {
        fetchResult: scripted([
            { status: 'queued', file_name: 'x.exe', file_type: 'pe' },
            { status: 'processing', file_name: 'x.exe', file_type: 'pe' },
            { status: 'completed', file_name: 'x.exe', file_type: 'pe' }
        ]),
        sleep: instant
    });
    return { outcome: r.outcome, attempts: r.attempts, status: r.status };
};

scenarios.failure_carries_the_servers_reason = async () => {
    const r = await MG.trackAnalysis('a', {
        fetchResult: scripted([
            { status: 'processing', file_name: 'x.exe', file_type: 'pe' },
            { status: 'failed', error: 'pe parser: truncated header' }
        ]),
        sleep: instant
    });
    return { outcome: r.outcome, error: r.error, status: r.status };
};

scenarios.failure_without_a_reason_is_not_invented = async () => {
    const r = await MG.trackAnalysis('a', {
        fetchResult: scripted([{ status: 'failed' }]),
        sleep: instant
    });
    return { outcome: r.outcome, error: r.error };
};

scenarios.exhausted_budget_is_not_success = async () => {
    const r = await MG.trackAnalysis('a', {
        fetchResult: scripted([{ status: 'processing', file_name: 'x.exe' }]),
        sleep: instant,
        maxAttempts: 4
    });
    return { outcome: r.outcome, attempts: r.attempts, status: r.status };
};

scenarios.a_single_blip_does_not_abandon_the_run = async () => {
    const r = await MG.trackAnalysis('a', {
        fetchResult: scripted([
            { status: 'processing' },
            { throw: 'network down' },
            { status: 'completed' }
        ]),
        sleep: instant
    });
    return { outcome: r.outcome, attempts: r.attempts };
};

scenarios.persistent_outage_is_reported = async () => {
    const r = await MG.trackAnalysis('a', {
        fetchResult: scripted([{ throw: 'connection refused' }]),
        sleep: instant,
        maxAttempts: 50
    });
    return { outcome: r.outcome, error: r.error };
};

scenarios.a_server_error_is_retried = async () => {
    const r = await MG.trackAnalysis('a', {
        fetchResult: scripted([
            () => { throw new MG.HttpError(503, null); },
            { status: 'completed' }
        ]),
        sleep: instant
    });
    return { outcome: r.outcome, attempts: r.attempts };
};

scenarios.a_missing_analysis_is_fatal_not_retried = async () => {
    const r = await MG.trackAnalysis('a', {
        fetchResult: scripted([() => { throw new MG.HttpError(404, null); }]),
        sleep: instant,
        maxAttempts: 50
    });
    return { outcome: r.outcome, status: r.status, attempts: r.attempts };
};

scenarios.a_forbidden_analysis_is_fatal = async () => {
    const r = await MG.trackAnalysis('a', {
        fetchResult: scripted([() => { throw new MG.HttpError(403, null); }]),
        sleep: instant,
        maxAttempts: 50
    });
    return { outcome: r.outcome, attempts: r.attempts };
};

scenarios.queued_forever_never_completes = async () => {
    const r = await MG.trackAnalysis('a', {
        fetchResult: scripted([{ status: 'queued' }]),
        sleep: instant,
        maxAttempts: 3
    });
    return { outcome: r.outcome, status: r.status };
};

scenarios.completing_on_the_last_attempt_still_completes = async () => {
    const r = await MG.trackAnalysis('a', {
        fetchResult: scripted([
            { status: 'processing' },
            { status: 'processing' },
            { status: 'completed' }
        ]),
        sleep: instant,
        maxAttempts: 3
    });
    return { outcome: r.outcome, attempts: r.attempts };
};

scenarios.progress_is_reported_while_running = async () => {
    const observed = [];
    await MG.trackAnalysis('a', {
        fetchResult: scripted([
            { status: 'queued' }, { status: 'processing' }, { status: 'completed' }
        ]),
        sleep: instant,
        onUpdate: (b) => observed.push(b.status)
    });
    return { observed };
};

scenarios.pending_is_remembered_for_a_refresh = async () => {
    MG.forgetPending();
    MG.rememberPending('abc-123');
    return { pending: MG.recallPending() };
};

scenarios.pending_is_forgotten_on_completion = async () => {
    MG.rememberPending('abc-123');
    MG.forgetPending();
    return { pending: MG.recallPending() };
};

scenarios.storage_refusal_is_not_fatal = async () => {
    window.sessionStorage = {
        getItem: () => { throw new Error('denied'); },
        setItem: () => { throw new Error('denied'); },
        removeItem: () => { throw new Error('denied'); }
    };
    MG.rememberPending('abc-123');
    const recalled = MG.recallPending();
    MG.forgetPending();
    return { pending: recalled };
};

(async () => {
    const requested = process.argv.slice(3);
    const out = {};
    for (const name of requested) {
        out[name] = await scenarios[name]();
    }
    process.stdout.write(JSON.stringify(out));
})().catch((err) => {
    process.stderr.write(String(err && err.stack ? err.stack : err));
    process.exit(1);
});
"""


@pytest.fixture(scope="module")
def results() -> dict:
    """Run every harness scenario once against the real app.js."""
    harness = Path(pytest.__file__).parent / "_m10_harness.js"
    harness.write_text(textwrap.dedent(HARNESS), encoding="utf-8")
    names = [
        "completes",
        "failure_carries_the_servers_reason",
        "failure_without_a_reason_is_not_invented",
        "exhausted_budget_is_not_success",
        "a_single_blip_does_not_abandon_the_run",
        "persistent_outage_is_reported",
        "a_server_error_is_retried",
        "a_missing_analysis_is_fatal_not_retried",
        "a_forbidden_analysis_is_fatal",
        "queued_forever_never_completes",
        "completing_on_the_last_attempt_still_completes",
        "progress_is_reported_while_running",
        "pending_is_remembered_for_a_refresh",
        "pending_is_forgotten_on_completion",
        "storage_refusal_is_not_fatal",
    ]
    completed = subprocess.run(
        [node, str(harness), str(APP_JS), *names],
        capture_output=True,
        text=True,
        timeout=60,
    )
    harness.unlink(missing_ok=True)
    assert completed.returncode == 0, completed.stderr
    return json.loads(completed.stdout)


@requires_node
class TestOnlyObservedStatesAreReported:
    def test_a_completed_analysis_completes(self, results) -> None:
        assert results["completes"]["outcome"] == "completed"
        assert results["completes"]["status"] == "completed"

    def test_a_failed_analysis_is_a_failure_not_a_slow_one(self, results) -> None:
        assert results["failure_carries_the_servers_reason"]["outcome"] == "failed"
        assert results["failure_carries_the_servers_reason"]["status"] == "failed"

    def test_the_servers_reason_is_shown_verbatim(self, results) -> None:
        """Not a generic "analysis failed" -- the reason is the useful part."""
        assert (
            results["failure_carries_the_servers_reason"]["error"] == "pe parser: truncated header"
        )

    def test_a_missing_reason_is_left_missing(self, results) -> None:
        assert results["failure_without_a_reason_is_not_invented"]["error"] is None

    def test_running_out_of_attempts_is_not_success(self, results) -> None:
        """The regression: this used to redirect as though the work was done."""
        outcome = results["exhausted_budget_is_not_success"]
        assert outcome["outcome"] == "slow"
        assert outcome["status"] is None
        assert outcome["attempts"] == 4

    def test_an_analysis_that_never_leaves_queued_never_completes(self, results) -> None:
        outcome = results["queued_forever_never_completes"]
        assert outcome["outcome"] == "slow"
        assert outcome["status"] is None


@requires_node
class TestNetworkAndServerFailuresAreDistinguished:
    def test_one_blip_does_not_abandon_a_running_analysis(self, results) -> None:
        assert results["a_single_blip_does_not_abandon_the_run"]["outcome"] == "completed"

    def test_a_persistent_outage_is_reported_rather_than_waited_out(self, results) -> None:
        """The other regression: this used to look like 'still processing'."""
        outcome = results["persistent_outage_is_reported"]
        assert outcome["outcome"] == "unreachable"
        assert outcome["error"]

    def test_a_5xx_is_retried(self, results) -> None:
        assert results["a_server_error_is_retried"]["outcome"] == "completed"

    def test_a_missing_analysis_is_fatal_and_not_retried(self, results) -> None:
        outcome = results["a_missing_analysis_is_fatal_not_retried"]
        assert outcome["outcome"] == "unauthorized"
        assert outcome["attempts"] == 1, "a 404 is an answer, not a blip"

    def test_a_forbidden_analysis_is_fatal(self, results) -> None:
        outcome = results["a_forbidden_analysis_is_fatal"]
        assert outcome["outcome"] == "unauthorized"
        assert outcome["attempts"] == 1


@requires_node
class TestProgressAndRefreshRecovery:
    def test_each_observed_state_is_reported_while_running(self, results) -> None:
        assert results["progress_is_reported_while_running"]["observed"] == [
            "queued",
            "processing",
            "completed",
        ]

    def test_an_in_flight_analysis_survives_a_refresh(self, results) -> None:
        """Otherwise a reload silently abandons work the server is still doing."""
        assert results["pending_is_remembered_for_a_refresh"]["pending"] == "abc-123"

    def test_a_finished_analysis_leaves_nothing_pending(self, results) -> None:
        assert results["pending_is_forgotten_on_completion"]["pending"] is None

    def test_storage_being_refused_is_not_fatal(self, results) -> None:
        """Private-browsing modes refuse sessionStorage; that is a degradation."""
        assert results["storage_refusal_is_not_fatal"]["pending"] is None


@requires_node
class TestTheShippedFileIsWhatWasTested:
    def test_the_module_under_test_exists(self) -> None:
        assert APP_JS.is_file(), APP_JS

    def test_the_poller_is_exported_for_the_page(self) -> None:
        assert "trackAnalysis" in APP_JS.read_text(encoding="utf-8")
