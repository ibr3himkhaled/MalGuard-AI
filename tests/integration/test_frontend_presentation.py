"""Frontend presentation contracts that outlived the server-rendered pages.

The console is a React bundle now, so the page-level assertions that used to
live here are gone with the templates. What remains is the part the JSON API
still serves: the footer facts and the upload type groups the bootstrap
response is built from.
"""

from __future__ import annotations

from malguard.dashboard import presentation, routes
from malguard.dashboard.presentation import UPLOAD_TYPE_GROUPS
from malguard.dashboard.routes import footer_stats


def test_footer_stats_returns_exactly_the_required_keys() -> None:
    stats = footer_stats()

    assert set(stats) == {
        "route_count",
        "format_count",
        "extension_count",
        "algorithm_family_count",
        "app_version",
    }
    for removed_key in {
        "model_name",
        "model_version",
        "test_accuracy",
        "test_accuracy_scope",
        "test_accuracy_evidence",
        "test_accuracy_withheld_reason",
    }:
        assert removed_key not in stats

    assert stats["route_count"] == 20
    assert stats["format_count"] == 9
    assert stats["extension_count"] == 32
    assert stats["algorithm_family_count"] == 3
    assert stats["app_version"] == routes.SERVICE_VERSION


def test_upload_type_groups_have_one_definition() -> None:
    """The groups live in presentation; no second copy may reappear elsewhere."""
    assert UPLOAD_TYPE_GROUPS is presentation.UPLOAD_TYPE_GROUPS
    assert UPLOAD_TYPE_GROUPS
