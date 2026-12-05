from __future__ import annotations

import pytest

from malguard.api.routes.analyst_feedback import _safe_csv_cell


@pytest.mark.parametrize(
    "value",
    [
        "=HYPERLINK(\"https://example.invalid\",\"open\")",
        "+SUM(1,1)",
        "-1+1",
        "@SUM(1,1)",
        "  =1+1",
        "\t=1+1",
        "\r@SUM(1,1)",
        "\n+1+1",
        "\ufeff=1+1",
        "\x00@SUM(1,1)",
    ],
)
def test_formula_like_text_is_prefixed_before_csv_export(value: str) -> None:
    assert _safe_csv_cell(value) == "'" + value


def test_regular_text_and_non_string_values_are_preserved() -> None:
    assert _safe_csv_cell("ordinary note") == "ordinary note"
    assert _safe_csv_cell("a-b-c") == "a-b-c"
    assert _safe_csv_cell(42) == 42
    assert _safe_csv_cell(-1.5) == -1.5
    assert _safe_csv_cell(None) is None
