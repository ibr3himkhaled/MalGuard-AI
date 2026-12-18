"""Reports and About must describe the running service honestly.

These tests cover the two user-facing claims that are easiest to get wrong:
history is filtered by the server, and model capabilities are selected per route
rather than through one global model headline.
"""

from __future__ import annotations

import re
from html import unescape
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TEMPLATES = ROOT / "malguard" / "dashboard" / "templates"


def _source(name: str) -> str:
    return (TEMPLATES / name).read_text(encoding="utf-8")


def _text(fragment: str) -> str:
    return " ".join(unescape(re.sub(r"<[^>]+>", " ", fragment)).split())


def _table_rows(html: str, caption_fragment: str) -> list[list[str]]:
    table = next(
        (
            candidate
            for candidate in re.findall(
                r"<table\b.*?</table>", html, re.IGNORECASE | re.DOTALL
            )
            if caption_fragment.lower() in candidate.lower()
        ),
        None,
    )
    assert table is not None, f"missing table containing {caption_fragment!r}"
    rows: list[list[str]] = []
    for raw_row in re.findall(r"<tr\b.*?</tr>", table, re.IGNORECASE | re.DOTALL):
        cells = [
            _text(cell)
            for cell in re.findall(
                r"<(?:th|td)\b[^>]*>(.*?)</(?:th|td)>",
                raw_row,
                re.IGNORECASE | re.DOTALL,
            )
        ]
        if cells:
            rows.append(cells)
    return rows


def test_reports_page_keeps_server_side_filters(client) -> None:
    response = client.get("/dashboard/history")

    assert response.status_code == 200
    html = response.text
    form = re.search(
        r'<form\b[^>]*\bmethod="get"[^>]*\baction="/dashboard/history"[^>]*>',
        html,
        re.IGNORECASE,
    )
    assert form is not None, "history filters must be a GET form"
    for field_name in ("search", "verdict", "file_type", "date_from", "date_to"):
        assert re.search(
            rf'<(?:input|select)\b[^>]*\bname="{field_name}"', html
        ), f"missing server-side {field_name} filter"

    source = _source("reports.html")
    assert "<script" not in source.lower()
    assert "filtertable" not in source.lower()
    assert "clearfilters" not in source.lower()
    assert "mg-card" in html and "mg-table" in source


def test_reports_page_shows_honest_empty_states(client) -> None:
    empty = client.get("/dashboard/history")
    assert empty.status_code == 200
    assert "No reports yet" in empty.text
    assert "mg-empty" in empty.text
    assert "No analyses match these filters" not in empty.text

    filtered = client.get("/dashboard/history?search=definitely-no-match")
    assert filtered.status_code == 200
    assert "No analyses match these filters" in filtered.text
    assert "No reports yet" not in filtered.text
    assert 'href="/dashboard/history"' in filtered.text
    assert "mg-empty" in filtered.text


def test_about_page_describes_three_families_not_one_active_model(client) -> None:
    response = client.get("/dashboard/about")

    assert response.status_code == 200
    capabilities = response.context["capabilities"]
    assert set(capabilities["algorithms"]) == {
        "Random Forest",
        "XGBoost",
        "LightGBM",
    }
    for family, counts in capabilities["algorithms"].items():
        article = re.search(
            rf'<article\b[^>]*\bdata-algorithm-family="{re.escape(family)}"[^>]*>.*?</article>',
            response.text,
            re.IGNORECASE | re.DOTALL,
        )
        assert article is not None, f"missing family card for {family}"
        family_text = _text(article.group(0))
        for count in counts.values():
            assert str(count) in family_text

    headings = re.findall(r"<h[1-3]\b[^>]*>(.*?)</h[1-3]>", response.text, re.IGNORECASE | re.DOTALL)
    heading_text = " ".join(_text(heading) for heading in headings)
    assert "Registered Model" not in heading_text
    assert capabilities["app"]["version"] in response.text


def test_about_page_lists_the_real_capabilities(client) -> None:
    response = client.get("/dashboard/about")

    assert response.status_code == 200
    capabilities = response.context["capabilities"]
    format_rows = _table_rows(response.text, "Static analysis and ML state")
    assert len(format_rows) == len(capabilities["formats"]) + 1

    selected_names = {
        candidate
        for entry in capabilities["formats"]
        for candidate in (
            [summary["selected_candidate"] for summary in entry["ml_route_summaries"]]
            if len(entry["ml_route_summaries"]) > 1
            else [entry["ml_candidate"]]
        )
        if candidate
    }
    for entry in capabilities["formats"]:
        expected_label = " ".join([entry["label"], *entry["extensions"]])
        matching = [row for row in format_rows[1:] if row[0] == expected_label]
        assert len(matching) == 1, f"missing capability row for {entry['label']}"
        row = matching[0]
        expected_static = "Available" if entry["static_analysis"] else "Not available"
        assert row[1] == expected_static
        assert entry["ml_state"].replace("_", " ").title() in row[2]
        summaries = entry["ml_route_summaries"]
        if len(summaries) > 1:
            for summary in summaries:
                assert summary["display_name"] in row[3]
                if summary["selected_candidate"]:
                    assert summary["selected_candidate"] in row[3]
                else:
                    assert "no selected model" in row[3]
        elif entry["ml_state"] == "selected":
            assert entry["ml_candidate"] in row[3]
        else:
            assert row[3] == "—"
            assert not any(name in " ".join(row) for name in selected_names)

    route_rows = _table_rows(response.text, "Route architecture")
    assert len(route_rows) == len(capabilities["routes"]) + 1
    for entry in capabilities["routes"]:
        matching = [row for row in route_rows[1:] if row[0] == entry["route"]]
        assert len(matching) == 1
        row = matching[0]
        if entry["selected_candidate"]:
            assert entry["selected_candidate"] in row[1]
            assert entry["algorithm"] in row[2]
        else:
            assert row[1] == "—"
            assert row[2] == "—"
        assert (entry["enforcement_mode"] or "—") in row[3]

    source = _source("about.html")
    assert "closed_title" not in source
    assert "closed_explanation" not in source
    assert "onclick=" not in source.lower()
    assert 'style="' not in source.lower()
    for heading in re.findall(r"<th\b[^>]*>", source, re.IGNORECASE):
        assert 'scope="col"' in heading
    for table in re.findall(r"<table\b.*?</table>", source, re.IGNORECASE | re.DOTALL):
        assert "<caption" in table.lower()
    assert "values above are read from the running process" in response.text.lower()


def test_about_page_reports_misp_state_honestly(client) -> None:
    response = client.get("/dashboard/about")

    assert response.status_code == 200
    state = response.context["capabilities"]["security_intelligence"]
    configured_text = (
        "MISP threat intelligence is configured."
        if state["misp_configured"]
        else "MISP threat intelligence is not configured."
    )
    enabled_text = (
        "MISP threat intelligence is enabled."
        if state["misp_enabled"]
        else "MISP threat intelligence is disabled."
    )
    assert configured_text in response.text
    assert enabled_text in response.text
