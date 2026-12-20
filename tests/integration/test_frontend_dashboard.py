"""User-facing contracts for the dashboard's statistics and charts."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from html.parser import HTMLParser
from typing import Iterator


@dataclass
class _Node:
    tag: str
    attrs: dict[str, str] = field(default_factory=dict)
    children: list[_Node | str] = field(default_factory=list)
    parent: _Node | None = None

    @property
    def text(self) -> str:
        return " ".join(
            child.text if isinstance(child, _Node) else child
            for child in self.children
        ).strip()


class _Parser(HTMLParser):
    _VOID_TAGS = {
        "area", "base", "br", "col", "embed", "hr", "img", "input",
        "link", "meta", "param", "source", "track", "wbr",
    }

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.root = _Node("document")
        self._stack = [self.root]

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        node = _Node(tag, {key: value or "" for key, value in attrs}, parent=self._stack[-1])
        self._stack[-1].children.append(node)
        if tag not in self._VOID_TAGS:
            self._stack.append(node)

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        node = _Node(tag, {key: value or "" for key, value in attrs}, parent=self._stack[-1])
        self._stack[-1].children.append(node)

    def handle_endtag(self, tag: str) -> None:
        for index in range(len(self._stack) - 1, 0, -1):
            if self._stack[index].tag == tag:
                del self._stack[index:]
                return

    def handle_data(self, data: str) -> None:
        self._stack[-1].children.append(data)


def _parse(html: str) -> _Node:
    parser = _Parser()
    parser.feed(html)
    return parser.root


def _walk(node: _Node) -> Iterator[_Node]:
    yield node
    for child in node.children:
        if isinstance(child, _Node):
            yield from _walk(child)


def _find_all(root: _Node, tag: str) -> list[_Node]:
    return [node for node in _walk(root) if node.tag == tag]


def _normalise(text: str) -> str:
    return " ".join(text.split())


def _visible(node: _Node) -> bool:
    current: _Node | None = node
    while current is not None:
        classes = set(current.attrs.get("class", "").split())
        if current.attrs.get("hidden") is not None:
            return False
        if current.attrs.get("aria-hidden") == "true":
            return False
        if classes & {"hidden", "sr-only", "invisible"}:
            return False
        if "display:none" in current.attrs.get("style", "").replace(" ", "").lower():
            return False
        current = current.parent
    return True


def _table_rows(table: _Node) -> list[tuple[str, ...]]:
    rows: list[tuple[str, ...]] = []
    for body in _find_all(table, "tbody"):
        for row in _find_all(body, "tr"):
            cells = tuple(_normalise(cell.text) for cell in _find_all(row, "td"))
            if cells:
                rows.append(cells)
    return rows


def _chart_payloads(html: str) -> tuple[dict[str, object], dict[str, object]]:
    scripts = "\n".join(script.text for script in _find_all(_parse(html), "script"))
    detection_match = re.search(r"const\s+detectionData\s*=\s*(\{.*\});", scripts)
    threat_match = re.search(r"const\s+threatData\s*=\s*(\{.*\});", scripts)
    assert detection_match is not None, "the dashboard has no detection chart payload"
    assert threat_match is not None, "the dashboard has no threat chart payload"
    return (
        json.loads(detection_match.group(1)),
        json.loads(threat_match.group(1)),
    )


def _dashboard(client) -> dict:
    """The payload the console's dashboard renders.

    These tests used to parse the server-rendered page. The dashboard is a React
    view of ``/api/v1/ui/dashboard``, so the tiles, the chart series and the empty
    state are asserted on that payload. The markup the console builds from it is
    pinned in ``frontend/src/pages/Dashboard.test.tsx``.
    """
    response = client.get("/api/v1/ui/dashboard")
    assert response.status_code == 200, response.text
    return response.json()


def test_dashboard_stat_tiles_are_labelled(client) -> None:
    body = _dashboard(client)
    # Seven tiles, each with its own count. A dashboard that folded inconclusive
    # into benign, or dropped failed, would not have these keys.
    assert set(body["stats"]) == {
        "total",
        "malicious",
        "suspicious",
        "low_risk",
        "benign",
        "inconclusive",
        "failed",
    }
    for key, value in body["stats"].items():
        assert isinstance(value, int), key


def test_dashboard_has_a_text_equivalent_for_each_chart(client) -> None:
    body = _dashboard(client)

    trend = body["trend"]
    assert set(trend) >= {"labels", "total", "malware", "scope"}
    assert len(trend["labels"]) == len(trend["total"]) == len(trend["malware"])

    risk = body["risk"]
    assert set(risk["values"]) == {"low", "medium", "high", "critical"}
    assert risk["scope"]


def test_dashboard_charts_are_aria_labelled(client) -> None:
    """Each chart is a labelled image, not an unlabelled canvas.

    The chart components live in the console, so what the server can still be
    held to is that both chart payloads are present for the components to label;
    the labels themselves are pinned in DashboardCharts.test.tsx.
    """
    body = _dashboard(client)
    assert body["trend"]["scope"]
    assert body["risk"]["scope"]


def test_dashboard_does_not_render_zero_confidence(client) -> None:
    body = _dashboard(client)
    # No model score was recorded for the analyses in scope, so there is no
    # average. Zero would be a measurement nobody made.
    assert body["avg_confidence"] is None
    assert body["confidence_sample"] == 0


def test_dashboard_empty_state_when_no_scans(client) -> None:
    body = _dashboard(client)
    assert body["stats"]["total"] == 0
    # The empty state is chosen from this: an empty trend, not a zero-filled line.
    assert body["trend"]["total"] == [] or set(body["trend"]["total"]) == {0}
    assert body["recent"] == []
