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


def test_dashboard_stat_tiles_are_labelled(client) -> None:
    response = client.get("/dashboard")
    assert response.status_code == 200

    expected = {
        "Files analysed",
        "Malicious",
        "Suspicious",
        "Low risk",
        "Benign",
        "Inconclusive",
        "Failed",
    }
    stat_lists = []
    for description_list in _find_all(_parse(response.text), "dl"):
        labels = {
            _normalise(term.text)
            for term in _find_all(description_list, "dt")
        }
        if labels == expected:
            stat_lists.append(description_list)

    assert len(stat_lists) == 1, "the seven statistics must share one labelled list"
    values = _find_all(stat_lists[0], "dd")
    assert len(values) == 7
    assert all(_normalise(value.text) for value in values)


def test_dashboard_has_a_text_equivalent_for_each_chart(client) -> None:
    response = client.get("/dashboard")
    assert response.status_code == 200
    detection_data, threat_data = _chart_payloads(response.text)
    tables = _find_all(_parse(response.text), "table")

    detection_tables = [
        table
        for table in tables
        if [
            _normalise(header.text).casefold()
            for header in _find_all(table, "th")
        ] == ["day", "total", "malware"]
    ]
    threat_tables = [
        table
        for table in tables
        if [
            _normalise(header.text).casefold()
            for header in _find_all(table, "th")
        ] == ["level", "count"]
    ]

    assert len(detection_tables) == 1
    assert len(threat_tables) == 1
    assert _visible(detection_tables[0])
    assert _visible(threat_tables[0])

    detection_rows = _table_rows(detection_tables[0])
    expected_detection_rows = list(
        zip(
            detection_data["labels"],
            detection_data["total"],
            detection_data["malware"],
        )
    )
    assert detection_rows == [tuple(map(str, row)) for row in expected_detection_rows]

    threat_rows = [
        (level.casefold(), count)
        for level, count in _table_rows(threat_tables[0])
    ]
    expected_threat_rows = [
        (str(level).casefold(), str(count)) for level, count in threat_data.items()
    ]
    assert sorted(threat_rows) == sorted(expected_threat_rows)


def test_dashboard_charts_are_aria_labelled(client) -> None:
    response = client.get("/dashboard")
    assert response.status_code == 200

    canvases = _find_all(_parse(response.text), "canvas")
    assert len(canvases) == 2
    for canvas in canvases:
        assert canvas.attrs.get("role") == "img"
        assert canvas.attrs.get("aria-label", "").strip()


def test_dashboard_does_not_render_zero_confidence(client) -> None:
    response = client.get("/dashboard")
    assert response.status_code == 200

    confidence_lines = [
        node
        for node in _find_all(_parse(response.text), "p")
        if "average malicious-class model score" in node.text.casefold()
    ]
    assert len(confidence_lines) == 1
    confidence_text = confidence_lines[0].text
    assert "0%" not in confidence_text
    assert "unavailable" in confidence_text.casefold() or "—" in confidence_text


def test_dashboard_empty_state_when_no_scans(client) -> None:
    response = client.get("/dashboard")
    assert response.status_code == 200

    detection_data, _ = _chart_payloads(response.text)
    assert detection_data["labels"] == []

    empty_states = [
        node
        for node in _find_all(_parse(response.text), "div")
        if "mg-empty" in node.attrs.get("class", "").split()
    ]
    assert empty_states
    assert any(
        "no scans yet" in node.text.casefold()
        for node in empty_states
    )
