"""Regression tests: export custody must replay durable case actions only.

stdlib unittest only; SQLAlchemy and the application package graph are stubbed
so the export helper can be exercised without the installed dependencies.
"""

from __future__ import annotations

import importlib.util
import sys
import types
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

BASE = Path(__file__).resolve().parents[3]
SOURCE = BASE / "malguard" / "forensics" / "evidence_package.py"
PROVENANCE_SOURCE = BASE / "malguard" / "security_intelligence" / "provenance.py"

DURABLE_TS = "2026-01-02T03:04:05+00:00"
EXPORT_TS = "2026-11-30T12:00:00+00:00"


class _Query:
    def where(self, *args):  # noqa: ANN002
        return self

    def order_by(self, *args):  # noqa: ANN002
        return self


class _Result:
    def __init__(self, rows) -> None:
        self._rows = list(rows)

    def scalars(self):
        return self

    def all(self):
        return self._rows


class _Db:
    def __init__(self, rows) -> None:
        self.rows = rows

    def execute(self, query: _Query) -> _Result:
        return _Result(self.rows)


class _TimelineEvent:
    _stub_kind = "timeline"
    case_id = "case_id"
    created_at = "created_at"
    id = "id"


def _load_module(rows):
    sa = types.ModuleType("sqlalchemy")
    sa.select = lambda *args: _Query()
    orm = types.ModuleType("sqlalchemy.orm")
    orm.Session = object
    sa.orm = orm

    def _module(name: str, **attrs) -> types.ModuleType:
        mod = types.ModuleType(name)
        mod.__path__ = []  # type: ignore[attr-defined]
        for key, value in attrs.items():
            setattr(mod, key, value)
        return mod

    prov_spec = importlib.util.spec_from_file_location(
        "provenance_for_export", PROVENANCE_SOURCE
    )
    assert prov_spec is not None and prov_spec.loader is not None
    provenance = importlib.util.module_from_spec(prov_spec)
    sys.modules[prov_spec.name] = provenance
    prov_spec.loader.exec_module(provenance)

    log = types.SimpleNamespace(
        info=lambda *a, **k: None,
        warning=lambda *a, **k: None,
        debug=lambda *a, **k: None,
        exception=lambda *a, **k: None,
    )
    modules = {
        "sqlalchemy": sa,
        "sqlalchemy.orm": orm,
        "malguard": _module("malguard"),
        "malguard.api": _module("malguard.api"),
        "malguard.api.analysis_store": _module(
            "malguard.api.analysis_store",
            analysis_store=types.SimpleNamespace(get=lambda aid: None),
        ),
        "malguard.common": _module("malguard.common"),
        "malguard.common.utils": _module("malguard.common.utils"),
        "malguard.common.utils.logger": _module(
            "malguard.common.utils.logger", get_logger=lambda name: log
        ),
        "malguard.db": _module("malguard.db"),
        "malguard.db.models": _module("malguard.db.models"),
        "malguard.db.models.case": _module(
            "malguard.db.models.case",
            InvestigationCase=type("InvestigationCase", (), {}),
            CaseTimelineEvent=_TimelineEvent,
        ),
        "malguard.db.session": _module(
            "malguard.db.session", session_scope=lambda: None
        ),
        "malguard.forensics": _module("malguard.forensics"),
        "malguard.forensics.case_store": _module(
            "malguard.forensics.case_store",
            case_store=types.SimpleNamespace(),
        ),
        "malguard.report": _module("malguard.report"),
        "malguard.report.generator": _module(
            "malguard.report.generator", report_generator=types.SimpleNamespace()
        ),
        "malguard.security": _module("malguard.security"),
        "malguard.security.access_control": _module(
            "malguard.security.access_control", Principal=type("Principal", (), {})
        ),
        "malguard.security_intelligence": _module("malguard.security_intelligence"),
        "malguard.security_intelligence.provenance": provenance,
        "malguard.security_intelligence.stix": _module(
            "malguard.security_intelligence.stix",
            STIXBuilder=type("STIXBuilder", (), {}),
            STIXValidator=type("STIXValidator", (), {}),
        ),
    }
    with mock.patch.dict(sys.modules, modules):
        spec = importlib.util.spec_from_file_location(
            "evidence_package_under_test", SOURCE
        )
        assert spec is not None and spec.loader is not None
        mod = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = mod
        try:
            spec.loader.exec_module(mod)
        finally:
            sys.modules.pop(spec.name, None)
    return mod


def _event(event_type, actor, *, timestamp=DURABLE_TS, reference_id=None):
    return types.SimpleNamespace(
        created_at=datetime.fromisoformat(timestamp),
        event_type=event_type,
        actor=actor,
        reference_id=reference_id,
        description=f"{event_type} recorded",
    )


class EvidenceCustodyTests(unittest.TestCase):
    def test_custody_replays_durable_events_with_original_time_and_actor(self) -> None:
        rows = [
            _event("case_created", "creator", reference_id="case-1"),
            _event("analysis_linked", "linking-analyst", reference_id="an-1"),
        ]
        mod = _load_module(rows)
        db = _Db(rows)
        row = types.SimpleNamespace(id="row-1", case_number="case-1")

        custody = mod._build_custody(db, row, EXPORT_TS)

        events = custody["events"]
        self.assertEqual(
            [e["action"] for e in events], ["case_created", "analysis_linked"]
        )
        self.assertEqual(events[0]["timestamp"], DURABLE_TS)
        self.assertEqual(events[0]["actor"], "creator")
        self.assertEqual(events[1]["actor"], "linking-analyst")
        self.assertEqual(events[1]["input_reference"], "an-1")
        self.assertTrue(custody["chain_valid"])
        self.assertEqual(custody["source"], "case_timeline_events")
        self.assertTrue(custody["limitations"])

    def test_no_export_time_event_is_invented(self) -> None:
        rows = [_event("case_created", "creator")]
        mod = _load_module(rows)
        custody = mod._build_custody(
            _Db(rows), types.SimpleNamespace(id="row-1", case_number="case-1"), EXPORT_TS
        )

        actions = [e["action"] for e in custody["events"]]
        self.assertNotIn("evidence_exported", actions)
        self.assertNotIn("case_created_at_export", actions)
        self.assertTrue(
            any("export" in note.lower() for note in custody["limitations"])
        )

    def test_real_export_event_from_timeline_is_included(self) -> None:
        rows = [
            _event("case_created", "creator"),
            _event(
                "evidence_exported",
                "exporter",
                timestamp="2026-01-04T00:00:00+00:00",
                reference_id="MalGuard_Case_Export.zip",
            ),
        ]
        mod = _load_module(rows)
        custody = mod._build_custody(
            _Db(rows), types.SimpleNamespace(id="row-1", case_number="case-1"), EXPORT_TS
        )

        self.assertEqual(
            custody["events"][-1]["action"], "evidence_exported"
        )
        self.assertEqual(
            custody["events"][-1]["timestamp"], "2026-01-04T00:00:00+00:00"
        )
        self.assertTrue(custody["chain_valid"])

    def test_unattributed_durable_event_is_not_assigned_to_exporter(self) -> None:
        rows = [_event("case_created", None)]
        mod = _load_module(rows)
        custody = mod._build_custody(
            _Db(rows), types.SimpleNamespace(id="row-1", case_number="case-1"), EXPORT_TS
        )

        self.assertEqual(custody["events"][0]["actor"], "unknown")


if __name__ == "__main__":
    unittest.main()
