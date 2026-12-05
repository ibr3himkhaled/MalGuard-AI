"""Regression tests for durable timestamps in the custody ledger.

stdlib unittest only; the provenance module is loaded directly from its file so
the test does not import the wider security_intelligence package.
"""

from __future__ import annotations

import importlib.util
import sys
import unittest
from pathlib import Path
from unittest import mock

SOURCE = (
    Path(__file__).resolve().parents[3]
    / "malguard"
    / "security_intelligence"
    / "provenance.py"
)
DURABLE_TS = "2026-01-02T03:04:05+00:00"


def _load_provenance():
    spec = importlib.util.spec_from_file_location(
        "provenance_under_test", SOURCE
    )
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    with mock.patch.dict(sys.modules, {spec.name: mod}):
        spec.loader.exec_module(mod)
    return mod


class CustodyProvenanceTests(unittest.TestCase):
    def test_add_event_accepts_durable_timestamp(self) -> None:
        mod = _load_provenance()
        ledger = mod.ChainOfCustodyLedger(case_id="case-1")

        event = ledger.add_event(
            evidence_id=None,
            actor="analyst",
            action="analysis_linked",
            timestamp=DURABLE_TS,
        )

        self.assertEqual(event.timestamp, DURABLE_TS)
        self.assertEqual(ledger.to_dict()["events"][0]["timestamp"], DURABLE_TS)
        self.assertTrue(ledger.verify_chain()["valid"])

    def test_default_timestamp_still_generated_for_new_actions(self) -> None:
        mod = _load_provenance()
        ledger = mod.ChainOfCustodyLedger(case_id="case-1")

        event = ledger.add_event(
            evidence_id=None, actor="analyst", action="case_created"
        )

        self.assertTrue(event.timestamp)
        self.assertIn("T", event.timestamp)

    def test_hash_chain_still_detects_tampering_with_durable_events(self) -> None:
        mod = _load_provenance()
        ledger = mod.ChainOfCustodyLedger(case_id="case-1")
        first = ledger.add_event(
            evidence_id=None,
            actor="analyst",
            action="case_created",
            timestamp=DURABLE_TS,
        )
        second = ledger.add_event(
            evidence_id=None,
            actor="analyst",
            action="evidence_exported",
            timestamp="2026-01-03T00:00:00+00:00",
        )
        self.assertEqual(second.previous_event_hash, first.current_event_hash)

        second.actor = "someone-else"

        report = ledger.verify_chain()
        self.assertFalse(report["valid"])
        self.assertEqual(len(report["tampered_events"]), 1)


if __name__ == "__main__":
    unittest.main()
