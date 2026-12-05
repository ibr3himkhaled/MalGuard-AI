"""A recorded selection is authoritative for inference, not re-derived on read."""

from __future__ import annotations

import json

from malguard.ml.model_selection import (
    ModelSelectionManager,
    SELECTION_POLICY_VERSION,
    route_selections_path,
)


def _sidecar(model_dir, name, version, mcc):
    payload = {
        "name": name,
        "version": version,
        "model_type": "xgboost",
        "target_analyzer": "pdf",
        "feature_names": ["f0", "f1"],
        "metrics": {
            "validation": {
                "accuracy": mcc,
                "mcc": mcc,
                "recall": 0.9,
                "false_positive_rate": 0.01,
            }
        },
        "activation_policy": {"mode": "report_only"},
        "provenance": {"worst_evidence_class": "C", "artifact_sha256": "0" * 64},
    }
    (model_dir / f"{name}_v{version}.json").write_text(json.dumps(payload), encoding="utf-8")


def test_recorded_selection_is_honoured_by_a_fresh_manager(tmp_path):
    _sidecar(tmp_path, "stronger", "0.1.0", 0.95)
    _sidecar(tmp_path, "weaker", "0.2.0", 0.60)

    first = ModelSelectionManager(tmp_path)
    automatic = first.get_route_selection("pdf")
    assert automatic is not None and automatic.selected_candidate == "stronger"

    # Record a different, still-eligible candidate as the accepted decision.
    first.activate_selection("pdf", "weaker", "0.2.0")
    second = ModelSelectionManager(tmp_path)
    recorded = second.get_route_selection("pdf")
    assert recorded is not None
    assert recorded.selected_candidate == "weaker"
    assert recorded.version == "0.2.0"
    assert route_selections_path(tmp_path).exists()


def test_stale_policy_selection_is_re_evaluated(tmp_path):
    _sidecar(tmp_path, "stronger", "0.1.0", 0.95)
    _sidecar(tmp_path, "weaker", "0.2.0", 0.60)

    stale = {
        "pdf": {
            "route": "pdf",
            "selected_candidate": "weaker",
            "version": "0.2.0",
            "algorithm": "XGBoost",
            "artifact_sha256": "0" * 64,
            "schema_id": "s",
            "selection_policy_version": "1.0.0",
            "selection_reason": "old policy",
            "selected_at": "2026-01-01T00:00:00Z",
            "evidence_class": "provisional",
            "enforcement_mode": "report_only",
            "override": None,
        }
    }
    route_selections_path(tmp_path).write_text(json.dumps(stale), encoding="utf-8")

    mgr = ModelSelectionManager(tmp_path)
    sel = mgr.get_route_selection("pdf")
    assert sel is not None
    assert sel.selected_candidate == "stronger"
    assert sel.selection_policy_version == SELECTION_POLICY_VERSION


def test_recorded_override_of_ineligible_candidate_is_honoured(tmp_path):
    _sidecar(tmp_path, "stronger", "0.1.0", 0.95)
    _sidecar(tmp_path, "weaker", "0.2.0", 0.10)  # below recall/MCC gates

    first = ModelSelectionManager(tmp_path)
    assert first.get_route_selection("pdf").selected_candidate == "stronger"
    first.activate_selection("pdf", "weaker", "0.2.0", actor="admin", override=True)

    second = ModelSelectionManager(tmp_path)
    recorded = second.get_route_selection("pdf")
    assert recorded is not None
    assert recorded.selected_candidate == "weaker"
    assert recorded.override == {"actor": "admin", "override": True}
