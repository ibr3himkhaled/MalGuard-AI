"""Route inventory must come from the registry, not a hardcoded guess."""

from __future__ import annotations

import json

from malguard.ml.model_selection import (
    PRODUCTION_ROUTES,
    ModelSelectionManager,
)


def _sidecar(model_dir, route: str):
    (model_dir / f"probe_v0.1.0_{route}.json").write_text(
        json.dumps(
            {
                "name": f"probe_{route}",
                "version": "0.1.0",
                "model_type": "xgboost",
                "target_analyzer": route,
                "feature_names": ["f0"],
                "metrics": {},
            }
        ),
        encoding="utf-8",
    )


def test_discover_routes_includes_all_configured_routes():
    mgr = ModelSelectionManager()
    assert set(PRODUCTION_ROUTES).issubset(set(mgr.discover_routes()))


def test_discover_routes_includes_registered_route_not_in_config(tmp_path):
    _sidecar(tmp_path, "future_route")
    mgr = ModelSelectionManager(tmp_path)
    assert "future_route" in mgr.discover_routes()


def test_discover_routes_excludes_non_registry_contracts(tmp_path):
    for route in ("universal", "archive", "script"):
        _sidecar(tmp_path, route)
    mgr = ModelSelectionManager(tmp_path)
    discovered = set(mgr.discover_routes())
    assert discovered.isdisjoint({"universal", "archive", "script"})
    # ``apk`` is a first-class central route now, discovered separately from a
    # registry sidecar (see malguard.ml.apk_candidate).
    assert "apk" in discovered


def test_discover_routes_is_deterministic(tmp_path):
    _sidecar(tmp_path, "future_route")
    mgr = ModelSelectionManager(tmp_path)
    assert mgr.discover_routes() == mgr.discover_routes()
