"""The desktop lifecycle route must stay invisible and token-protected."""

from __future__ import annotations

import importlib

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient


@pytest.fixture(autouse=True)
def _restore_route_token(monkeypatch):
    yield
    monkeypatch.delenv("MALGUARD_DESKTOP_TOKEN", raising=False)
    importlib.reload(importlib.import_module("malguard.api.routes.desktop"))


def _client(monkeypatch, token: str | None):
    if token is None:
        monkeypatch.delenv("MALGUARD_DESKTOP_TOKEN", raising=False)
    else:
        monkeypatch.setenv("MALGUARD_DESKTOP_TOKEN", token)
    module = importlib.import_module("malguard.api.routes.desktop")
    module = importlib.reload(module)
    app = FastAPI()
    app.include_router(module.router)
    return app, TestClient(app)


def test_route_is_404_without_a_configured_token(monkeypatch):
    app, client = _client(monkeypatch, None)
    assert client.post("/__desktop/shutdown").status_code == 404
    assert getattr(app.state, "uvicorn_server", None) is None


def test_route_rejects_a_wrong_token(monkeypatch):
    _, client = _client(monkeypatch, "expected-token")
    response = client.post(
        "/__desktop/shutdown",
        headers={"X-MalGuard-Desktop-Token": "wrong-token"},
    )
    assert response.status_code == 403


def test_route_asks_uvicorn_to_exit_with_the_right_token(monkeypatch):
    app, client = _client(monkeypatch, "expected-token")

    class Server:
        should_exit = False

    server = Server()
    app.state.uvicorn_server = server
    response = client.post(
        "/__desktop/shutdown",
        headers={"X-MalGuard-Desktop-Token": "expected-token"},
    )

    assert response.status_code == 200
    assert server.should_exit is True
