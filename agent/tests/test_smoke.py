"""Smoke tests for package imports and environment configuration."""

from app import (
    casefile,
    detector_client,
    investigator,
    models,
    orchestrator,
    playbooks,
    reporting,
    toolbox,
)
from app.config import Settings, load_settings


def test_application_packages_import() -> None:
    assert all((
        casefile,
        detector_client,
        investigator,
        models,
        orchestrator,
        playbooks,
        reporting,
        toolbox,
    ))


def test_settings_use_local_defaults(monkeypatch) -> None:
    for name in ("DATABASE_URL", "LOCAL_MODEL_URL", "HOSTED_MODEL_URL", "HOSTED_MODEL_API_KEY"):
        monkeypatch.delenv(name, raising=False)
    settings = load_settings()
    assert settings.database_url == Settings.database_url
    assert settings.local_model_url == Settings.local_model_url
    assert settings.hosted_model_url == ""
    assert settings.hosted_model_api_key == ""


def test_settings_read_environment(monkeypatch) -> None:
    monkeypatch.setenv("DATABASE_URL", "postgresql+psycopg://example/db")
    monkeypatch.setenv("LOCAL_MODEL_URL", "http://model:11434")
    settings = load_settings()
    assert settings.database_url == "postgresql+psycopg://example/db"
    assert settings.local_model_url == "http://model:11434"
