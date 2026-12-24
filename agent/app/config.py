"""Runtime configuration from environment variables."""
from __future__ import annotations

import os
from dataclasses import dataclass


@dataclass(frozen=True)
class Settings:
    database_url: str = "postgresql+psycopg://localhost/shaastra_incidents"
    local_model_url: str = "http://localhost:11434"
    local_model_name: str = "qwen2.5:7b"
    model_timeout_seconds: float = 20.0
    hosted_model_url: str = ""
    hosted_model_name: str = ""
    hosted_model_api_key: str = ""
    hosted_fallback_enabled: bool = False
    hosted_model_timeout_seconds: float = 20.0


def _boolean(name: str, default: bool = False) -> bool:
    return os.getenv(name, str(default)).strip().lower() in {"1", "true", "yes", "on"}


def load_settings() -> Settings:
    """Read deployment settings without loading dotenv files or secrets from disk."""
    return Settings(
        database_url=os.getenv("DATABASE_URL", Settings.database_url),
        local_model_url=os.getenv("LOCAL_MODEL_URL", Settings.local_model_url),
        local_model_name=os.getenv("LOCAL_MODEL_NAME", Settings.local_model_name),
        model_timeout_seconds=float(os.getenv("MODEL_TIMEOUT_SECONDS", "20")),
        hosted_model_url=os.getenv("HOSTED_MODEL_URL", ""),
        hosted_model_name=os.getenv("HOSTED_MODEL_NAME", ""),
        hosted_model_api_key=os.getenv("HOSTED_MODEL_API_KEY", ""),
        hosted_fallback_enabled=_boolean("HOSTED_FALLBACK_ENABLED"),
        hosted_model_timeout_seconds=float(os.getenv("HOSTED_MODEL_TIMEOUT_SECONDS", "20")),
    )
