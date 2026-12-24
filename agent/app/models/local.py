"""Ollama-compatible local-first model provider factory."""
from app.config import Settings
from app.models.gateway import OllamaProvider


def create_local_provider(settings: Settings) -> OllamaProvider:
    """Build the configured local model provider."""
    return OllamaProvider(
        settings.local_model_url,
        settings.local_model_name,
        settings.model_timeout_seconds,
    )
