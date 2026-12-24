"""Explicitly enabled OpenAI-compatible hosted fallback factory."""
from app.config import Settings
from app.models.gateway import OpenAICompatibleProvider


def create_hosted_provider(settings: Settings) -> OpenAICompatibleProvider | None:
    """Return a hosted provider only when fallback is explicitly enabled."""
    if not settings.hosted_fallback_enabled:
        return None
    if not settings.hosted_model_url or not settings.hosted_model_name:
        raise ValueError(
            "enabled hosted fallback requires HOSTED_MODEL_URL and HOSTED_MODEL_NAME"
        )
    return OpenAICompatibleProvider(
        settings.hosted_model_url,
        settings.hosted_model_name,
        settings.hosted_model_api_key,
        settings.hosted_model_timeout_seconds,
    )
