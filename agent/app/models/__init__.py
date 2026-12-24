"""Local-first model gateway, provider factories, and offline mock provider."""
from app.models.gateway import (
    ModelGateway,
    ModelProviderError,
    ModelRole,
    OllamaProvider,
    OpenAICompatibleProvider,
)
from app.models.hosted import create_hosted_provider
from app.models.local import create_local_provider
from app.models.mock import DeterministicMockModel

__all__ = [
    "ModelGateway",
    "ModelProviderError",
    "ModelRole",
    "OllamaProvider",
    "OpenAICompatibleProvider",
    "create_hosted_provider",
    "create_local_provider",
    "DeterministicMockModel",
]
