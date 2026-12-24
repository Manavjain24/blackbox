"""Fixed allowlisted evidence requests with strict validation and timeouts."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as FutureTimeout
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from app.contracts import Evidence, EvidenceCategory, Incident
from app.toolbox.providers import EvidenceProvider


class ToolRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    category: EvidenceCategory
    limit: int = Field(default=5, ge=1, le=50)


class ToolExecutionError(RuntimeError):
    """Raised when a permitted evidence provider fails or times out."""


class EvidenceToolbox:
    allowed = frozenset(category for category in EvidenceCategory
                        if category != EvidenceCategory.DETECTOR_SIGNAL)

    def __init__(self, provider: EvidenceProvider, max_results: int = 50,
                 timeout_seconds: float = 3.0) -> None:
        if max_results < 1 or timeout_seconds <= 0:
            raise ValueError("positive result and timeout limits are required")
        self.provider = provider
        self.max_results = max_results
        self.timeout_seconds = timeout_seconds

    def collect(self, request: ToolRequest | dict[str, Any], incident: Incident) -> list[Evidence]:
        if not isinstance(request, ToolRequest):
            request = ToolRequest.model_validate(request)
        if request.category not in self.allowed:
            raise ValueError("evidence category is not allowlisted")
        executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="evidence-check")
        future = executor.submit(self.provider.collect, request.category, incident,
                                 min(request.limit, self.max_results), self.timeout_seconds)
        try:
            evidence = future.result(timeout=self.timeout_seconds)
        except FutureTimeout as exc:
            future.cancel()
            raise ToolExecutionError(f"evidence check timed out: {request.category.value}") from exc
        except Exception as exc:
            raise ToolExecutionError(
                f"evidence check failed: {request.category.value}: {exc}"
            ) from exc
        finally:
            executor.shutdown(wait=False, cancel_futures=True)
        if len(evidence) > min(request.limit, self.max_results):
            raise ToolExecutionError("evidence provider exceeded the configured result limit")
        for item in evidence:
            if item.category != request.category or item.incident_id not in (None, incident.id):
                raise ToolExecutionError(
                    "evidence provider returned mismatched case or category data"
                )
        return evidence
