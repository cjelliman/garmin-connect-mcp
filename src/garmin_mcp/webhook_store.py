"""Bounded, idempotent in-memory store for Garmin Partner API push/ping webhook events."""

from __future__ import annotations

import datetime as dt
import hashlib
import json
from collections import deque
from dataclasses import asdict, dataclass
from typing import Any


@dataclass(frozen=True)
class WebhookEvent:
    event_id: str
    received_at: str
    event_types: list[str]
    payload: dict[str, Any]


class WebhookEventStore:
    """Stores recent Garmin webhook payloads with deduplication and bounded memory."""

    def __init__(self, max_events: int = 500) -> None:
        self._max_events = max_events
        self._events: deque[WebhookEvent] = deque(maxlen=max_events)
        self._seen_ids: deque[str] = deque(maxlen=max_events * 2)
        self._seen_set: set[str] = set()

    def record(self, payload: dict[str, Any]) -> tuple[WebhookEvent, bool]:
        """Record a webhook payload idempotently. Returns (event, is_duplicate)."""
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        event_id = hashlib.sha256(canonical).hexdigest()[:24]
        if event_id in self._seen_set:
            for existing in reversed(self._events):
                if existing.event_id == event_id:
                    return existing, True
            # Seen recently even if evicted from event window
            return (
                WebhookEvent(
                    event_id=event_id,
                    received_at=dt.datetime.now(dt.timezone.utc).isoformat(),
                    event_types=sorted(payload.keys()),
                    payload=payload,
                ),
                True,
            )

        if len(self._seen_ids) == self._seen_ids.maxlen:
            evicted = self._seen_ids.popleft()
            self._seen_set.discard(evicted)
        self._seen_ids.append(event_id)
        self._seen_set.add(event_id)

        event = WebhookEvent(
            event_id=event_id,
            received_at=dt.datetime.now(dt.timezone.utc).isoformat(),
            event_types=sorted(payload.keys()),
            payload=payload,
        )
        self._events.append(event)
        return event, False

    def list_events(self, event_type: str | None = None, limit: int = 20) -> list[dict[str, Any]]:
        """Return most recent events, optionally filtered by top-level Garmin summary key."""
        clamped = max(1, min(limit, 100))
        results: list[dict[str, Any]] = []
        for event in reversed(self._events):
            if event_type and event_type not in event.event_types:
                continue
            results.append(asdict(event))
            if len(results) >= clamped:
                break
        return results

    @property
    def count(self) -> int:
        return len(self._events)
