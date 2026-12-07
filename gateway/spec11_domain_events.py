"""SPEC-11 domain-event reference handler; execution wiring is intentionally explicit."""
from __future__ import annotations
from dataclasses import dataclass
from typing import Any, Mapping, Protocol

@dataclass(frozen=True)
class DomainEvent:
    event_id: str
    event_type: str
    event_version: int
    tenant_id: str
    aggregate_id: str
    aggregate_version: int
    hub_id: str | None
    payload: Mapping[str, Any]

class Consumer(Protocol):
    name: str
    def apply(self, event: DomainEvent) -> Mapping[str, Any] | None: ...

class StaleEvent(Exception): pass

VALID_CONSUMERS = {"kds", "ledger", "telegram"}
KDS_EVENTS = {"order.assigned_to_hub", "order.status_changed", "order.completed", "order.cancelled"}
LEDGER_EVENTS = {"order.completed", "order.cancelled"}
TELEGRAM_EVENTS = {"order.created", "order.confirmed", "order.assigned_to_hub", "order.status_changed", "order.completed", "order.cancelled"}

class OutboxDispatcher:
    """The repository must implement claim/ack/fail atomically with its projection."""
    def __init__(self, repo: Any, consumers: Mapping[str, Consumer], max_attempts: int = 12):
        unknown = set(consumers) - VALID_CONSUMERS
        if unknown: raise ValueError(f"unknown consumers: {sorted(unknown)}")
        self.repo, self.consumers, self.max_attempts = repo, consumers, max_attempts

    def dispatch_once(self, limit: int = 50) -> int:
        rows = self.repo.claim_outbox_deliveries(limit=limit)  # SKIP LOCKED + lease
        handled = 0
        for row in rows:
            event = DomainEvent(**row.event)
            consumer = self.consumers.get(row.consumer)
            if consumer is None or not self._eligible(event, row.consumer):
                self.repo.ack_delivery(row.event_id, row.consumer, {"skipped": True})
                handled += 1
                continue
            try:
                # Consumer projection and delivery ack must share one DB transaction.
                result = consumer.apply(event)
                self.repo.ack_delivery(row.event_id, row.consumer, result or {})
            except StaleEvent as exc:
                self.repo.quarantine_delivery(row.event_id, row.consumer, str(exc))
            except Exception as exc:
                self.repo.fail_delivery(row.event_id, row.consumer, str(exc), self.max_attempts)
            handled += 1
        return handled

    @staticmethod
    def _eligible(event: DomainEvent, consumer: str) -> bool:
        if consumer == "kds": return event.event_type in KDS_EVENTS and event.hub_id is not None
        if consumer == "ledger": return event.event_type in LEDGER_EVENTS
        if consumer == "telegram": return event.event_type in TELEGRAM_EVENTS
        return False


def append_event_and_delivery(repo: Any, event: DomainEvent) -> None:
    """Call inside the same transaction as the order/status mutation."""
    repo.insert_outbox_event_if_absent(event)  # unique logical key makes retries safe
    for consumer in VALID_CONSUMERS:
        if OutboxDispatcher._eligible(event, consumer):
            repo.insert_delivery_if_absent(event.event_id, consumer)
