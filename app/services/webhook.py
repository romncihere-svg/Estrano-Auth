from __future__ import annotations

import asyncio
import logging
from collections import deque
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Optional

import httpx
from sqlalchemy import update

from app.config import Settings
from app.models import AuthActivityLog

logger = logging.getLogger("licensing.webhook")

EVENT_COLORS = {
    "login_success": 0x2ECC71,
    "login_failed": 0xE67E22,
    "expired": 0xF39C12,
    "banned": 0xE74C3C,
    "paused": 0xF1C40F,
    "hwid_mismatch": 0xC0392B,
    "hwid_reset": 0x5865F2,
}

EVENT_TITLES = {
    "login_success": "Authentication Succeeded",
    "login_failed": "Authentication Failed",
    "expired": "Expired Subscription Login Attempt",
    "banned": "Banned Account Login Attempt",
    "paused": "Paused Subscription Login Attempt",
    "hwid_mismatch": "HWID Mismatch Denied",
    "hwid_reset": "HWID Binding Reset",
}


@dataclass(frozen=True)
class AuthEventPayload:
    event_id: str
    event_type: str
    user_id: Optional[str]
    discord_username: Optional[str]
    discord_avatar_url: Optional[str]
    license_id_masked: Optional[str]
    session_id: Optional[str]
    client_ip: Optional[str]
    hwid_enabled: Optional[bool]
    result: str
    reason: Optional[str]
    timestamp: datetime


def build_discord_embed(event: AuthEventPayload) -> dict[str, Any]:
    """Build a sanitized Discord embed without secrets, tokens, passwords, or raw HWIDs."""
    ts_utc = event.timestamp.astimezone(timezone.utc)
    title = EVENT_TITLES.get(event.event_type, f"Auth Event: {event.event_type}")
    color = EVENT_COLORS.get(event.event_type, 0x95A5A6)

    fields: list[dict[str, Any]] = [
        {"name": "Discord Username", "value": event.discord_username or "Unverified", "inline": True},
        {"name": "Discord User ID", "value": f"`{event.user_id or 'unknown'}`", "inline": True},
        {"name": "Result", "value": f"`{event.result}`", "inline": True},
        {"name": "Client IP", "value": f"`{event.client_ip or 'unknown'}`", "inline": True},
        {"name": "License ID", "value": f"`{event.license_id_masked or 'N/A'}`", "inline": True},
        {
            "name": "HWID Status",
            "value": "Enabled" if event.hwid_enabled is True else ("Disabled" if event.hwid_enabled is False else "N/A"),
            "inline": True,
        },
        {"name": "Session ID", "value": f"`{event.session_id or 'N/A'}`", "inline": True},
        {"name": "Timestamp (UTC)", "value": ts_utc.strftime("%Y-%m-%d %H:%M:%S UTC"), "inline": True},
    ]
    if event.reason:
        fields.append({"name": "Details", "value": event.reason[:256], "inline": False})

    embed: dict[str, Any] = {
        "title": title,
        "color": color,
        "fields": fields,
        "timestamp": ts_utc.isoformat(),
        "footer": {"text": f"Event ID: {event.event_id}"},
    }
    if event.discord_avatar_url:
        embed["thumbnail"] = {"url": event.discord_avatar_url}
    return {"embeds": [embed]}


class WebhookDispatcher:
    """Async Discord webhook sender with deduplication and bounded exponential backoff."""

    def __init__(self, settings: Settings, session_factory=None) -> None:
        self.settings = settings
        self.session_factory = session_factory
        self._seen_events: set[str] = set()
        self._seen_order: deque[str] = deque(maxlen=4096)
        self._tasks: set[asyncio.Task[Any]] = set()

    def _mark_seen(self, event_id: str) -> bool:
        if event_id in self._seen_events:
            return False
        if len(self._seen_order) == self._seen_order.maxlen:
            oldest = self._seen_order.popleft()
            self._seen_events.discard(oldest)
        self._seen_events.add(event_id)
        self._seen_order.append(event_id)
        return True

    def dispatch_async(self, event: AuthEventPayload) -> None:
        """Schedule webhook delivery in the background without blocking the auth response."""
        if not self.settings.DISCORD_WEBHOOK_URL.strip():
            return
        if not self._mark_seen(event.event_id):
            return
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            return
        task = loop.create_task(self.send_with_retry(event))
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)

    async def send_with_retry(self, event: AuthEventPayload) -> bool:
        url = self.settings.DISCORD_WEBHOOK_URL.strip()
        if not url:
            return False

        payload = build_discord_embed(event)
        max_attempts = max(1, self.settings.WEBHOOK_MAX_RETRIES)

        for attempt in range(1, max_attempts + 1):
            try:
                async with httpx.AsyncClient(timeout=self.settings.WEBHOOK_TIMEOUT_SECONDS) as client:
                    resp = await client.post(url, json=payload)
                if 200 <= resp.status_code < 300:
                    self._mark_db_delivered(event.event_id)
                    return True
                if resp.status_code == 429:
                    retry_after = float(resp.headers.get("Retry-After", "1.0"))
                    await asyncio.sleep(min(retry_after, 10.0))
                    continue
                if resp.status_code < 500:
                    logger.warning("Webhook rejected with status %s for event %s", resp.status_code, event.event_id)
                    return False
            except Exception as exc:
                logger.warning("Webhook attempt %d/%d failed for %s: %s", attempt, max_attempts, event.event_id, exc)

            if attempt < max_attempts:
                await asyncio.sleep(min(0.5 * (2 ** (attempt - 1)), 8.0))

        return False

    def _mark_db_delivered(self, event_id: str) -> None:
        if self.session_factory is None:
            return
        session = self.session_factory()
        try:
            with session.begin():
                session.execute(
                    update(AuthActivityLog)
                    .where(AuthActivityLog.event_id == event_id)
                    .values(webhook_delivered=True)
                )
        except Exception:
            session.rollback()
        finally:
            session.close()
