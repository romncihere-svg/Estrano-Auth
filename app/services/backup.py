from __future__ import annotations

import base64
import json
import logging
import threading
from datetime import datetime
from typing import Any

import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import Settings
from app.database import SessionLocal
from app.models import License, utcnow

logger = logging.getLogger("licensing.backup")
_backup_lock = threading.Lock()


def _dt_to_iso(dt: datetime | None) -> str | None:
    return dt.isoformat() if dt is not None else None


def _iso_to_dt(raw: str | None) -> datetime | None:
    if not raw:
        return None
    return datetime.fromisoformat(raw)


def export_licenses_snapshot(session: Session) -> dict[str, Any]:
    """Export all licenses to a portable JSON-serializable snapshot (no secrets/raw keys)."""
    rows = session.execute(select(License).order_by(License.id.asc())).scalars().all()
    items = [
        {
            "license_id": r.license_id,
            "user_id": r.user_id,
            "key_hash": r.key_hash,
            "key_prefix": r.key_prefix,
            "status": r.status,
            "ban_reason": r.ban_reason,
            "is_permanent": r.is_permanent,
            "started_at": _dt_to_iso(r.started_at),
            "expires_at": _dt_to_iso(r.expires_at),
            "paused_at": _dt_to_iso(r.paused_at),
            "remaining_seconds_on_pause": r.remaining_seconds_on_pause,
            "hwid_enabled": r.hwid_enabled,
            "hwid_hash": r.hwid_hash,
            "discord_username": r.discord_username,
            "discord_avatar_url": r.discord_avatar_url,
            "discord_verified_at": _dt_to_iso(r.discord_verified_at),
            "created_by": r.created_by,
            "created_at": _dt_to_iso(r.created_at),
            "updated_at": _dt_to_iso(r.updated_at),
        }
        for r in rows
    ]
    return {
        "version": 1,
        "exported_at": utcnow().isoformat(),
        "count": len(items),
        "licenses": items,
    }


def restore_snapshot(session: Session, snapshot: dict[str, Any]) -> int:
    """Idempotently restore licenses from a backup snapshot into the active database."""
    restored = 0
    for item in snapshot.get("licenses", []):
        existing = session.execute(select(License).where(License.user_id == item["user_id"])).scalar_one_or_none()
        if existing is not None:
            continue
        lic = License(
            license_id=item["license_id"],
            user_id=item["user_id"],
            key_hash=item["key_hash"],
            key_prefix=item["key_prefix"],
            status=item["status"],
            ban_reason=item.get("ban_reason"),
            is_permanent=bool(item.get("is_permanent", False)),
            started_at=_iso_to_dt(item.get("started_at")) or utcnow(),
            expires_at=_iso_to_dt(item.get("expires_at")),
            paused_at=_iso_to_dt(item.get("paused_at")),
            remaining_seconds_on_pause=item.get("remaining_seconds_on_pause"),
            hwid_enabled=bool(item.get("hwid_enabled", True)),
            hwid_hash=item.get("hwid_hash"),
            discord_username=item.get("discord_username"),
            discord_avatar_url=item.get("discord_avatar_url"),
            discord_verified_at=_iso_to_dt(item.get("discord_verified_at")),
            created_by=item.get("created_by", "backup_restore"),
            created_at=_iso_to_dt(item.get("created_at")) or utcnow(),
            updated_at=_iso_to_dt(item.get("updated_at")) or utcnow(),
        )
        session.add(lic)
        restored += 1
    session.flush()
    return restored


def push_backup_to_github(settings: Settings, snapshot: dict[str, Any]) -> bool:
    """Commit the JSON snapshot to GitHub via the Contents API."""
    token = settings.GITHUB_BACKUP_TOKEN.strip()
    repo = settings.GITHUB_BACKUP_REPO.strip()
    path = settings.GITHUB_BACKUP_PATH.strip().lstrip("/")
    branch = settings.GITHUB_BACKUP_BRANCH.strip() or "main"
    if not token or not repo or not path:
        return False

    api_url = f"https://api.github.com/repos/{repo}/contents/{path}"
    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    content_bytes = json.dumps(snapshot, indent=2).encode("utf-8")
    content_b64 = base64.b64encode(content_bytes).decode("ascii")

    with _backup_lock:
        try:
            with httpx.Client(timeout=10.0) as client:
                get_resp = client.get(api_url, params={"ref": branch}, headers=headers)
                sha: str | None = None
                if get_resp.status_code == 200:
                    sha = get_resp.json().get("sha")
                elif get_resp.status_code != 404:
                    logger.warning("GitHub backup GET failed (%s): %s", get_resp.status_code, get_resp.text[:200])
                    return False

                body: dict[str, Any] = {
                    "message": f"chore(backup): sync {snapshot.get('count', 0)} licenses",
                    "content": content_b64,
                    "branch": branch,
                }
                if sha:
                    body["sha"] = sha

                put_resp = client.put(api_url, headers=headers, json=body)
                if 200 <= put_resp.status_code < 300:
                    return True
                logger.warning("GitHub backup PUT failed (%s): %s", put_resp.status_code, put_resp.text[:200])
                return False
        except Exception as exc:
            logger.warning("GitHub backup exception: %s", exc)
            return False


def trigger_github_backup_async(settings: Settings, session_factory=None) -> None:
    """Snapshot the database and push to GitHub in a background thread."""
    if not settings.GITHUB_BACKUP_TOKEN.strip():
        return
    factory = session_factory or SessionLocal

    def _worker() -> None:
        session = factory()
        try:
            snapshot = export_licenses_snapshot(session)
        finally:
            session.close()
        push_backup_to_github(settings, snapshot)

    threading.Thread(target=_worker, daemon=True).start()
