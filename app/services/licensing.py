from __future__ import annotations

import hmac
import json
import re
import time
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Optional

from sqlalchemy import delete, select, update
from sqlalchemy.orm import Session

from app.config import Settings
from app.models import AccountStatus, AuditLog, AuthActivityLog, License, SessionRecord, UsedNonce, utcnow
from app.security import generate_id, generate_license_key, hash_with_pepper, mask_license_id, sign_session_token, verify_session_token
from app.services.webhook import AuthEventPayload

DURATION_PATTERN = re.compile(r"^\s*(\d+)\s*([mhd])\s*$", re.IGNORECASE)


class LicensingError(Exception):
    def __init__(self, code: str, message: str, status_code: int = 400) -> None:
        super().__init__(message)
        self.code, self.message, self.status_code = code, message, status_code


def ensure_utc(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)


def parse_duration(raw: str) -> tuple[Optional[timedelta], bool]:
    cleaned = raw.strip().lower()
    if cleaned in {"perm", "permanent", "lifetime"}:
        return None, True
    match = DURATION_PATTERN.match(cleaned)
    if not match:
        raise LicensingError("INVALID_DURATION", "Duration must be '<number><m|h|d>' (e.g. 30m, 12h, 7d) or 'permanent'.")
    amount, unit = int(match.group(1)), match.group(2).lower()
    if amount <= 0:
        raise LicensingError("INVALID_DURATION", "Duration amount must be greater than zero.")
    return {"m": timedelta(minutes=amount), "h": timedelta(hours=amount), "d": timedelta(days=amount)}[unit], False


def record_audit(session: Session, actor_id: str, action: str, target_user_id: str | None = None, details: dict | None = None) -> None:
    session.add(AuditLog(actor_id=str(actor_id), action=action, target_user_id=str(target_user_id) if target_user_id is not None else None, details=json.dumps(details, sort_keys=True) if details else None))


def _get_license_by_user(session: Session, user_id: str) -> License:
    lic = session.execute(select(License).where(License.user_id == user_id)).scalar_one_or_none()
    if lic is None:
        raise LicensingError("LICENSE_NOT_FOUND", f"No license found for user '{user_id}'.", 404)
    return lic


def _revoke_user_sessions(session: Session, user_id: str) -> None:
    session.execute(update(SessionRecord).where(SessionRecord.user_id == user_id).values(revoked=True))


@dataclass(frozen=True)
class CreatedLicenseResult:
    license_id: str
    user_id: str
    raw_key: str
    is_permanent: bool
    expires_at: Optional[datetime]
    hwid_enabled: bool


def create_license(session: Session, settings: Settings, actor_id: str, user_id: str, duration_str: str, hwid_enabled: bool) -> CreatedLicenseResult:
    user_id = user_id.strip()
    if not user_id or len(user_id) > 64:
        raise LicensingError("INVALID_USER_ID", "User ID must be between 1 and 64 characters.")
    if session.execute(select(License).where(License.user_id == user_id)).scalar_one_or_none():
        raise LicensingError("USER_ALREADY_EXISTS", f"User '{user_id}' already has a license.", 409)
    delta, permanent = parse_duration(duration_str)
    now = utcnow()
    raw_key = generate_license_key()
    license_id = generate_id("lic", 8)
    lic = License(license_id=license_id, user_id=user_id, key_hash=hash_with_pepper(raw_key, settings.LICENSE_PEPPER), key_prefix=raw_key[:8], status=AccountStatus.ACTIVE.value, is_permanent=permanent, started_at=now, expires_at=None if permanent else now + delta, hwid_enabled=hwid_enabled, created_by=str(actor_id))
    session.add(lic)
    session.flush()
    record_audit(session, actor_id, "license.create", user_id, {"license_id": license_id, "duration": duration_str, "is_permanent": permanent, "hwid_enabled": hwid_enabled})
    return CreatedLicenseResult(license_id, user_id, raw_key, permanent, lic.expires_at, hwid_enabled)


def ban_user(session: Session, actor_id: str, user_id: str, reason: str) -> License:
    lic = _get_license_by_user(session, user_id.strip())
    lic.status, lic.ban_reason = AccountStatus.BANNED.value, reason.strip() or "Banned by administrator"
    _revoke_user_sessions(session, lic.user_id)
    record_audit(session, actor_id, "license.ban", lic.user_id, {"reason": lic.ban_reason})
    return lic


def unban_user(session: Session, actor_id: str, user_id: str) -> License:
    lic = _get_license_by_user(session, user_id.strip())
    if lic.status != AccountStatus.BANNED.value:
        raise LicensingError("NOT_BANNED", f"User '{lic.user_id}' is not banned.")
    lic.status = AccountStatus.ACTIVE.value if lic.paused_at is None else AccountStatus.PAUSED.value
    lic.ban_reason = None
    record_audit(session, actor_id, "license.unban", lic.user_id)
    return lic


def pause_user(session: Session, actor_id: str, user_id: str) -> License:
    lic = _get_license_by_user(session, user_id.strip())
    if lic.status == AccountStatus.BANNED.value:
        raise LicensingError("USER_BANNED", "Cannot pause a banned user.")
    if lic.status == AccountStatus.PAUSED.value:
        raise LicensingError("ALREADY_PAUSED", f"User '{lic.user_id}' is already paused.")
    now = utcnow()
    remaining = None
    if not lic.is_permanent:
        exp = ensure_utc(lic.expires_at)
        if exp is None or exp <= now:
            raise LicensingError("SUBSCRIPTION_EXPIRED", "Cannot pause an expired subscription.")
        remaining = max(1, int((exp - now).total_seconds()))
    lic.status, lic.paused_at, lic.remaining_seconds_on_pause = AccountStatus.PAUSED.value, now, remaining
    _revoke_user_sessions(session, lic.user_id)
    record_audit(session, actor_id, "license.pause", lic.user_id, {"remaining_seconds": remaining})
    return lic


def unpause_user(session: Session, actor_id: str, user_id: str) -> License:
    lic = _get_license_by_user(session, user_id.strip())
    if lic.status != AccountStatus.PAUSED.value:
        raise LicensingError("NOT_PAUSED", f"User '{lic.user_id}' is not paused.")
    now = utcnow()
    if not lic.is_permanent:
        lic.expires_at = now + timedelta(seconds=lic.remaining_seconds_on_pause or 0)
    lic.status, lic.paused_at, lic.remaining_seconds_on_pause = AccountStatus.ACTIVE.value, None, None
    record_audit(session, actor_id, "license.unpause", lic.user_id)
    return lic


def extend_user(session: Session, actor_id: str, user_id: str, duration_str: str) -> License:
    lic = _get_license_by_user(session, user_id.strip())
    delta, permanent = parse_duration(duration_str)
    now = utcnow()
    if permanent:
        lic.is_permanent, lic.expires_at, lic.remaining_seconds_on_pause = True, None, None
    elif lic.is_permanent:
        raise LicensingError("ALREADY_PERMANENT", "License is already permanent.")
    elif lic.status == AccountStatus.PAUSED.value:
        lic.remaining_seconds_on_pause = (lic.remaining_seconds_on_pause or 0) + int(delta.total_seconds())
    else:
        exp = ensure_utc(lic.expires_at)
        lic.expires_at = (exp if exp and exp > now else now) + delta
    record_audit(session, actor_id, "license.extend", lic.user_id, {"duration": duration_str, "is_permanent": lic.is_permanent})
    return lic


def record_auth_activity(session: Session, retention_days: int, event_type: str, user_id: str | None, discord_username: str | None, discord_avatar_url: str | None, license_id: str | None, session_id: str | None, client_ip: str | None, hwid_enabled: bool | None, result: str, reason: str | None = None) -> AuthEventPayload:
    now, event_id = utcnow(), generate_id("evt", 12)
    masked = mask_license_id(license_id) if license_id else None
    session.add(AuthActivityLog(event_id=event_id, event_type=event_type, user_id=user_id, discord_username=discord_username, discord_avatar_url=discord_avatar_url, license_id_masked=masked, session_id=session_id, client_ip=client_ip, hwid_enabled=hwid_enabled, result=result, reason=reason, webhook_delivered=False, created_at=now, expires_at=now + timedelta(days=retention_days)))
    return AuthEventPayload(event_id, event_type, user_id, discord_username, discord_avatar_url, masked, session_id, client_ip, hwid_enabled, result, reason, now)


def reset_hwid(session: Session, actor_id: str, user_id: str, settings: Settings | None = None, client_ip: str | None = None) -> tuple[License, AuthEventPayload]:
    lic = _get_license_by_user(session, user_id.strip())
    lic.hwid_hash = None
    _revoke_user_sessions(session, lic.user_id)
    record_audit(session, actor_id, "license.reset_hwid", lic.user_id)
    evt = record_auth_activity(session, settings.ACTIVITY_LOG_RETENTION_DAYS if settings else 30, "hwid_reset", lic.user_id, lic.discord_username, lic.discord_avatar_url, lic.license_id, None, client_ip, lic.hwid_enabled, "reset", f"HWID reset by {actor_id}")
    return lic, evt


def associate_discord_profile(session: Session, user_id: str, discord_username: str, discord_avatar_url: str | None) -> License:
    lic = _get_license_by_user(session, user_id.strip())
    lic.discord_username, lic.discord_avatar_url, lic.discord_verified_at = discord_username, discord_avatar_url, utcnow()
    record_audit(session, user_id, "discord.oauth_verified", lic.user_id, {"discord_username": discord_username})
    return lic


def purge_expired_activity_logs(session: Session) -> int:
    res = session.execute(delete(AuthActivityLog).where(AuthActivityLog.expires_at <= utcnow()))
    return int(res.rowcount or 0)


def get_userinfo(session: Session, user_id: str) -> License:
    return _get_license_by_user(session, user_id.strip())


def delete_user(session: Session, actor_id: str, user_id: str) -> str:
    lic = _get_license_by_user(session, user_id.strip())
    deleted_id, target = lic.license_id, lic.user_id
    session.execute(delete(SessionRecord).where(SessionRecord.user_id == target))
    session.delete(lic)
    session.flush()
    record_audit(session, actor_id, "license.delete", target, {"license_id": deleted_id})
    return deleted_id


def check_and_consume_nonce(session: Session, nonce: str, window_seconds: int) -> bool:
    now = utcnow()
    session.execute(delete(UsedNonce).where(UsedNonce.expires_at <= now))
    if session.execute(select(UsedNonce).where(UsedNonce.nonce == nonce)).scalar_one_or_none():
        return False
    session.add(UsedNonce(nonce=nonce, expires_at=now + timedelta(seconds=window_seconds * 2)))
    return True


def _validate_license_state(lic: License, hwid: str | None, settings: Settings, bind_if_empty: bool) -> None:
    if lic.status == AccountStatus.BANNED.value:
        raise LicensingError("ACCOUNT_BANNED", lic.ban_reason or "Account is banned.", 403)
    if lic.status == AccountStatus.PAUSED.value:
        raise LicensingError("SUBSCRIPTION_PAUSED", "Subscription is currently paused.", 403)
    if lic.status != AccountStatus.ACTIVE.value:
        raise LicensingError("ACCOUNT_INACTIVE", "Account is not active.", 403)
    if not lic.is_permanent and (ensure_utc(lic.expires_at) is None or ensure_utc(lic.expires_at) <= utcnow()):
        raise LicensingError("SUBSCRIPTION_EXPIRED", "Subscription has expired.", 403)
    if lic.hwid_enabled:
        if not hwid or not hwid.strip():
            raise LicensingError("HWID_REQUIRED", "Hardware ID is required for this license.")
        incoming = hash_with_pepper(hwid.strip(), settings.LICENSE_PEPPER)
        if lic.hwid_hash is None:
            if bind_if_empty:
                lic.hwid_hash = incoming
            else:
                raise LicensingError("HWID_UNBOUND", "HWID binding was reset; re-login required.", 403)
        elif not hmac.compare_digest(lic.hwid_hash, incoming):
            raise LicensingError("HWID_MISMATCH", "Hardware ID does not match bound device.", 403)


@dataclass(frozen=True)
class AuthSuccessResult:
    session_token: str
    session_expires_at: datetime
    subscription_expires_at: Optional[datetime]
    is_permanent: bool
    user_id: str
    license_id: str


def authenticate_client(session: Session, settings: Settings, license_key: str, user_id: str | None, hwid: str | None) -> AuthSuccessResult:
    key = license_key.strip()
    if not key:
        raise LicensingError("INVALID_CREDENTIALS", "License key is required.", 401)
    lic = session.execute(select(License).where(License.key_hash == hash_with_pepper(key, settings.LICENSE_PEPPER))).scalar_one_or_none()
    if lic is None:
        record_audit(session, "client", "auth.login_failed", user_id, {"reason": "invalid_key"})
        raise LicensingError("INVALID_CREDENTIALS", "Invalid license key.", 401)
    if user_id and lic.user_id != user_id.strip():
        record_audit(session, "client", "auth.login_failed", lic.user_id, {"reason": "user_mismatch"})
        raise LicensingError("INVALID_CREDENTIALS", "License key does not match user ID.", 401)
    try:
        _validate_license_state(lic, hwid, settings, True)
    except LicensingError as exc:
        record_audit(session, "client", "auth.login_denied", lic.user_id, {"code": exc.code})
        raise
    now = utcnow()
    ttl = settings.SESSION_TTL_SECONDS
    if not lic.is_permanent and lic.expires_at:
        ttl = max(1, min(ttl, int((ensure_utc(lic.expires_at) - now).total_seconds())))
    expires = now + timedelta(seconds=ttl)
    sid = generate_id("sess", 12)
    hwid_hash = hash_with_pepper(hwid.strip(), settings.LICENSE_PEPPER) if lic.hwid_enabled and hwid else None
    session.add(SessionRecord(session_id=sid, license_id=lic.license_id, user_id=lic.user_id, hwid_hash=hwid_hash, revoked=False, issued_at=now, expires_at=expires))
    token = sign_session_token({"sid": sid, "uid": lic.user_id, "lid": lic.license_id, "iat": int(time.time()), "exp": int(expires.timestamp())}, settings.SESSION_SIGNING_SECRET)
    record_audit(session, "client", "auth.login_success", lic.user_id, {"session_id": sid})
    return AuthSuccessResult(token, expires, ensure_utc(lic.expires_at), lic.is_permanent, lic.user_id, lic.license_id)


def revalidate_session(session: Session, settings: Settings, session_token: str, hwid: str | None) -> AuthSuccessResult:
    claims = verify_session_token(session_token, settings.SESSION_SIGNING_SECRET)
    if claims is None:
        raise LicensingError("INVALID_SESSION", "Session token is invalid or expired.", 401)
    rec = session.execute(select(SessionRecord).where(SessionRecord.session_id == str(claims.get("sid", "")))).scalar_one_or_none()
    if rec is None or rec.revoked:
        raise LicensingError("SESSION_REVOKED", "Session has been revoked.", 401)
    expires = ensure_utc(rec.expires_at)
    if expires is None or expires <= utcnow():
        raise LicensingError("SESSION_EXPIRED", "Session has expired.", 401)
    lic = session.execute(select(License).where(License.license_id == rec.license_id)).scalar_one_or_none()
    if lic is None:
        raise LicensingError("LICENSE_NOT_FOUND", "License no longer exists.", 403)
    _validate_license_state(lic, hwid, settings, False)
    return AuthSuccessResult(session_token, expires, ensure_utc(lic.expires_at), lic.is_permanent, lic.user_id, lic.license_id)
