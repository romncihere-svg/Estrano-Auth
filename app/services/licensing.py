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
    """Domain error with an HTTP-friendly error code."""

    def __init__(self, code: str, message: str, status_code: int = 400) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.status_code = status_code


def ensure_utc(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def parse_duration(raw: str) -> tuple[Optional[timedelta], bool]:
    """Parse durations like '30m', '12h', '7d', 'perm', or 'permanent'."""
    cleaned = raw.strip().lower()
    if cleaned in {"perm", "permanent", "lifetime"}:
        return None, True

    match = DURATION_PATTERN.match(cleaned)
    if not match:
        raise LicensingError(
            "INVALID_DURATION",
            "Duration must be '<number><m|h|d>' (e.g. 30m, 12h, 7d) or 'permanent'.",
            status_code=400,
        )

    amount = int(match.group(1))
    unit = match.group(2).lower()
    if amount <= 0:
        raise LicensingError("INVALID_DURATION", "Duration amount must be greater than zero.", status_code=400)

    if unit == "m":
        return timedelta(minutes=amount), False
    if unit == "h":
        return timedelta(hours=amount), False
    if unit == "d":
        return timedelta(days=amount), False
    raise LicensingError("INVALID_DURATION", "Unsupported duration unit.", status_code=400)


def record_audit(
    session: Session,
    actor_id: str,
    action: str,
    target_user_id: str | None = None,
    details: dict | None = None,
) -> None:
    session.add(
        AuditLog(
            actor_id=str(actor_id),
            action=action,
            target_user_id=str(target_user_id) if target_user_id is not None else None,
            details=json.dumps(details, sort_keys=True) if details else None,
        )
    )


def _get_license_by_user(session: Session, user_id: str) -> License:
    lic = session.execute(select(License).where(License.user_id == user_id)).scalar_one_or_none()
    if lic is None:
        raise LicensingError("LICENSE_NOT_FOUND", f"No license found for user '{user_id}'.", status_code=404)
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


def create_license(
    session: Session,
    settings: Settings,
    actor_id: str,
    user_id: str,
    duration_str: str,
    hwid_enabled: bool,
) -> CreatedLicenseResult:
    cleaned_user = user_id.strip()
    if not cleaned_user or len(cleaned_user) > 64:
        raise LicensingError("INVALID_USER_ID", "User ID must be between 1 and 64 characters.", status_code=400)

    existing = session.execute(select(License).where(License.user_id == cleaned_user)).scalar_one_or_none()
    if existing is not None:
        raise LicensingError("USER_ALREADY_EXISTS", f"User '{cleaned_user}' already has a license.", status_code=409)

    delta, is_permanent = parse_duration(duration_str)
    now = utcnow()
    expires_at = None if is_permanent else (now + delta)  # type: ignore[operator]

    raw_key = generate_license_key()
    key_hash = hash_with_pepper(raw_key, settings.LICENSE_PEPPER)
    license_id = generate_id("lic", 8)

    lic = License(
        license_id=license_id,
        user_id=cleaned_user,
        key_hash=key_hash,
        key_prefix=raw_key[:8],
        status=AccountStatus.ACTIVE.value,
        is_permanent=is_permanent,
        started_at=now,
        expires_at=expires_at,
        hwid_enabled=hwid_enabled,
        created_by=str(actor_id),
    )
    session.add(lic)
    session.flush()
    record_audit(
        session,
        actor_id=actor_id,
        action="license.create",
        target_user_id=cleaned_user,
        details={
            "license_id": license_id,
            "duration": duration_str,
            "is_permanent": is_permanent,
            "hwid_enabled": hwid_enabled,
        },
    )
    return CreatedLicenseResult(
        license_id=license_id,
        user_id=cleaned_user,
        raw_key=raw_key,
        is_permanent=is_permanent,
        expires_at=expires_at,
        hwid_enabled=hwid_enabled,
    )


def ban_user(session: Session, actor_id: str, user_id: str, reason: str) -> License:
    lic = _get_license_by_user(session, user_id.strip())
    lic.status = AccountStatus.BANNED.value
    lic.ban_reason = reason.strip() or "Banned by administrator"
    _revoke_user_sessions(session, lic.user_id)
    record_audit(
        session,
        actor_id=actor_id,
        action="license.ban",
        target_user_id=lic.user_id,
        details={"reason": lic.ban_reason},
    )
    return lic


def unban_user(session: Session, actor_id: str, user_id: str) -> License:
    lic = _get_license_by_user(session, user_id.strip())
    if lic.status != AccountStatus.BANNED.value:
        raise LicensingError("NOT_BANNED", f"User '{lic.user_id}' is not banned.", status_code=400)
    lic.status = AccountStatus.ACTIVE.value if lic.paused_at is None else AccountStatus.PAUSED.value
    lic.ban_reason = None
    record_audit(session, actor_id=actor_id, action="license.unban", target_user_id=lic.user_id)
    return lic


def pause_user(session: Session, actor_id: str, user_id: str) -> License:
    lic = _get_license_by_user(session, user_id.strip())
    if lic.status == AccountStatus.BANNED.value:
        raise LicensingError("USER_BANNED", "Cannot pause a banned user.", status_code=400)
    if lic.status == AccountStatus.PAUSED.value:
        raise LicensingError("ALREADY_PAUSED", f"User '{lic.user_id}' is already paused.", status_code=400)

    now = utcnow()
    remaining_seconds: int | None = None
    if not lic.is_permanent:
        exp = ensure_utc(lic.expires_at)
        if exp is None or exp <= now:
            raise LicensingError("SUBSCRIPTION_EXPIRED", "Cannot pause an expired subscription.", status_code=400)
        remaining_seconds = max(1, int((exp - now).total_seconds()))

    lic.status = AccountStatus.PAUSED.value
    lic.paused_at = now
    lic.remaining_seconds_on_pause = remaining_seconds
    _revoke_user_sessions(session, lic.user_id)
    record_audit(
        session,
        actor_id=actor_id,
        action="license.pause",
        target_user_id=lic.user_id,
        details={"remaining_seconds": remaining_seconds},
    )
    return lic


def unpause_user(session: Session, actor_id: str, user_id: str) -> License:
    lic = _get_license_by_user(session, user_id.strip())
    if lic.status != AccountStatus.PAUSED.value:
        raise LicensingError("NOT_PAUSED", f"User '{lic.user_id}' is not paused.", status_code=400)

    now = utcnow()
    if not lic.is_permanent:
        remaining = lic.remaining_seconds_on_pause or 0
        lic.expires_at = now + timedelta(seconds=remaining)
    lic.status = AccountStatus.ACTIVE.value
    lic.paused_at = None
    lic.remaining_seconds_on_pause = None
    record_audit(
        session,
        actor_id=actor_id,
        action="license.unpause",
        target_user_id=lic.user_id,
        details={"new_expires_at": lic.expires_at.isoformat() if lic.expires_at else None},
    )
    return lic


def extend_user(session: Session, actor_id: str, user_id: str, duration_str: str) -> License:
    lic = _get_license_by_user(session, user_id.strip())
    delta, is_permanent = parse_duration(duration_str)
    now = utcnow()

    if is_permanent:
        lic.is_permanent = True
        lic.expires_at = None
        lic.remaining_seconds_on_pause = None
    elif lic.is_permanent:
        raise LicensingError("ALREADY_PERMANENT", "License is already permanent.", status_code=400)
    elif lic.status == AccountStatus.PAUSED.value:
        add_sec = int(delta.total_seconds())  # type: ignore[union-attr]
        lic.remaining_seconds_on_pause = (lic.remaining_seconds_on_pause or 0) + add_sec
    else:
        exp = ensure_utc(lic.expires_at)
        base = exp if (exp is not None and exp > now) else now
        lic.expires_at = base + delta  # type: ignore[operator]

    record_audit(
        session,
        actor_id=actor_id,
        action="license.extend",
        target_user_id=lic.user_id,
        details={"duration": duration_str, "is_permanent": lic.is_permanent},
    )
    return lic


def reset_hwid(
    session: Session,
    actor_id: str,
    user_id: str,
    settings: Settings | None = None,
    client_ip: str | None = None,
) -> tuple[License, AuthEventPayload]:
    lic = _get_license_by_user(session, user_id.strip())
    lic.hwid_hash = None
    _revoke_user_sessions(session, lic.user_id)
    record_audit(session, actor_id=actor_id, action="license.reset_hwid", target_user_id=lic.user_id)
    retention = settings.ACTIVITY_LOG_RETENTION_DAYS if settings else 30
    event = record_auth_activity(
        session=session,
        retention_days=retention,
        event_type="hwid_reset",
        user_id=lic.user_id,
        discord_username=lic.discord_username,
        discord_avatar_url=lic.discord_avatar_url,
        license_id=lic.license_id,
        session_id=None,
        client_ip=client_ip,
        hwid_enabled=lic.hwid_enabled,
        result="reset",
        reason=f"HWID reset by {actor_id}",
    )
    return lic, event


def record_auth_activity(
    session: Session,
    retention_days: int,
    event_type: str,
    user_id: str | None,
    discord_username: str | None,
    discord_avatar_url: str | None,
    license_id: str | None,
    session_id: str | None,
    client_ip: str | None,
    hwid_enabled: bool | None,
    result: str,
    reason: str | None = None,
) -> AuthEventPayload:
    now = utcnow()
    event_id = generate_id("evt", 12)
    masked = mask_license_id(license_id) if license_id else None
    session.add(
        AuthActivityLog(
            event_id=event_id,
            event_type=event_type,
            user_id=user_id,
            discord_username=discord_username,
            discord_avatar_url=discord_avatar_url,
            license_id_masked=masked,
            session_id=session_id,
            client_ip=client_ip,
            hwid_enabled=hwid_enabled,
            result=result,
            reason=reason,
            webhook_delivered=False,
            created_at=now,
            expires_at=now + timedelta(days=retention_days),
        )
    )
    return AuthEventPayload(
        event_id=event_id,
        event_type=event_type,
        user_id=user_id,
        discord_username=discord_username,
        discord_avatar_url=discord_avatar_url,
        license_id_masked=masked,
        session_id=session_id,
        client_ip=client_ip,
        hwid_enabled=hwid_enabled,
        result=result,
        reason=reason,
        timestamp=now,
    )


def associate_discord_profile(
    session: Session,
    user_id: str,
    discord_username: str,
    discord_avatar_url: str | None,
) -> License:
    lic = _get_license_by_user(session, user_id.strip())
    lic.discord_username = discord_username
    lic.discord_avatar_url = discord_avatar_url
    lic.discord_verified_at = utcnow()
    record_audit(
        session,
        actor_id=user_id,
        action="discord.oauth_verified",
        target_user_id=lic.user_id,
        details={"discord_username": discord_username},
    )
    return lic


def purge_expired_activity_logs(session: Session) -> int:
    now = utcnow()
    res = session.execute(delete(AuthActivityLog).where(AuthActivityLog.expires_at <= now))
    return int(res.rowcount or 0)


def get_userinfo(session: Session, user_id: str) -> License:
    return _get_license_by_user(session, user_id.strip())


def delete_user(session: Session, actor_id: str, user_id: str) -> str:
    lic = _get_license_by_user(session, user_id.strip())
    deleted_id = lic.license_id
    target = lic.user_id
    session.execute(delete(SessionRecord).where(SessionRecord.user_id == target))
    session.delete(lic)
    session.flush()
    record_audit(
        session,
        actor_id=actor_id,
        action="license.delete",
        target_user_id=target,
        details={"license_id": deleted_id},
    )
    return deleted_id


def check_and_consume_nonce(session: Session, nonce: str, window_seconds: int) -> bool:
    """Return True if nonce is fresh; False if replayed."""
    now = utcnow()
    session.execute(delete(UsedNonce).where(UsedNonce.expires_at <= now))
    existing = session.execute(select(UsedNonce).where(UsedNonce.nonce == nonce)).scalar_one_or_none()
    if existing is not None:
        return False
    session.add(UsedNonce(nonce=nonce, expires_at=now + timedelta(seconds=window_seconds * 2)))
    return True


def _validate_license_state(lic: License, hwid: str | None, settings: Settings, bind_if_empty: bool) -> None:
    if lic.status == AccountStatus.BANNED.value:
        raise LicensingError("ACCOUNT_BANNED", lic.ban_reason or "Account is banned.", status_code=403)
    if lic.status == AccountStatus.PAUSED.value:
        raise LicensingError("SUBSCRIPTION_PAUSED", "Subscription is currently paused.", status_code=403)
    if lic.status != AccountStatus.ACTIVE.value:
        raise LicensingError("ACCOUNT_INACTIVE", "Account is not active.", status_code=403)

    now = utcnow()
    if not lic.is_permanent:
        exp = ensure_utc(lic.expires_at)
        if exp is None or exp <= now:
            raise LicensingError("SUBSCRIPTION_EXPIRED", "Subscription has expired.", status_code=403)

    if lic.hwid_enabled:
        if not hwid or not hwid.strip():
            raise LicensingError("HWID_REQUIRED", "Hardware ID is required for this license.", status_code=400)
        incoming_hwid_hash = hash_with_pepper(hwid.strip(), settings.LICENSE_PEPPER)
        if lic.hwid_hash is None:
            if bind_if_empty:
                lic.hwid_hash = incoming_hwid_hash
            else:
                raise LicensingError("HWID_UNBOUND", "HWID binding was reset; re-login required.", status_code=403)
        elif not hmac.compare_digest(lic.hwid_hash, incoming_hwid_hash):
            raise LicensingError("HWID_MISMATCH", "Hardware ID does not match bound device.", status_code=403)


@dataclass(frozen=True)
class AuthSuccessResult:
    session_token: str
    session_expires_at: datetime
    subscription_expires_at: Optional[datetime]
    is_permanent: bool
    user_id: str
    license_id: str


def authenticate_client(
    session: Session,
    settings: Settings,
    license_key: str,
    user_id: str | None,
    hwid: str | None,
) -> AuthSuccessResult:
    key_clean = license_key.strip()
    if not key_clean:
        raise LicensingError("INVALID_CREDENTIALS", "License key is required.", status_code=401)

    key_hash = hash_with_pepper(key_clean, settings.LICENSE_PEPPER)
    lic = session.execute(select(License).where(License.key_hash == key_hash)).scalar_one_or_none()
    if lic is None:
        record_audit(session, actor_id="client", action="auth.login_failed", target_user_id=user_id, details={"reason": "invalid_key"})
        raise LicensingError("INVALID_CREDENTIALS", "Invalid license key.", status_code=401)

    if user_id is not None and user_id.strip() and lic.user_id != user_id.strip():
        record_audit(session, actor_id="client", action="auth.login_failed", target_user_id=lic.user_id, details={"reason": "user_mismatch"})
        raise LicensingError("INVALID_CREDENTIALS", "License key does not match user ID.", status_code=401)

    try:
        _validate_license_state(lic, hwid, settings, bind_if_empty=True)
    except LicensingError as exc:
        record_audit(session, actor_id="client", action="auth.login_denied", target_user_id=lic.user_id, details={"code": exc.code})
        raise

    now = utcnow()
    session_ttl = settings.SESSION_TTL_SECONDS
    if not lic.is_permanent and lic.expires_at is not None:
        sub_exp = ensure_utc(lic.expires_at)
        remaining = int((sub_exp - now).total_seconds())  # type: ignore[operator]
        session_ttl = max(1, min(session_ttl, remaining))

    session_exp = now + timedelta(seconds=session_ttl)
    session_id = generate_id("sess", 12)
    hwid_hash = hash_with_pepper(hwid.strip(), settings.LICENSE_PEPPER) if (lic.hwid_enabled and hwid) else None

    session.add(
        SessionRecord(
            session_id=session_id,
            license_id=lic.license_id,
            user_id=lic.user_id,
            hwid_hash=hwid_hash,
            revoked=False,
            issued_at=now,
            expires_at=session_exp,
        )
    )
    token = sign_session_token(
        {
            "sid": session_id,
            "uid": lic.user_id,
            "lid": lic.license_id,
            "iat": int(time.time()),
            "exp": int(session_exp.timestamp()),
        },
        settings.SESSION_SIGNING_SECRET,
    )
    record_audit(session, actor_id="client", action="auth.login_success", target_user_id=lic.user_id, details={"session_id": session_id})
    return AuthSuccessResult(
        session_token=token,
        session_expires_at=session_exp,
        subscription_expires_at=ensure_utc(lic.expires_at),
        is_permanent=lic.is_permanent,
        user_id=lic.user_id,
        license_id=lic.license_id,
    )


def revalidate_session(
    session: Session,
    settings: Settings,
    session_token: str,
    hwid: str | None,
) -> AuthSuccessResult:
    claims = verify_session_token(session_token, settings.SESSION_SIGNING_SECRET)
    if claims is None:
        raise LicensingError("INVALID_SESSION", "Session token is invalid or expired.", status_code=401)

    sid = str(claims.get("sid", ""))
    rec = session.execute(select(SessionRecord).where(SessionRecord.session_id == sid)).scalar_one_or_none()
    if rec is None or rec.revoked:
        raise LicensingError("SESSION_REVOKED", "Session has been revoked.", status_code=401)

    now = utcnow()
    rec_exp = ensure_utc(rec.expires_at)
    if rec_exp is None or rec_exp <= now:
        raise LicensingError("SESSION_EXPIRED", "Session has expired.", status_code=401)

    lic = session.execute(select(License).where(License.license_id == rec.license_id)).scalar_one_or_none()
    if lic is None:
        raise LicensingError("LICENSE_NOT_FOUND", "License no longer exists.", status_code=403)

    _validate_license_state(lic, hwid, settings, bind_if_empty=False)

    return AuthSuccessResult(
        session_token=session_token,
        session_expires_at=rec_exp,
        subscription_expires_at=ensure_utc(lic.expires_at),
        is_permanent=lic.is_permanent,
        user_id=lic.user_id,
        license_id=lic.license_id,
    )
