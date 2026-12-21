from __future__ import annotations

import hmac
from urllib.parse import urlencode

import httpx
from fastapi import APIRouter, Depends, Header, Query, Request
from fastapi.responses import JSONResponse
from sqlalchemy import select

from app.api.schemas import (
    AdminActorRequest,
    AdminBanRequest,
    AdminCreateLicenseRequest,
    AdminExtendRequest,
    AuthResponse,
    LoginRequest,
    RevalidateRequest,
)
from app.config import Settings
from app.models import AuthActivityLog, License, utcnow
from app.security import (
    SlidingWindowRateLimiter,
    hash_with_pepper,
    resolve_client_ip,
    sign_session_token,
    verify_request_signature,
    verify_session_token,
)
from app.services.licensing import (
    LicensingError,
    associate_discord_profile,
    authenticate_client,
    ban_user,
    check_and_consume_nonce,
    create_license,
    delete_user,
    extend_user,
    get_userinfo,
    pause_user,
    purge_expired_activity_logs,
    record_auth_activity,
    reset_hwid,
    revalidate_session,
    unban_user,
    unpause_user,
)
from app.services.webhook import AuthEventPayload, WebhookDispatcher
from app.services.backup import trigger_github_backup_async


_ERROR_TO_EVENT_TYPE = {
    "ACCOUNT_BANNED": "banned",
    "SUBSCRIPTION_PAUSED": "paused",
    "SUBSCRIPTION_EXPIRED": "expired",
    "HWID_MISMATCH": "hwid_mismatch",
}


def create_auth_router(
    settings: Settings,
    session_factory,
    rate_limiter: SlidingWindowRateLimiter,
    webhook_dispatcher: WebhookDispatcher | None = None,
) -> APIRouter:
    router = APIRouter(prefix="/api/v1", tags=["auth"])
    dispatcher = webhook_dispatcher or WebhookDispatcher(settings, session_factory)

    def _client_ip(request: Request) -> str:
        return resolve_client_ip(
            remote_host=request.client.host if request.client else None,
            x_forwarded_for=request.headers.get("X-Forwarded-For"),
            x_real_ip=request.headers.get("X-Real-IP"),
            trusted_proxies_csv=settings.TRUSTED_PROXY_IPS,
        )

    def _require_admin(x_admin_key: str | None = Header(default=None, alias="X-Admin-Key")) -> None:
        if not settings.ADMIN_API_KEY or not x_admin_key:
            raise LicensingError("UNAUTHORIZED", "Admin API key is required.", status_code=401)
        if not hmac.compare_digest(x_admin_key, settings.ADMIN_API_KEY):
            raise LicensingError("UNAUTHORIZED", "Invalid Admin API key.", status_code=401)

    async def _guard_request(request: Request) -> bytes:
        client_ip = _client_ip(request)
        if not rate_limiter.allow(client_ip):
            raise LicensingError("RATE_LIMITED", "Too many requests. Please slow down.", status_code=429)

        raw_body = await request.body()
        if settings.REQUIRE_CLIENT_HMAC:
            ts = request.headers.get("X-Timestamp")
            nonce = request.headers.get("X-Nonce")
            sig = request.headers.get("X-Signature")
            ok, msg = verify_request_signature(
                secret=settings.API_HMAC_SECRET,
                timestamp_str=ts,
                nonce=nonce,
                signature=sig,
                raw_body=raw_body,
                window_seconds=settings.REPLAY_WINDOW_SECONDS,
            )
            if not ok:
                raise LicensingError("INVALID_SIGNATURE", msg, status_code=401)

            session = session_factory()
            try:
                with session.begin():
                    fresh = check_and_consume_nonce(session, nonce or "", settings.REPLAY_WINDOW_SECONDS)
                    if not fresh:
                        raise LicensingError("REPLAY_DETECTED", "Duplicate nonce rejected.", status_code=401)
            finally:
                session.close()
        return raw_body

    @router.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok", "time": utcnow().isoformat()}

    @router.post("/auth/login", response_model=AuthResponse)
    async def login(request: Request, _raw: bytes = Depends(_guard_request)):
        payload = LoginRequest.model_validate_json(_raw)
        client_ip = _client_ip(request)
        session = session_factory()
        event_to_send: AuthEventPayload | None = None
        try:
            try:
                with session.begin():
                    res = authenticate_client(
                        session=session,
                        settings=settings,
                        license_key=payload.license_key,
                        user_id=payload.user_id,
                        hwid=payload.hwid,
                    )
                    lic = session.execute(select(License).where(License.license_id == res.license_id)).scalar_one()
                    claims = verify_session_token(res.session_token, settings.SESSION_SIGNING_SECRET) or {}
                    event_to_send = record_auth_activity(
                        session=session,
                        retention_days=settings.ACTIVITY_LOG_RETENTION_DAYS,
                        event_type="login_success",
                        user_id=lic.user_id,
                        discord_username=lic.discord_username,
                        discord_avatar_url=lic.discord_avatar_url,
                        license_id=lic.license_id,
                        session_id=str(claims.get("sid", "")),
                        client_ip=client_ip,
                        hwid_enabled=lic.hwid_enabled,
                        result="authorized",
                    )
                dispatcher.dispatch_async(event_to_send)
                return AuthResponse(
                    authorized=True,
                    user_id=res.user_id,
                    license_id=res.license_id,
                    session_token=res.session_token,
                    session_expires_at=res.session_expires_at,
                    subscription_expires_at=res.subscription_expires_at,
                    is_permanent=res.is_permanent,
                    server_time=utcnow(),
                )
            except LicensingError as exc:
                with session.begin():
                    key_hash = hash_with_pepper(payload.license_key.strip(), settings.LICENSE_PEPPER) if payload.license_key.strip() else ""
                    lic = session.execute(select(License).where(License.key_hash == key_hash)).scalar_one_or_none() if key_hash else None
                    event_type = _ERROR_TO_EVENT_TYPE.get(exc.code, "login_failed")
                    event_to_send = record_auth_activity(
                        session=session,
                        retention_days=settings.ACTIVITY_LOG_RETENTION_DAYS,
                        event_type=event_type,
                        user_id=lic.user_id if lic else payload.user_id,
                        discord_username=lic.discord_username if lic else None,
                        discord_avatar_url=lic.discord_avatar_url if lic else None,
                        license_id=lic.license_id if lic else None,
                        session_id=None,
                        client_ip=client_ip,
                        hwid_enabled=lic.hwid_enabled if lic else None,
                        result=exc.code,
                        reason=exc.message,
                    )
                dispatcher.dispatch_async(event_to_send)
                raise
        finally:
            session.close()

    @router.post("/auth/revalidate", response_model=AuthResponse)
    async def revalidate(request: Request, _raw: bytes = Depends(_guard_request)):
        payload = RevalidateRequest.model_validate_json(_raw)
        session = session_factory()
        try:
            with session.begin():
                res = revalidate_session(
                    session=session,
                    settings=settings,
                    session_token=payload.session_token,
                    hwid=payload.hwid,
                )
            return AuthResponse(
                authorized=True,
                user_id=res.user_id,
                license_id=res.license_id,
                session_token=res.session_token,
                session_expires_at=res.session_expires_at,
                subscription_expires_at=res.subscription_expires_at,
                is_permanent=res.is_permanent,
                server_time=utcnow(),
            )
        finally:
            session.close()

    @router.get("/oauth/discord/authorize")
    def discord_oauth_authorize(user_id: str = Query(..., min_length=1, max_length=64)):
        if not settings.DISCORD_CLIENT_ID or not settings.DISCORD_CLIENT_SECRET:
            raise LicensingError("OAUTH_NOT_CONFIGURED", "Discord OAuth2 is not configured on the server.", status_code=503)
        state = sign_session_token(
            {"uid": user_id.strip(), "exp": int(utcnow().timestamp()) + 300},
            settings.SESSION_SIGNING_SECRET,
        )
        params = urlencode(
            {
                "client_id": settings.DISCORD_CLIENT_ID,
                "redirect_uri": settings.DISCORD_OAUTH_REDIRECT_URI,
                "response_type": "code",
                "scope": "identify",
                "state": state,
            }
        )
        return {"authorize_url": f"https://discord.com/oauth2/authorize?{params}"}

    @router.get("/oauth/discord/callback")
    async def discord_oauth_callback(code: str = Query(...), state: str = Query(...)):
        if not settings.DISCORD_CLIENT_ID or not settings.DISCORD_CLIENT_SECRET:
            raise LicensingError("OAUTH_NOT_CONFIGURED", "Discord OAuth2 is not configured on the server.", status_code=503)

        claims = verify_session_token(state, settings.SESSION_SIGNING_SECRET)
        if claims is None or "uid" not in claims:
            raise LicensingError("INVALID_OAUTH_STATE", "OAuth2 state is invalid or expired.", status_code=401)
        expected_uid = str(claims["uid"])

        async with httpx.AsyncClient(timeout=10.0) as client:
            tok_resp = await client.post(
                "https://discord.com/api/v10/oauth2/token",
                data={
                    "client_id": settings.DISCORD_CLIENT_ID,
                    "client_secret": settings.DISCORD_CLIENT_SECRET,
                    "grant_type": "authorization_code",
                    "code": code,
                    "redirect_uri": settings.DISCORD_OAUTH_REDIRECT_URI,
                },
                headers={"Content-Type": "application/x-www-form-urlencoded"},
            )
            if tok_resp.status_code != 200:
                raise LicensingError("OAUTH_EXCHANGE_FAILED", "Discord OAuth2 token exchange failed.", status_code=401)
            access_token = tok_resp.json().get("access_token", "")
            me_resp = await client.get(
                "https://discord.com/api/v10/users/@me",
                headers={"Authorization": f"Bearer {access_token}"},
            )
            if me_resp.status_code != 200:
                raise LicensingError("OAUTH_PROFILE_FAILED", "Failed to fetch Discord user profile.", status_code=401)
            me = me_resp.json()

        discord_id = str(me.get("id", ""))
        if discord_id != expected_uid:
            raise LicensingError("DISCORD_ID_MISMATCH", "Authenticated Discord user does not match license user ID.", status_code=403)

        username = str(me.get("username", ""))
        avatar_hash = me.get("avatar")
        avatar_url = f"https://cdn.discordapp.com/avatars/{discord_id}/{avatar_hash}.png" if avatar_hash else None

        session = session_factory()
        try:
            with session.begin():
                associate_discord_profile(session, expected_uid, username, avatar_url)
        finally:
            session.close()

        return {"verified": True, "user_id": expected_uid, "discord_username": username}

    @router.post("/admin/hwid-reset", dependencies=[Depends(_require_admin)])
    async def admin_reset_hwid(request: Request, user_id: str = Query(...), actor_id: str = Query(default="admin_api")):
        client_ip = _client_ip(request)
        session = session_factory()
        try:
            with session.begin():
                lic, evt = reset_hwid(session, actor_id=actor_id, user_id=user_id, settings=settings, client_ip=client_ip)
            dispatcher.dispatch_async(evt)
            return {"reset": True, "user_id": lic.user_id, "event_id": evt.event_id}
        finally:
            session.close()

    @router.get("/admin/activity-logs", dependencies=[Depends(_require_admin)])
    def admin_list_activity_logs(limit: int = Query(default=50, ge=1, le=200)):
        session = session_factory()
        try:
            rows = (
                session.execute(select(AuthActivityLog).order_by(AuthActivityLog.id.desc()).limit(limit))
                .scalars()
                .all()
            )
            return {
                "count": len(rows),
                "logs": [
                    {
                        "event_id": r.event_id,
                        "event_type": r.event_type,
                        "user_id": r.user_id,
                        "discord_username": r.discord_username,
                        "license_id_masked": r.license_id_masked,
                        "session_id": r.session_id,
                        "client_ip": r.client_ip,
                        "hwid_enabled": r.hwid_enabled,
                        "result": r.result,
                        "reason": r.reason,
                        "webhook_delivered": r.webhook_delivered,
                        "created_at": r.created_at.isoformat(),
                    }
                    for r in rows
                ],
            }
        finally:
            session.close()

    @router.post("/admin/activity-logs/purge", dependencies=[Depends(_require_admin)])
    def admin_purge_activity_logs():
        session = session_factory()
        try:
            with session.begin():
                purged = purge_expired_activity_logs(session)
            return {"purged": purged}
        finally:
            session.close()

    def _serialize_license(lic: License) -> dict:
        return {
            "license_id": lic.license_id,
            "user_id": lic.user_id,
            "key_prefix": lic.key_prefix,
            "status": lic.status,
            "ban_reason": lic.ban_reason,
            "is_permanent": lic.is_permanent,
            "started_at": lic.started_at.isoformat() if lic.started_at else None,
            "expires_at": lic.expires_at.isoformat() if lic.expires_at else None,
            "hwid_enabled": lic.hwid_enabled,
            "hwid_bound": bool(lic.hwid_hash),
            "discord_username": lic.discord_username,
            "created_by": lic.created_by,
            "created_at": lic.created_at.isoformat() if lic.created_at else None,
        }

    @router.get("/admin/licenses", dependencies=[Depends(_require_admin)])
    def admin_list_licenses(limit: int = Query(default=100, ge=1, le=500)):
        session = session_factory()
        try:
            rows = session.execute(select(License).order_by(License.id.desc()).limit(limit)).scalars().all()
            return {"count": len(rows), "licenses": [_serialize_license(r) for r in rows]}
        finally:
            session.close()

    @router.post("/admin/licenses", dependencies=[Depends(_require_admin)])
    def admin_create_license(payload: AdminCreateLicenseRequest):
        session = session_factory()
        try:
            with session.begin():
                res = create_license(
                    session=session,
                    settings=settings,
                    actor_id=payload.actor_id,
                    user_id=payload.user_id,
                    duration_str=payload.duration,
                    hwid_enabled=payload.hwid_enabled,
                )
            trigger_github_backup_async(settings, session_factory)
            return {
                "license_id": res.license_id,
                "user_id": res.user_id,
                "raw_key": res.raw_key,
                "is_permanent": res.is_permanent,
                "expires_at": res.expires_at.isoformat() if res.expires_at else None,
                "hwid_enabled": res.hwid_enabled,
            }
        finally:
            session.close()

    @router.get("/admin/licenses/{user_id}", dependencies=[Depends(_require_admin)])
    def admin_get_license(user_id: str):
        session = session_factory()
        try:
            lic = get_userinfo(session, user_id)
            return _serialize_license(lic)
        finally:
            session.close()

    @router.post("/admin/licenses/{user_id}/ban", dependencies=[Depends(_require_admin)])
    def admin_ban_license(user_id: str, payload: AdminBanRequest):
        session = session_factory()
        try:
            with session.begin():
                lic = ban_user(session, actor_id=payload.actor_id, user_id=user_id, reason=payload.reason)
            trigger_github_backup_async(settings, session_factory)
            return _serialize_license(lic)
        finally:
            session.close()

    @router.post("/admin/licenses/{user_id}/unban", dependencies=[Depends(_require_admin)])
    def admin_unban_license(user_id: str, payload: AdminActorRequest):
        session = session_factory()
        try:
            with session.begin():
                lic = unban_user(session, actor_id=payload.actor_id, user_id=user_id)
            trigger_github_backup_async(settings, session_factory)
            return _serialize_license(lic)
        finally:
            session.close()

    @router.post("/admin/licenses/{user_id}/pause", dependencies=[Depends(_require_admin)])
    def admin_pause_license(user_id: str, payload: AdminActorRequest):
        session = session_factory()
        try:
            with session.begin():
                lic = pause_user(session, actor_id=payload.actor_id, user_id=user_id)
            trigger_github_backup_async(settings, session_factory)
            return _serialize_license(lic)
        finally:
            session.close()

    @router.post("/admin/licenses/{user_id}/unpause", dependencies=[Depends(_require_admin)])
    def admin_unpause_license(user_id: str, payload: AdminActorRequest):
        session = session_factory()
        try:
            with session.begin():
                lic = unpause_user(session, actor_id=payload.actor_id, user_id=user_id)
            trigger_github_backup_async(settings, session_factory)
            return _serialize_license(lic)
        finally:
            session.close()

    @router.post("/admin/licenses/{user_id}/extend", dependencies=[Depends(_require_admin)])
    def admin_extend_license(user_id: str, payload: AdminExtendRequest):
        session = session_factory()
        try:
            with session.begin():
                lic = extend_user(session, actor_id=payload.actor_id, user_id=user_id, duration_str=payload.duration)
            trigger_github_backup_async(settings, session_factory)
            return _serialize_license(lic)
        finally:
            session.close()

    @router.post("/admin/licenses/{user_id}/reset-hwid", dependencies=[Depends(_require_admin)])
    async def admin_reset_license_hwid(request: Request, user_id: str, payload: AdminActorRequest):
        client_ip = _client_ip(request)
        session = session_factory()
        try:
            with session.begin():
                lic, evt = reset_hwid(session, actor_id=payload.actor_id, user_id=user_id, settings=settings, client_ip=client_ip)
            dispatcher.dispatch_async(evt)
            trigger_github_backup_async(settings, session_factory)
            return _serialize_license(lic)
        finally:
            session.close()

    @router.delete("/admin/licenses/{user_id}", dependencies=[Depends(_require_admin)])
    def admin_delete_license(user_id: str, actor_id: str = Query(default="web_admin")):
        session = session_factory()
        try:
            with session.begin():
                deleted_id = delete_user(session, actor_id=actor_id, user_id=user_id)
            trigger_github_backup_async(settings, session_factory)
            return {"deleted": True, "license_id": deleted_id, "user_id": user_id}
        finally:
            session.close()

    return router
