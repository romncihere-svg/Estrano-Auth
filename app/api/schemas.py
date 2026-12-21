from __future__ import annotations

from datetime import datetime
from typing import Optional

from pydantic import BaseModel, Field


class LoginRequest(BaseModel):
    license_key: str = Field(..., min_length=4, max_length=128)
    user_id: Optional[str] = Field(default=None, max_length=64)
    hwid: Optional[str] = Field(default=None, max_length=256)


class RevalidateRequest(BaseModel):
    session_token: str = Field(..., min_length=16, max_length=1024)
    hwid: Optional[str] = Field(default=None, max_length=256)


class AuthResponse(BaseModel):
    authorized: bool
    user_id: str
    license_id: str
    session_token: str
    session_expires_at: datetime
    subscription_expires_at: Optional[datetime]
    is_permanent: bool
    server_time: datetime


class ErrorResponse(BaseModel):
    authorized: bool = False
    code: str
    detail: str


class AdminCreateLicenseRequest(BaseModel):
    user_id: str = Field(..., min_length=1, max_length=64)
    duration: str = Field(..., min_length=1, max_length=32)
    hwid_enabled: bool = True
    actor_id: str = Field(default="web_admin", max_length=64)


class AdminBanRequest(BaseModel):
    reason: str = Field(default="Banned by administrator", max_length=256)
    actor_id: str = Field(default="web_admin", max_length=64)


class AdminExtendRequest(BaseModel):
    duration: str = Field(..., min_length=1, max_length=32)
    actor_id: str = Field(default="web_admin", max_length=64)


class AdminActorRequest(BaseModel):
    actor_id: str = Field(default="web_admin", max_length=64)
