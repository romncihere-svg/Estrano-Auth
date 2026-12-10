from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field


class LoginRequest(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)

    license_key: str = Field(min_length=8, max_length=256)
    user_id: str = Field(min_length=1, max_length=64)
    hwid: str | None = Field(default=None, max_length=256)


class RevalidateRequest(BaseModel):
    session_token: str = Field(min_length=16, max_length=4096)
    user_id: str = Field(min_length=1, max_length=64)
    hwid: str | None = Field(default=None, max_length=256)


class AuthResponse(BaseModel):
    authorized: bool
    user_id: str | None = None
    license_id: str | None = None
    session_token: str | None = None
    session_expires_at: datetime | None = None
    subscription_expires_at: datetime | None = None
    is_permanent: bool = False
    server_time: datetime
