"""Add login monitoring and Discord profile fields

Revision ID: 0002_login_monitoring
Revises: 0001_initial_schema
Create Date: 2026-12-06 00:10:00
"""
from __future__ import annotations

from alembic import op
import sqlalchemy as sa

revision = "0002_login_monitoring"
down_revision = "0001_initial_schema"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("licenses", sa.Column("discord_username", sa.String(length=64), nullable=True))
    op.add_column("licenses", sa.Column("discord_avatar_url", sa.String(length=512), nullable=True))
    op.add_column("licenses", sa.Column("discord_verified_at", sa.DateTime(timezone=True), nullable=True))

    op.create_table(
        "auth_activity_logs",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("event_id", sa.String(length=64), nullable=False),
        sa.Column("event_type", sa.String(length=32), nullable=False),
        sa.Column("user_id", sa.String(length=64), nullable=True),
        sa.Column("discord_username", sa.String(length=64), nullable=True),
        sa.Column("discord_avatar_url", sa.String(length=512), nullable=True),
        sa.Column("license_id_masked", sa.String(length=32), nullable=True),
        sa.Column("session_id", sa.String(length=64), nullable=True),
        sa.Column("client_ip", sa.String(length=64), nullable=True),
        sa.Column("hwid_enabled", sa.Boolean(), nullable=True),
        sa.Column("result", sa.String(length=32), nullable=False),
        sa.Column("reason", sa.String(length=256), nullable=True),
        sa.Column("webhook_delivered", sa.Boolean(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("event_id"),
    )
    op.create_index("ix_auth_activity_logs_event_id", "auth_activity_logs", ["event_id"], unique=True)
    op.create_index("ix_auth_activity_logs_event_type", "auth_activity_logs", ["event_type"], unique=False)
    op.create_index("ix_auth_activity_logs_user_id", "auth_activity_logs", ["user_id"], unique=False)
    op.create_index("ix_auth_activity_logs_created_at", "auth_activity_logs", ["created_at"], unique=False)
    op.create_index("ix_auth_activity_logs_expires_at", "auth_activity_logs", ["expires_at"], unique=False)


def downgrade() -> None:
    op.drop_table("auth_activity_logs")
    op.drop_column("licenses", "discord_verified_at")
    op.drop_column("licenses", "discord_avatar_url")
    op.drop_column("licenses", "discord_username")
