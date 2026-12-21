from __future__ import annotations

import logging
from datetime import datetime, timezone

import discord
from discord import app_commands

from app.config import Settings, get_settings
from app.database import db_transaction, init_db
from app.services.licensing import (
    LicensingError,
    ban_user,
    create_license,
    delete_user,
    ensure_utc,
    extend_user,
    get_userinfo,
    pause_user,
    reset_hwid,
    unban_user,
    unpause_user,
)
from app.services.backup import trigger_github_backup_async

logger = logging.getLogger("licensing.bot")


def _fmt_dt(dt: datetime | None) -> str:
    utc = ensure_utc(dt)
    if utc is None:
        return "Permanent"
    ts = int(utc.timestamp())
    return f"<t:{ts}:F> (<t:{ts}:R>)"


class LicensingAdminBot(discord.Client):
    def __init__(self, settings: Settings) -> None:
        intents = discord.Intents.default()
        super().__init__(intents=intents)
        self.settings = settings
        self.tree = app_commands.CommandTree(self)

    async def setup_hook(self) -> None:
        guild = discord.Object(id=self.settings.DISCORD_GUILD_ID)
        self.tree.copy_global_to(guild=guild)
        synced = await self.tree.sync(guild=guild)
        logger.info("Synced %d slash commands to guild %s", len(synced), self.settings.DISCORD_GUILD_ID)


def build_bot(settings: Settings | None = None) -> LicensingAdminBot:
    cfg = settings or get_settings()
    if not cfg.DISCORD_BOT_TOKEN or not cfg.DISCORD_GUILD_ID or not cfg.admin_id_set():
        raise RuntimeError("DISCORD_BOT_TOKEN, DISCORD_GUILD_ID, and DISCORD_ADMIN_IDS must be configured.")
    if not cfg.LICENSE_PEPPER:
        raise RuntimeError("LICENSE_PEPPER must be configured.")

    init_db()
    bot = LicensingAdminBot(cfg)
    allowed_admins = cfg.admin_id_set()

    def is_authorized_admin(interaction: discord.Interaction) -> bool:
        if interaction.guild_id != cfg.DISCORD_GUILD_ID:
            return False
        return interaction.user.id in allowed_admins

    @bot.tree.error
    async def on_app_command_error(interaction: discord.Interaction, error: app_commands.AppCommandError) -> None:
        if isinstance(error, app_commands.CheckFailure):
            msg = "Access denied: you are not an allowlisted administrator for this server."
        elif isinstance(error, app_commands.CommandInvokeError) and isinstance(error.original, LicensingError):
            msg = f"Error `{error.original.code}`: {error.original.message}"
        else:
            logger.exception("Unhandled bot command error", exc_info=error)
            msg = "An internal error occurred while processing the command."

        if interaction.response.is_done():
            await interaction.followup.send(msg, ephemeral=True)
        else:
            await interaction.response.send_message(msg, ephemeral=True)

    @bot.tree.command(name="create", description="Create a new user subscription license.")
    @app_commands.check(is_authorized_admin)
    @app_commands.describe(
        user="Target Discord user or custom user ID",
        duration="Duration: e.g. 30m, 12h, 7d, or permanent",
        hwid="Bind license to hardware ID (true/false)",
    )
    async def cmd_create(interaction: discord.Interaction, user: str, duration: str, hwid: bool = True) -> None:
        target_id = user.strip().strip("<@!>")
        with db_transaction() as session:
            res = create_license(
                session=session,
                settings=cfg,
                actor_id=str(interaction.user.id),
                user_id=target_id,
                duration_str=duration,
                hwid_enabled=hwid,
            )
        trigger_github_backup_async(cfg)

        embed = discord.Embed(title="License Created", color=discord.Color.green())
        embed.add_field(name="User ID", value=f"`{res.user_id}`", inline=True)
        embed.add_field(name="License ID", value=f"`{res.license_id}`", inline=True)
        embed.add_field(name="HWID Lock", value="Enabled" if res.hwid_enabled else "Disabled", inline=True)
        embed.add_field(name="Expires", value=_fmt_dt(res.expires_at), inline=False)
        embed.add_field(name="License Key (save now, shown once)", value=f"||`{res.raw_key}`||", inline=False)
        await interaction.response.send_message(embed=embed, ephemeral=True)

    @bot.tree.command(name="ban", description="Ban a user and revoke active sessions.")
    @app_commands.check(is_authorized_admin)
    @app_commands.describe(user="Target user ID", reason="Reason for the ban")
    async def cmd_ban(interaction: discord.Interaction, user: str, reason: str = "Banned by administrator") -> None:
        target_id = user.strip().strip("<@!>")
        with db_transaction() as session:
            lic = ban_user(session, actor_id=str(interaction.user.id), user_id=target_id, reason=reason)
        trigger_github_backup_async(cfg)
        await interaction.response.send_message(
            f"User `{lic.user_id}` has been **banned**. Reason: `{lic.ban_reason}`", ephemeral=True
        )

    @bot.tree.command(name="unban", description="Unban a previously banned user.")
    @app_commands.check(is_authorized_admin)
    @app_commands.describe(user="Target user ID")
    async def cmd_unban(interaction: discord.Interaction, user: str) -> None:
        target_id = user.strip().strip("<@!>")
        with db_transaction() as session:
            lic = unban_user(session, actor_id=str(interaction.user.id), user_id=target_id)
        trigger_github_backup_async(cfg)
        await interaction.response.send_message(
            f"User `{lic.user_id}` has been **unbanned** (status: `{lic.status}`).", ephemeral=True
        )

    @bot.tree.command(name="pause", description="Pause a user's active subscription.")
    @app_commands.check(is_authorized_admin)
    @app_commands.describe(user="Target user ID")
    async def cmd_pause(interaction: discord.Interaction, user: str) -> None:
        target_id = user.strip().strip("<@!>")
        with db_transaction() as session:
            lic = pause_user(session, actor_id=str(interaction.user.id), user_id=target_id)
        trigger_github_backup_async(cfg)
        await interaction.response.send_message(
            f"Subscription for `{lic.user_id}` is now **paused**.", ephemeral=True
        )

    @bot.tree.command(name="unpause", description="Resume a paused user's subscription.")
    @app_commands.check(is_authorized_admin)
    @app_commands.describe(user="Target user ID")
    async def cmd_unpause(interaction: discord.Interaction, user: str) -> None:
        target_id = user.strip().strip("<@!>")
        with db_transaction() as session:
            lic = unpause_user(session, actor_id=str(interaction.user.id), user_id=target_id)
        trigger_github_backup_async(cfg)
        await interaction.response.send_message(
            f"Subscription for `{lic.user_id}` is **active** again. Expires: {_fmt_dt(lic.expires_at)}",
            ephemeral=True,
        )

    @bot.tree.command(name="extend", description="Extend a user's subscription duration.")
    @app_commands.check(is_authorized_admin)
    @app_commands.describe(user="Target user ID", duration="Additional duration: e.g. 30m, 12h, 7d, or permanent")
    async def cmd_extend(interaction: discord.Interaction, user: str, duration: str) -> None:
        target_id = user.strip().strip("<@!>")
        with db_transaction() as session:
            lic = extend_user(session, actor_id=str(interaction.user.id), user_id=target_id, duration_str=duration)
        trigger_github_backup_async(cfg)
        await interaction.response.send_message(
            f"Extended `{lic.user_id}`. New expiration: {_fmt_dt(lic.expires_at)}", ephemeral=True
        )

    @bot.tree.command(name="reset-hwid", description="Clear the bound HWID for a user.")
    @app_commands.check(is_authorized_admin)
    @app_commands.describe(user="Target user ID")
    async def cmd_reset_hwid(interaction: discord.Interaction, user: str) -> None:
        target_id = user.strip().strip("<@!>")
        with db_transaction() as session:
            lic, _evt = reset_hwid(session, actor_id=str(interaction.user.id), user_id=target_id, settings=cfg)
        trigger_github_backup_async(cfg)
        await interaction.response.send_message(
            f"HWID binding cleared for `{lic.user_id}`. Active sessions revoked.", ephemeral=True
        )

    @bot.tree.command(name="userinfo", description="Inspect a user's license and subscription status.")
    @app_commands.check(is_authorized_admin)
    @app_commands.describe(user="Target user ID")
    async def cmd_userinfo(interaction: discord.Interaction, user: str) -> None:
        target_id = user.strip().strip("<@!>")
        with db_transaction() as session:
            lic = get_userinfo(session, user_id=target_id)

        embed = discord.Embed(title=f"User Info: {lic.user_id}", color=discord.Color.blurple())
        embed.add_field(name="License ID", value=f"`{lic.license_id}`", inline=True)
        embed.add_field(name="Key Prefix", value=f"`{lic.key_prefix}...`", inline=True)
        embed.add_field(name="Status", value=f"`{lic.status}`", inline=True)
        embed.add_field(name="HWID Enabled", value=str(lic.hwid_enabled), inline=True)
        embed.add_field(name="HWID Bound", value="Yes" if lic.hwid_hash else "No", inline=True)
        embed.add_field(name="Expires", value=_fmt_dt(lic.expires_at), inline=False)
        if lic.ban_reason:
            embed.add_field(name="Ban Reason", value=lic.ban_reason, inline=False)
        await interaction.response.send_message(embed=embed, ephemeral=True)

    @bot.tree.command(name="delete", description="Permanently delete a user's license.")
    @app_commands.check(is_authorized_admin)
    @app_commands.describe(user="Target user ID")
    async def cmd_delete(interaction: discord.Interaction, user: str) -> None:
        target_id = user.strip().strip("<@!>")
        with db_transaction() as session:
            deleted_id = delete_user(session, actor_id=str(interaction.user.id), user_id=target_id)
        trigger_github_backup_async(cfg)
        await interaction.response.send_message(
            f"Deleted license `{deleted_id}` for user `{target_id}`.", ephemeral=True
        )

    return bot
