from __future__ import annotations

import asyncio
import logging

import uvicorn
from alembic import command
from alembic.config import Config as AlembicConfig
from sqlalchemy import inspect

from app.config import get_settings
from app.database import get_engine, init_db

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(name)s: %(message)s")
logger = logging.getLogger("licensing.main")


def run_migrations() -> None:
    alembic_cfg = AlembicConfig("alembic.ini")
    engine = get_engine()
    inspector = inspect(engine)
    tables = set(inspector.get_table_names())

    if "alembic_version" not in tables and "licenses" in tables:
        # Existing DB created by create_all() without alembic_version; ensure schema and stamp head.
        init_db(engine)
        command.stamp(alembic_cfg, "head")
    else:
        command.upgrade(alembic_cfg, "head")


async def serve_all() -> None:
    settings = get_settings()
    run_migrations()

    from app.api.main import app
    from app.bot.bot import build_bot

    uv_config = uvicorn.Config(
        app,
        host=settings.API_HOST,
        port=settings.API_PORT,
        log_level="info",
    )
    server = uvicorn.Server(uv_config)

    tasks: list[asyncio.Task] = [asyncio.create_task(server.serve(), name="api-server")]

    if settings.DISCORD_BOT_TOKEN and settings.DISCORD_GUILD_ID and settings.admin_id_set():
        bot = build_bot(settings)
        tasks.append(asyncio.create_task(bot.start(settings.DISCORD_BOT_TOKEN), name="discord-bot"))
    else:
        logger.warning("Discord bot settings incomplete; starting REST API only.")

    done, pending = await asyncio.wait(tasks, return_when=asyncio.FIRST_EXCEPTION)
    for task in pending:
        task.cancel()
    for task in done:
        exc = task.exception()
        if exc is not None:
            raise exc


if __name__ == "__main__":
    asyncio.run(serve_all())
