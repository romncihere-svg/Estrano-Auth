from __future__ import annotations

import json
import sys
from pathlib import Path

import httpx

from app.config import get_settings
from app.database import db_transaction, init_db
from app.services.backup import restore_snapshot


def main() -> None:
    settings = get_settings()
    init_db()

    if len(sys.argv) > 1 and Path(sys.argv[1]).is_file():
        snapshot = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
    else:
        url = (
            f"https://raw.githubusercontent.com/"
            f"{settings.GITHUB_BACKUP_REPO}/{settings.GITHUB_BACKUP_BRANCH}/{settings.GITHUB_BACKUP_PATH}"
        )
        headers = {}
        if settings.GITHUB_BACKUP_TOKEN.strip():
            headers["Authorization"] = f"Bearer {settings.GITHUB_BACKUP_TOKEN.strip()}"
        resp = httpx.get(url, headers=headers, timeout=15.0)
        resp.raise_for_status()
        snapshot = resp.json()

    with db_transaction() as session:
        count = restore_snapshot(session, snapshot)
    print(f"Restored {count} license(s) into {settings.DATABASE_URL}.")


if __name__ == "__main__":
    main()
