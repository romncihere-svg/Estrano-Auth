# Estrano Auth

A Python licensing service with a REST API and a Discord administration bot. It issues license keys, checks client sessions, and gives administrators a way to manage subscriptions and review authentication activity.

## What it includes

- License creation with temporary or permanent durations.
- Login and session revalidation endpoints.
- Optional hardware ID binding.
- HMAC request signatures, timestamp checks, nonce replay detection, and IP-based rate limiting.
- Signed session tokens backed by server-side session records.
- Subscription controls: ban, unban, pause, resume, extend, and delete.
- Discord OAuth2 profile verification.
- Authentication activity records, audit entries, and Discord webhook notifications.
- Alembic database migrations.

The Discord bot is optional. The REST API can start without it when the bot settings are not configured.

## Project layout

```text
.
├── app/
│   ├── api/                 # FastAPI routes and request/response schemas
│   ├── bot/                 # Discord slash commands
│   ├── services/            # License rules and webhook delivery
│   ├── config.py            # Environment-based settings
│   ├── database.py          # SQLAlchemy engine and sessions
│   ├── models.py            # Database models
│   └── security.py          # Key hashing, signatures, tokens, and rate limiting
├── alembic/
│   └── versions/            # Database migrations
├── main.py                  # Starts migrations, API, and optional bot
├── requirements.txt
├── requirements-dev.txt
└── .env.example
```

## Requirements

- Python 3.11 or newer
- A database supported by SQLAlchemy (SQLite is the default)
- A Discord application and bot only if Discord administration or OAuth2 is needed

## Run locally

1. Create and activate a virtual environment.

   ```bash
   python -m venv .venv
   ```

   Windows:

   ```powershell
   .venv\\Scripts\\Activate.ps1
   ```

   macOS or Linux:

   ```bash
   source .venv/bin/activate
   ```

2. Install the dependencies.

   ```bash
   python -m pip install -r requirements.txt
   ```

3. Create a local environment file.

   ```bash
   cp .env.example .env
   ```

   On Windows PowerShell:

   ```powershell
   Copy-Item .env.example .env
   ```

4. Replace the four secret placeholders with separate, randomly generated values. Do not reuse a secret for more than one setting. Configure the Discord values if you plan to use the bot, OAuth2, or webhook notifications.

5. Start the service.

   ```bash
   python main.py
   ```

The API listens on the host and port configured by `API_HOST` and `API_PORT`. With the default settings, the local API documentation is available at `http://127.0.0.1:8000/docs`.

## API routes

| Method | Route | Purpose |
| --- | --- | --- |
| GET | `/api/v1/health` | Health check |
| POST | `/api/v1/auth/login` | Validate a license and issue a session |
| POST | `/api/v1/auth/revalidate` | Check an existing session |
| GET | `/api/v1/oauth/discord/authorize` | Begin Discord profile verification |
| GET | `/api/v1/oauth/discord/callback` | Complete Discord profile verification |
| POST | `/api/v1/admin/hwid-reset` | Clear a user's hardware binding |
| GET | `/api/v1/admin/activity-logs` | Read recent authentication activity |
| POST | `/api/v1/admin/activity-logs/purge` | Remove expired activity records |

The admin routes require the `X-Admin-Key` header. Client authentication requests require the HMAC headers when `REQUIRE_CLIENT_HMAC=true`. The signature is calculated over the timestamp, nonce, and exact raw request body; clients must use the same bytes when signing and sending the request.

## Discord commands

The bot registers these slash commands for allowlisted administrators in the configured guild:

- `/create`
- `/ban`
- `/unban`
- `/pause`
- `/unpause`
- `/extend`
- `/reset-hwid`
- `/userinfo`
- `/delete`

Set `DISCORD_BOT_TOKEN`, `DISCORD_GUILD_ID`, and `DISCORD_ADMIN_IDS` to enable the bot. The bot checks both the configured guild and the administrator ID allowlist.

## Database migrations

The startup script applies Alembic migrations before starting the API:

```bash
alembic upgrade head
```

To inspect the current migration revision:

```bash
alembic current
```

## Tests

Install the development dependencies and run:

```bash
python -m pip install -r requirements-dev.txt
python -m pytest
```

## Security and deployment notes

- Keep `.env` out of version control. `.env.example` contains placeholders only.
- Use separate, randomly generated values for `LICENSE_PEPPER`, `SESSION_SIGNING_SECRET`, `API_HMAC_SECRET`, and `ADMIN_API_KEY`.
- Use HTTPS when the service is reachable outside a trusted local network.
- Set `TRUSTED_PROXY_IPS` only to proxy addresses you control. Forwarded IP headers are ignored for untrusted peers.
- The rate limiter is process-local. Multiple application workers do not share its counters.
- Webhook delivery runs in background tasks. The database records delivery status, but pending deliveries are not managed by a durable queue.
- Back up the database and protect access to it. License keys are stored as keyed hashes and cannot be recovered from the database.
- Review the deployment configuration and operational requirements before exposing the service to the public internet.

## Current scope

This repository contains the Python API, Discord bot, database models, and migrations. It does not include a web dashboard or a client SDK.

## Archive import

This version includes the admin license endpoints under `/api/v1/admin/licenses` for listing, creation, lookup, ban, unban, pause, unpause, extension, device reset and deletion. Login accepts an optional user ID. Revalidation requires the session token and the device identifier when hardware binding applies.

The optional GitHub export includes identifying data and license digests. Leave the token and repository unset to disable it. Use only a private destination. Check existing deployment variables before starting this version. A snapshot covers licenses only. It does not replace a consistent database backup.

`python restore_backup.py backup.json` imports missing users and skips existing ones. Check that the file exists first because a missing path selects the remote source. Test recovery on a disposable database. Check the current schema before applying this branch to a database already at revision 0001, since the prior revision may already contain monitoring fields.
