# Estrano Auth

A Python licensing service with a REST API, database-backed license management, request authentication, and an optional Discord administration bot.

## Capabilities

- License creation, activation, validation, extension, suspension, and deletion.
- Signed client requests with timestamp and nonce checks.
- Session issuance and revalidation.
- Optional hardware ID binding and reset controls.
- Discord OAuth verification and an administration bot.
- Authentication activity records, audit entries, and webhook notifications.
- SQLAlchemy models and Alembic database migrations.

## Project layout

```text
app/                 API, bot, models, security, configuration, services
alembic/             Database migrations
main.py              Application entry point
tests/               Automated tests
requirements.txt     Runtime dependencies
requirements-dev.txt Development and test dependencies
.env.example         Environment variable template
```

## Requirements

- Python 3.11+
- A SQLAlchemy-supported database (SQLite is suitable for local development)
- Discord application credentials only when Discord features are enabled

## Installation

Create and activate a virtual environment, then install dependencies:

```bash
python -m venv .venv
python -m pip install -r requirements.txt
```

On Windows, activate with `.venv\\Scripts\\activate`. On macOS or Linux, use `source .venv/bin/activate`.

Copy `.env.example` to `.env` and set the values for your environment. Generate separate random secrets for the license pepper, session signing, client HMAC, and admin key. Never commit `.env` or real credentials.

Run database migrations and start the service:

```bash
alembic upgrade head
python main.py
```

The API host and port are controlled by `API_HOST` and `API_PORT`. The interactive API documentation is available at `/docs` while the service is running.

## Authentication

Administrative endpoints require the configured admin key in the `X-Admin-Key` header. When `REQUIRE_CLIENT_HMAC` is enabled, client requests must include the configured HMAC authentication headers. The signature is calculated from the request timestamp, nonce, and raw request body.

## Discord bot

The bot is optional. Configure the Discord bot token, guild ID, and administrator IDs in `.env` to enable its commands. Without those values, the REST API remains independently usable.

## Tests

Install development dependencies and run:

```bash
python -m pip install -r requirements-dev.txt
python -m pytest -q
```

A GitHub Actions workflow runs the test suite on pushes and pull requests.

## Operational notes

- Keep secrets outside source control and rotate any credential that has been exposed.
- Use HTTPS for deployments reachable outside a trusted local network.
- Configure trusted proxy addresses explicitly; do not trust arbitrary forwarded headers.
- The rate limiter is process-local. Multi-worker deployments need a shared rate-limit store.
- Webhook delivery is not backed by a durable job queue.
- Back up the database and restrict access to it.
