# Estrano Auth portal

The Node server serves the compiled React site and proxies the licensing API. Run it separately from the Python backend. License administration requires the API routes in PR #1.

## Local setup

1. Install Node.js 24 and start the licensing backend.
2. From this directory, copy `.env.example` to `.env`. Set `LICENSING_API_URL` to the backend origin without the `/api/v1` suffix. The default points to loopback.
3. Match the backend's admin key and request signing secret. Generate an independent random web session secret. Keep all secrets outside version control.
4. For admin access, configure a Google web OAuth client, register the callback URL exactly and set the comma-separated admin email allowlist.
5. Run `npm ci` and `npm start`. Visit http://127.0.0.1:3001 in a browser.

The supplied files include only the compiled frontend in `client/dist`. Serving it requires no build. The original client project is required for `npm run build` and `npm run dev:client`.

Use HTTPS origins and a matching callback for deployment. Review the one-hop proxy trust setting before exposing this service. Test with a disposable license since a browser login can bind the license to its browser profile.
