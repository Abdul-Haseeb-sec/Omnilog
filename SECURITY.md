# Security Policy

## Scope and Default Posture

OmniLog is designed for **local analyst workstations and isolated lab networks**
by default. Running it without `API_KEY` disables authentication and logs a
startup warning.

## Built-in Security Controls

- **API-Key Authentication:** Setting `API_KEY` enforces `X-API-Key` validation
  (constant-time comparison via `hmac.compare_digest`) across `/upload`,
  `/mark_intel`, `/threat_intel`, and `/reports`.
- **Private by Default:** Docker Compose publishes the dashboard and API on
  `127.0.0.1` only, and the server refuses to start with `OMNILOG_BIND` open to
  the network and no `API_KEY`. The dashboard sends a Content-Security-Policy.
- **Clean Images:** `.dockerignore` keeps `.env`, saved reports and captures out
  of the container images. The server runs as a non-root user.
- **CORS Restrictions:** Allowed origins are restricted to `CORS_ORIGINS`
  (defaults to `http://localhost:5173,http://127.0.0.1:5173`).
- **Upload Hardening:** Filenames are sanitized via `werkzeug.utils.secure_filename`,
  uploads are capped by `MAX_UPLOAD_MB` (default `500`), gzip decompression is
  guarded against zip-bomb expansion (`2x MAX_UPLOAD_MB`), unsupported binary
  formats (including raw `.evtx`) are rejected early, and temporary extraction
  directories are removed after every request.
- **Rate Limiting:** `/upload` enforces a per-IP in-memory limit (10 requests
  per 60 seconds per worker).
- **Input Validation:** IP addresses passed to `/mark_intel` and
  `/threat_intel/<ip>` are validated with Python's `ipaddress.ip_address`.
- **Atomic Persistence:** Writes to `threat_intel.json` use an
  operating system file lock, released even if the server is killed, and an
  atomic file replacement (`os.replace`).
- **CSV Formula Injection Protection:** Exported CSV cells beginning with
  `=`, `+`, `-`, `@`, tab, or carriage return are prefixed with `'`.

## Supported Versions

Only the latest release gets security fixes.

## Production Deployment Checklist

Before exposing OmniLog beyond `localhost`:

1. Set a strong, randomly generated `API_KEY` in `.env`. Do not set
   `VITE_API_KEY`: it is built into public JavaScript. Enter the key under
   **Settings** in the dashboard instead.
2. If the dashboard and API are on different addresses, set `CORS_ORIGINS` to
   your exact dashboard origin(s). Docker Compose uses one address.
3. Terminate TLS at a reverse proxy (nginx, Caddy, Cloudflare, etc.).
4. Set `TRUST_PROXY_HEADERS=1` **only** when running behind a trusted reverse
   proxy that overwrites `X-Forwarded-For`.
5. Note that the in-memory upload rate limiter operates per worker when running
   multiple Gunicorn workers; enforce global rate limiting at your proxy.
6. Restrict network access to the API port and monitor container logs.
7. Set `REPORT_RETENTION_DAYS`. Saved reports keep evidence lines, which may
   contain sensitive data.

## Privacy Note

Public IP addresses observed in alerts may be queried against AlienVault OTX
(or AbuseIPDB if `ABUSEIPDB_API_KEY` is configured) for threat-intelligence
enrichment. Do not upload captures containing sensitive internal metadata if
outbound enrichment is not permitted in your environment, or set
`REPUTATION_LOOKUPS=0` to turn these lookups off.

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.

Instead, report security issues privately using GitHub Security Advisories on
[Abdul-Haseeb-sec/Omnilog](https://github.com/Abdul-Haseeb-sec/Omnilog/security/advisories/new)
or by contacting the maintainer directly through the email on their GitHub
profile.

Include a clear description, affected component, reproduction steps, and impact.
