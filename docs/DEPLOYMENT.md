# Deployment

OmniLog is private by default: only the computer running it can connect. Read [SECURITY.md](../SECURITY.md) before opening it to anyone else.

## Docker Compose (recommended)

```bash
cp .env.example .env
docker compose up -d --build
```

Open `http://localhost:5173`. nginx serves the dashboard and passes `/api/` to the server, so there is one address and no CORS setup. The API is also on `http://localhost:5000` for scripts on the same machine.

By default only the machine running Docker can connect. **To let other people in:**

1. Set a strong key in `.env`, for example `API_KEY=` followed by the output of `openssl rand -hex 32`.
2. Put HTTPS in front. With [Caddy](https://caddyserver.com/docs/quick-starts/reverse-proxy) on the same machine, this `Caddyfile` is enough, and Caddy gets the certificate itself:

   ```text
   omnilog.example.com {
       reverse_proxy 127.0.0.1:5173
   }
   ```

   On a trusted private network you can skip this and set `OMNILOG_BIND=0.0.0.0` in `.env` instead. The key and your logs then travel unencrypted. OmniLog refuses to start this way without an `API_KEY`.
3. Run `docker compose up -d --build` again.

Everyone shares one key, so everyone who has it sees the same reports. Behind a second proxy such as Caddy, the limit of 10 uploads a minute is shared by all visitors.

Saved IP tags and report history live in the `omnilog-data` volume. If you set `API_KEY`, enter the same key once under **Settings** in the dashboard.

**Upgrading from 2.0.0:** tags and reports used to live next to `docker-compose.yml`. Copy them into the volume once, after starting the new version:

```bash
docker compose cp threat_intel.json backend:/app/data/
docker compose cp reports backend:/app/data/
docker compose exec -u root backend chown -R user:user /app/data
docker compose restart backend
```

Also remove `VITE_API_URL` from `.env` if you set it. The dashboard no longer needs it.

## Gunicorn (standalone API)

```bash
export API_KEY="your-strong-random-key"
export OMNILOG_PROD=1
./run_prod.sh
```

Set `API_KEY` before using this script. It listens on every address.

## Vercel (public demo)

The [live demo](https://omnilog-omega.vercel.app) runs from this repository. [vercel.json](../vercel.json) builds the dashboard, and [api/index.py](../api/index.py) runs the server as a function under `/api`. Every push to `main` updates it. To make your own, import the repository in Vercel and leave **Root Directory** empty.

It is a demo, not a full installation:

- Files can be up to 4 MB, because Vercel rejects requests over 4.5 MB.
- Nothing is saved: no reports, no tags. Visitors cannot see each other's results.
- Addresses are not looked up online.
- Files do leave your computer, so use your own installation for private data.

## Render

[render.yaml](../render.yaml) starts the API only and generates an `API_KEY` for you. Host the dashboard separately, build it with `VITE_API_URL` set to the API's address, and set `CORS_ORIGINS` on the API to the dashboard's address. Without a persistent disk, saved reports and tags are lost when the service restarts. This setup has not been tested.

## Hugging Face Spaces

[Dockerfile.hf](../Dockerfile.hf) starts the API on port 7860. Use it as the Space's `Dockerfile`, and set `API_KEY` as a secret first. This setup has not been tested.

## Settings

Copy [.env.example](../.env.example) to `.env` and change what you need.

| Variable | Default | Purpose |
| --- | --- | --- |
| `API_KEY` | *(empty)* | Enables `X-API-Key` authentication on `/upload`, `/mark_intel`, `/threat_intel`, and `/reports`. Required for production. |
| `VITE_API_KEY` | *(empty)* | Local development only. It is built into public JavaScript, so anyone who opens the dashboard can read it. Use **Settings** instead. |
| `VITE_API_URL` | `http://localhost:5000` (dev), `/api` (Docker) | Where the browser finds the API. If the Docker dashboard should use another address, also set `DASHBOARD_CONNECT_SRC` to it. |
| `OMNILOG_BIND` | `127.0.0.1` | Docker Compose only: address the dashboard listens on. `0.0.0.0` opens it to the network and requires `API_KEY`. |
| `ABUSEIPDB_API_KEY` | *(empty)* | Enables AbuseIPDB lookups; when unset, AlienVault OTX is used. |
| `API_PORT` | `5000` | Port bound by Flask/Gunicorn. |
| `API_HOST` | `127.0.0.1` without `API_KEY`, otherwise `0.0.0.0` | Address `python api_server.py` listens on. Without a key it stays on this computer. `run_prod.sh` always listens on every address, so set `API_KEY` there. |
| `PUBLIC_DEMO` | *(unset)* | Set to `1` to analyse files for anyone without saving reports or tags. Used on Vercel. |
| `REPUTATION_LOOKUPS` | `1` | Set to `0` to never send IP addresses to AbuseIPDB or AlienVault OTX. |
| `CORS_ORIGINS` | `http://localhost:5173,http://127.0.0.1:5173` | Comma-separated allowed CORS origins. |
| `MAX_UPLOAD_MB` | `500` | Maximum upload file size in MB (decompressed `.gz` guard is `2x`). |
| `REPORT_RETENTION_DAYS` | `0` | Delete saved reports older than this many days, checked after each upload. `0` keeps them until you delete them in **History**. |
| `SUBPROCESS_TIMEOUT` | `120` | Shortest analysis time limit in seconds. Bigger files get 1.5 seconds per MB, up to 900. |
| `GUNICORN_TIMEOUT` | `1080` (or `SUBPROCESS_TIMEOUT + 180` if higher) | Seconds before `run_prod.sh` lets Gunicorn stop a slow request. |
| `OMNILOG_DATA_DIR` | *(project folder)* | Where IP tags, the reputation cache and reports are saved. |
| `TRUST_PROXY_HEADERS` | *(unset)* | Set to `1` only behind a trusted reverse proxy that overwrites `X-Forwarded-For`. |
| `OMNILOG_PROD` | *(unset)* | Logs a critical warning if started without `API_KEY`. |

## Before you open it to others

- [ ] `API_KEY` is long and random
- [ ] HTTPS is in front of it
- [ ] `CORS_ORIGINS` names your dashboard, if it has its own address
- [ ] `TRUST_PROXY_HEADERS=1` is set only behind a proxy you control
- [ ] `REPORT_RETENTION_DAYS` is set, because reports keep evidence lines from your logs
- [ ] `REPUTATION_LOOKUPS=0` is set, if addresses must not leave your network
