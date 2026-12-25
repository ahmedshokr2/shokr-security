# SHOKR Security

**Defensive login log monitoring, MVP (v0.1.0).**

SHOKR Security accepts authentication events that an administrator explicitly submits, stores them in SQLite, and raises an alert when the same source IP produces **5 failed logins within 10 minutes**. It also ships a small dark dashboard that shows live counts, recent events and open alerts.

It is a log analyser. It does not scan networks, guess passwords, touch other people's systems or watch devices.

- Live demo: https://ahmedshokr2.pythonanywhere.com
- API docs (Swagger UI): `/docs`

## Features

| | |
|---|---|
| Ingest | `POST /api/events` for `login_failed` / `login_success` events |
| Detection | 5 failed logins from one IP inside a 10-minute sliding window raises one alert per IP until it is resolved |
| Storage | SQLite, created automatically on first run (`shokr_security.db`) |
| Dashboard | `/` — live stats, recent events, alert list, refreshes every 5 seconds |
| API | `/api/stats`, `/api/events`, `/api/alerts`, `POST /api/alerts/{id}/resolve`, `/health` |
| Docs | `/docs` (Swagger UI) and `/redoc` |

## Run locally

```bash
python3 -m venv venv
source venv/bin/activate          # Windows: venv\Scripts\activate
pip install -r requirements.txt
uvicorn app.main:app --host 127.0.0.1 --port 8000
```

Open http://127.0.0.1:8000 for the dashboard and http://127.0.0.1:8000/docs for the API.

### Trigger an alert

Send five failed logins from the same address. `192.0.2.10` is a reserved documentation IP, use it for tests.

```bash
for i in 1 2 3 4 5; do
  curl -s -X POST http://127.0.0.1:8000/api/events \
    -H 'Content-Type: application/json' \
    -d '{"username":"demo","source_ip":"192.0.2.10","event_type":"login_failed"}'
  echo
done

curl -s http://127.0.0.1:8000/api/alerts
```

Expected: five `{"accepted":true,...}` responses, then an alert like

```json
[{"id":1,"source_ip":"192.0.2.10","reason":"5+ failed logins within 10 minutes",
  "event_count":5,"created_at":"...","status":"open"}]
```

Four failures in the window do **not** raise an alert; the fifth does. A `login_success` event never counts toward the threshold.

## API

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/health` | Liveness probe |
| `POST` | `/api/events` | Submit one auth event `{username, source_ip, event_type}` |
| `GET` | `/api/events?limit=50` | Latest events (limit 1–200) |
| `GET` | `/api/alerts` | Latest alerts (max 100) |
| `GET` | `/api/stats` | Totals used by the dashboard |
| `POST` | `/api/alerts/{id}/resolve` | Mark an alert resolved |

## Deploy

The app is a plain ASGI service, so any Python host works.

**PythonAnywhere (free, the live demo above)**

Free accounts only run WSGI, so the ASGI app is wrapped with [`a2wsgi`](https://github.com/abersheeran/a2wsgi):

```bash
git clone https://github.com/ahmedshokr2/shokr-security.git
pip3 install --user fastapi a2wsgi
```

Then point the web app's WSGI file (`/var/www/<user>_pythonanywhere_com_wsgi.py`) at the app:

```python
import sys
sys.path.insert(0, "/home/<user>/shokr-security")
from a2wsgi import ASGIMiddleware
from app.main import app as fastapi_app
application = ASGIMiddleware(fastapi_app)
```

Reload the web app and open `https://<user>.pythonanywhere.com`.

**Render**

1. Create a **Web Service** from this repository.
2. Runtime: **Python 3**. Build command: `pip install -r requirements.txt`.
3. Start command: `uvicorn app.main:app --host 0.0.0.0 --port $PORT`.

`Procfile` and `render.yaml` carry the same commands. Note that Render now asks for a card even on the free instance type, and the free filesystem is ephemeral, so the SQLite file is reset on each deploy or restart. Point `SHOKR_DB` at a mounted disk path if you need events to survive.

Environment variable: `SHOKR_DB` (optional) — path of the SQLite file, defaults to `shokr_security.db` next to the `app/` folder.

Tables are created at import time, so the app also starts correctly behind WSGI adapters and on hosts that never fire ASGI startup events.

## Configuration

The detection rule is defined at the top of `app/main.py`:

```python
THRESHOLD, WINDOW_MINUTES = 5, 10
```

Change those two numbers to tune sensitivity. The window is sliding: an alert needs 5 failures inside the last 10 minutes, not 5 failures ever.

## Safety scope

This MVP analyses only events submitted to it. It does not scan networks, attempt logins, collect passwords, or monitor devices without authorization. Use it only with logs from systems you own or are authorized to administer. There is no authentication on the API in v0.1.0, so do not expose it publicly with real credentials in the payloads.

## Roadmap

- API key for ingestion
- Alert delivery (email / webhook) and per-rule configuration
- Aggregations per user, not only per IP
- Retention and export

## License

MIT
