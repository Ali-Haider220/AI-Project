# Platform module (leader)

**What it does:** receives log events, asks Detection if they look like an attack, turns suspicious
ones into alerts, asks the Agent to investigate, stores everything, and records human approvals.

**Takes in:** `LogEvent` JSON on `POST /events`.
**Returns:** the result of the pipeline (alert id, incident id), plus lists of alerts and incidents.
Exact shapes: `docs/contract.md`.

## Run it (from inside the `platform/` folder)

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env              # mocks are ON by default
uvicorn app.main:app --port 8000 --reload
```

Open http://localhost:8000/docs to try every endpoint in the browser.

In a second terminal, send fake traffic:

```bash
python -m simulator.simulate --scenario demo
```

## Files

| File | Job |
|---|---|
| `app/main.py` | The API endpoints and the contract error format |
| `app/schemas.py` | The contract written as Python classes |
| `app/pipeline.py` | The main logic: event to alert to incident, and approvals |
| `app/clients.py` | Calls to Detection and Agent (real or mock) |
| `app/mocks.py` | Fake Detection and Agent, so we can work before the others finish |
| `app/db.py` | SQLite storage |
| `app/config.py` | Settings from environment variables |
| `simulator/simulate.py` | Fake log generator for demos |

## Switching from mock to real modules

When Saif's module is running on port 8001, set `USE_MOCK_DETECTION=false` in `.env` and restart.
Same for the Agent (`USE_MOCK_AGENT=false`, port 8002). Nothing else changes.
