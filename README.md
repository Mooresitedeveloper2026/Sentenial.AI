# Sentinel AI — Cybersecurity Assistant

Sentinel AI is a defensive security dashboard built with FastAPI and a dependency-light HTML/CSS/JavaScript frontend. It starts with synthetic sample data and includes log upload/analysis, alert triage, a contextual assistant, and downloadable reports.

## Run in GitHub Codespaces

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
uvicorn backend.app.main:app --host 0.0.0.0 --port 8000 --reload
```

Open port 8000 in the Codespaces Ports tab. The API documentation is available at `/docs`.

## AI assistant configuration

The assistant works without credentials using built-in defensive rules. To enable an OpenAI-compatible chat-completions provider, copy `.env.example` to `.env`, set `AI_API_KEY`, and optionally configure `AI_API_BASE_URL` and `AI_MODEL`. Export those variables in the terminal before starting Uvicorn (or load them with your preferred environment manager); the app does not load or expose `.env` files itself.

When configured, only the user's question and a limited summary of finding severity, title, explanation, and recommended action are sent to the provider. Uploaded raw log records are not sent. Provider errors are logged without request contents and trigger a visible rule-based fallback notice.

## Features

- Responsive overview with threat trends, network activity, suspicious sign-ins, alerts, and system health.
- AI Threat Analysis, Log Analyzer, Security Reports, and Settings views.
- JSON and CSV uploads (UTF-8; up to 5 MB and 10,000 records), with explainable severity classification and defensive recommendations.
- Searchable/filterable alerts, acknowledgment controls, and a synthetic sample-log scan.
- Chat assistant with defensive rule-based fallback.
- CSV and PDF report downloads.

Uploaded data is analyzed in memory and is not persisted. Use synthetic or authorized security logs only. Findings are triage guidance, not proof of compromise or a substitute for incident-response procedures.

## API

- `GET /api/health`
- `GET /api/dashboard`
- `POST /api/analyze` (`multipart/form-data`, field `file`)
- `POST /api/analyze/sample`
- `POST /api/chat`
- `GET /api/reports/export.csv`
- `GET /api/reports/export.pdf`
