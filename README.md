# Secure Containerized URL Threat Analyzer

Secure Containerized URL Threat Analyzer—branded **SentinelURL** in the interface—is a defensive web application for investigating URL reputation. Authenticated analysts submit an HTTP or HTTPS URL, the API normalizes it, and VirusTotal supplies the reputation data shown in an explainable security dashboard.

> **The application never visits, resolves, renders, executes, or downloads content from a submitted URL.** It only validates the URL string and submits that string to the configured VirusTotal API. VirusTotal is an external service with its own processing and privacy terms.

## What it provides

- Analyst registration, login, server-side token revocation on logout, and JWT-protected routes
- Argon2 password hashing and analyst/admin role enforcement
- Strict HTTP(S) URL validation, normalization, and fragment removal
- VirusTotal submission and bounded polling with safe timeout handling
- Malicious, suspicious, harmless, and undetected verdict totals
- Deterministic Safe, Suspicious, or Malicious classification with a written rationale
- Searchable personal history and admin-only system-wide history
- Per-user duplicate suppression during a configurable cache window
- Vendor-level verdicts, threat score, timestamps, and URL metadata
- Restricted CORS, request rate limiting, generic internal errors, and audit records
- Responsive React dashboard for desktop and mobile
- PostgreSQL migrations, Docker Compose, Kubernetes manifests, and CI checks

## Security boundaries

This project is a reputation viewer, not a sandbox, browser, crawler, or guarantee that a URL is safe. A Safe result only means the provider verdicts did not cross the documented escalation thresholds at analysis time. Reputation changes, vendors can disagree, and newly created threats may not yet be detected.

Submitted URLs leave the deployment boundary when they are sent to VirusTotal. Do not submit private reset links, signed storage URLs, intranet addresses, or other confidential URL strings unless your organization's VirusTotal agreement permits it. See [the security policy](documentation/SECURITY.md) for deployment guidance.

## Technology

| Layer | Components |
|---|---|
| API | Python 3.11+, FastAPI, Pydantic, SQLAlchemy, Alembic |
| Identity | JWT access tokens, Argon2 password hashing, role-based authorization |
| Data | PostgreSQL 16; SQLite is supported for local tests |
| Intelligence | VirusTotal API v3 through `httpx` |
| Web | React 18, JavaScript, Tailwind CSS, Axios, Vite |
| Runtime | Docker, Docker Compose, NGINX, Kubernetes |
| Quality | Pytest, ESLint, npm audit, GitHub Actions |

## Architecture

```mermaid
flowchart LR
    User[Analyst browser] -->|HTTPS| Web[React + NGINX]
    Web -->|JWT API request| API[FastAPI service]
    API -->|users, analyses, audit events| DB[(PostgreSQL)]
    API -->|URL string only| VT[VirusTotal API v3]
    VT -->|vendor verdicts and stats| API
    API -. never connects .-> Target[Submitted URL host]
```

The dotted edge is deliberately labeled: there is no request path from this application to the submitted host.

## Repository layout

```text
backend/        FastAPI application, migrations, scripts, and tests
frontend/       React application and production frontend build
docker/         Backend/frontend images and NGINX configuration
kubernetes/     Deployments, services, migration job, config, and secret template
documentation/  API and security documentation
.github/        Continuous integration workflow
```

## Database schema

```mermaid
erDiagram
    USERS ||--o{ ANALYSES : requests
    USERS ||--o{ AUDIT_EVENTS : generates
    USERS {
        int id PK
        string email UK
        string password_hash
        enum role
        boolean is_active
        datetime created_at
    }
    ANALYSES {
        int id PK
        int user_id FK
        text original_url
        text normalized_url
        string url_host
        string classification
        int threat_score
        int malicious
        int suspicious
        int harmless
        int undetected
        json vendor_results
        datetime created_at
    }
    AUDIT_EVENTS {
        int id PK
        int user_id FK
        string action
        string resource_type
        string resource_id
        json details
        datetime created_at
    }
```

Database migrations are authoritative; application startup does not create or mutate tables automatically.

## API

All application routes use `/api/v1`. FastAPI's interactive OpenAPI page is available at `/api/docs`.

| Method | Endpoint | Access |
|---|---|---|
| `POST` | `/api/v1/auth/register` | Public |
| `POST` | `/api/v1/auth/login` | Public |
| `POST` | `/api/v1/auth/logout` | Authenticated |
| `GET` | `/api/v1/auth/me` | Authenticated |
| `POST` | `/api/v1/analyses` | Authenticated |
| `GET` | `/api/v1/analyses` | Authenticated; own records |
| `GET` | `/api/v1/analyses/{id}` | Record owner |
| `GET` | `/api/v1/admin/analyses` | Admin |
| `GET` | `/health` | Public |

Request and response details, including the classification policy, are in [API.md](documentation/API.md).

## Configuration

Copy the example and replace every secret before running a shared deployment:

```bash
cp .env.example .env
```

The important settings are:

| Variable | Purpose |
|---|---|
| `DATABASE_URL` | SQLAlchemy PostgreSQL connection string |
| `JWT_SECRET` | High-entropy JWT signing secret, at least 32 random characters recommended |
| `VIRUSTOTAL_API_KEY` | VirusTotal API v3 key |
| `CORS_ORIGINS` | Comma-separated, explicit frontend origins |
| `ANALYSIS_CACHE_MINUTES` | Duplicate-analysis cache window |
| `RATE_LIMIT_PER_MINUTE` | Per-process analysis request limit |
| `ACCESS_TOKEN_EXPIRE_MINUTES` | JWT lifetime |

Obtain an API key from your VirusTotal account and place it only in `.env`, your deployment secret manager, or the Kubernetes Secret. Never commit the key. Tests replace the provider client and do not need a real key.

## Local development

Python 3.11 or newer and Node.js 22 are recommended. From the repository root:

```bash
python -m venv .venv
source .venv/bin/activate       # Windows: .venv\Scripts\activate
pip install -r backend/requirements-dev.txt
cp .env.example backend/.env
cd backend
alembic upgrade head
uvicorn app.main:app --reload
```

In a second terminal:

```bash
cd frontend
npm ci
npm run dev
```

Open `http://localhost:5173`. Vite proxies `/api` requests to the backend on port 8000.

To create the first administrator after migrations:

```bash
cd backend
python scripts/create_admin.py admin@example.com
```

The command prompts for a password without echoing it. If the user already exists, it promotes that account.

## Docker Compose

Docker Compose is the simplest complete setup:

```bash
cp .env.example .env
# Set POSTGRES_PASSWORD, JWT_SECRET, and VIRUSTOTAL_API_KEY in .env
docker compose up --build
```

Open `http://localhost:8080`. The migration service must finish successfully before the API starts. PostgreSQL is reachable only on the internal Compose network and persists in the `postgres_data` volume.

Create an administrator inside the running API container:

```bash
docker compose exec backend python scripts/create_admin.py admin@example.com
```

Stop the stack with `docker compose down`. Add `--volumes` only when you intentionally want to delete the local database.

## Kubernetes

The manifests expect backend and frontend images in GitHub Container Registry. Change the image names in `kubernetes/backend.yaml`, `kubernetes/frontend.yaml`, and `kubernetes/migration-job.yaml` if using another registry.

1. Copy `kubernetes/secret.template.yaml` to a protected working file and replace every value. For a production cluster, use External Secrets, Sealed Secrets, or the platform's managed secret store instead of committing a Secret manifest.
2. Apply the database, configuration, and application resources.
3. Run the migration job once per release before rolling out a schema-dependent API version.

```bash
kubectl apply -f kubernetes/configmap.yaml
kubectl apply -f /secure/path/url-analyzer-secret.yaml
kubectl apply -f kubernetes/postgres.yaml
kubectl apply -f kubernetes/migration-job.yaml
kubectl wait --for=condition=complete job/url-analyzer-migrate --timeout=120s
kubectl apply -f kubernetes/backend.yaml
kubectl apply -f kubernetes/frontend.yaml
```

The frontend Service uses `LoadBalancer`. Add an ingress and TLS configuration appropriate to your cluster. The bundled PostgreSQL manifest is suitable for demonstrations and small controlled environments; use a managed PostgreSQL service with backups and high availability for production.

## Testing and quality checks

Backend tests mock VirusTotal and therefore make no live threat-intelligence requests:

```bash
cd backend
pytest tests --cov=app --cov-report=term-missing
```

Frontend checks:

```bash
cd frontend
npm run lint
npm run build
npm audit
```

The GitHub Actions workflow runs backend tests with coverage enforcement, checks the initial migration against SQLite, lints and builds the frontend, and audits npm dependencies.

## Screenshots

Screenshots are intentionally not fabricated or committed before deployment-specific branding and browser verification. Capture the login, analysis result, vendor table, and mobile history views from a running instance and store them under `documentation/screenshots/` when preparing a release.

## License

Released under the [MIT License](LICENSE).
