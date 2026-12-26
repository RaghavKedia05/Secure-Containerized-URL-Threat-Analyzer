# SentinelURL: check a suspicious link without opening it

[![CI](https://github.com/RaghavKedia05/Secure-Containerized-URL-Threat-Analyzer/actions/workflows/ci.yml/badge.svg)](https://github.com/RaghavKedia05/Secure-Containerized-URL-Threat-Analyzer/actions/workflows/ci.yml)

Paste a link and SentinelURL tells you whether it looks **Safe**, **Suspicious** or **Malicious**, and why. It never visits the link itself.

![A link rated Malicious, with the reason and each vendor's verdict](documentation/screenshots/analysis.png)

*Screenshots use sample data: made-up links and vendors.*

## The problem

The obvious way to find out whether a link is dangerous is to open it, which is exactly what an attacker wants. Security vendors already track dangerous links, but their verdicts often disagree, so you still have to work out what they add up to and keep a record of what was checked.

## How it works

1. **Check the link's text.** Accept only HTTP and HTTPS links, and tidy the address without changing where it points.
2. **Ask VirusTotal.** Send it the address as text and collect the verdicts from many security vendors.
3. **Apply simple, fixed rules** to turn those verdicts into one answer.
4. **Explain and save it.** Show the reason, a score and every vendor's verdict, then keep it in a searchable history.

```mermaid
flowchart LR
    User[Browser] --> Web[React + NGINX]
    Web --> API[FastAPI]
    API --> DB[(PostgreSQL)]
    API -->|link as text only| VT[VirusTotal]
    API -. never connects .-> Target[The suspicious site]
```

## The answer you get

| Verdict | Rule |
|---|---|
| **Malicious** | Two or more vendors say malicious |
| **Suspicious** | One vendor says malicious, or two or more say suspicious |
| **Safe** | Vendors responded, and fewer than that raised a concern |
| **Unknown** | No vendor returned a verdict |

The score out of 100 is the share of vendors that raised a concern, with a suspicious verdict counting half. **Safe is not a guarantee:** a brand-new phishing page may not have been reported yet.

![Searchable history of checked links](documentation/screenshots/history.png)

## How the app protects itself

- Passwords are hashed with Argon2, and logging out cancels existing login tokens.
- Login and registration attempts are limited per visitor to slow down password guessing.
- The API refuses to start without a strong signing secret.
- Users see only their own history. Only admins can see everyone's.
- Logins and link checks are recorded in an audit log.
- Every push runs the tests and scans both Python and JavaScript libraries for known vulnerabilities.

Links you check are sent to VirusTotal, so do not submit private ones such as password-reset links. See the [security policy](documentation/SECURITY.md).

## Built with

FastAPI, SQLAlchemy, PostgreSQL, React, Tailwind CSS, Docker, Kubernetes and GitHub Actions.

## Run it

You need Docker and a VirusTotal API key.

```bash
cp .env.example .env
# Set POSTGRES_PASSWORD, JWT_SECRET and VIRUSTOTAL_API_KEY in .env
docker compose up --build
```

Open `http://localhost:8080`.

<details>
<summary>Run it without Docker</summary>

Use Python 3.11+ and Node.js 22.

```bash
cp .env.example backend/.env
# In backend/.env, set JWT_SECRET and VIRUSTOTAL_API_KEY,
# and change DATABASE_URL to sqlite:///./app.db
cd backend
python -m venv .venv
source .venv/bin/activate       # Windows: .venv\Scripts\activate
pip install -r requirements-dev.txt
alembic upgrade head
uvicorn app.main:app --reload
```

In a second terminal:

```bash
cd frontend
npm ci
npm run dev
```

Open `http://localhost:5173`.

</details>

## Tests

The tests use a stand-in for VirusTotal, so they need no API key.

```bash
cd backend && pytest tests --cov=app
cd frontend && npm run lint && npm run build
```

## More detail

[API reference](documentation/API.md) · [Configuration and deployment](documentation/DEPLOYMENT.md) · [Database](documentation/DATABASE.md) · [Security policy](documentation/SECURITY.md)

## License

Released under the [MIT License](LICENSE).
