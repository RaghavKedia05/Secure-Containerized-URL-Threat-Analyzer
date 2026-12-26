# Configuration and deployment

## Configuration

Copy the example and replace every secret before running a shared deployment:

```bash
cp .env.example .env
```

The important settings are:

| Variable | Purpose |
|---|---|
| `DATABASE_URL` | SQLAlchemy PostgreSQL connection string |
| `JWT_SECRET` | Random JWT signing secret. The API refuses to start if it is missing, shorter than 32 characters or still the example value |
| `VIRUSTOTAL_API_KEY` | VirusTotal API v3 key |
| `CORS_ORIGINS` | Comma-separated, explicit frontend origins |
| `ANALYSIS_CACHE_MINUTES` | Duplicate-analysis cache window |
| `RATE_LIMIT_PER_MINUTE` | Per-process analysis request limit |
| `AUTH_RATE_LIMIT_PER_MINUTE` | Login and registration attempts allowed per visitor |
| `ACCESS_TOKEN_EXPIRE_MINUTES` | JWT lifetime |

Obtain an API key from your VirusTotal account and place it only in `.env`, your deployment secret manager, or the Kubernetes Secret. Never commit the key. Tests replace the provider client and do not need a real key.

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
