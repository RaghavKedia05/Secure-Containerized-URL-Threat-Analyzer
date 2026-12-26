# API reference

Interactive OpenAPI documentation is served at `/api/docs`. All application endpoints use the `/api/v1` prefix. Protected routes accept `Authorization: Bearer <token>`.

| Method | Path | Access | Purpose |
|---|---|---|---|
| `POST` | `/auth/register` | Public | Register an analyst and return an access token |
| `POST` | `/auth/login` | Public | Authenticate and return an access token |
| `POST` | `/auth/logout` | Authenticated | Revoke issued access tokens and record logout |
| `GET` | `/auth/me` | Authenticated | Return the current identity and role |
| `POST` | `/analyses` | Authenticated | Validate a URL and request VirusTotal analysis |
| `GET` | `/analyses` | Authenticated | Search and filter the current user's history |
| `GET` | `/analyses/{id}` | Owner | Retrieve one analysis |
| `GET` | `/admin/analyses` | Admin | Search all users' analysis history |
| `GET` | `/admin/status` | Admin | Verify administrative access |
| `GET` | `/health` | Public | Container health check |

## Classification policy

- **Malicious:** at least two malicious vendor verdicts.
- **Suspicious:** one malicious verdict or at least two suspicious verdicts.
- **Safe:** no malicious verdicts and fewer than two suspicious verdicts.
- **Unknown:** no vendor returned a verdict.

The score is the rounded percentage of weighted detections across malicious, suspicious, harmless, and undetected verdicts. A malicious verdict has weight `1`; a suspicious verdict has weight `0.5`. “Safe” means the result is below this application's escalation thresholds, not that the URL is guaranteed harmless.
