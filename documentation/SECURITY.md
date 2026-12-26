# Security policy

## Scope

SentinelURL is a defensive reputation-analysis service. The backend validates a submitted URL and sends its string value to VirusTotal. It does not resolve the hostname, connect to the destination, render the page, execute scripts, or download content.

VirusTotal is an external service and may process submitted URLs according to its own terms and privacy policy. Do not submit confidential URLs unless your VirusTotal agreement permits it.

## Reporting a vulnerability

Please use GitHub's private vulnerability reporting feature rather than opening a public issue. Include affected versions, reproduction steps, impact, and any suggested mitigation. Do not include credentials, access tokens, or live malicious URLs in the report.

## Operational guidance

- Generate independent, high-entropy database and JWT secrets.
- Store Kubernetes secrets through a managed secret store in production.
- Terminate TLS at the ingress or load balancer.
- Restrict the configured CORS origins to deployed frontend origins.
- Rotate the VirusTotal key and JWT secret after suspected exposure.
- Keep images and dependencies patched and monitor provider quotas.
- Place a distributed rate limiter in front of multi-replica deployments. The built-in limiter is process-local.
- The API trusts `X-Forwarded-For` because the bundled NGINX overwrites it. Keep the API reachable only through that proxy, or set `FORWARDED_ALLOW_IPS` to your own proxy.

