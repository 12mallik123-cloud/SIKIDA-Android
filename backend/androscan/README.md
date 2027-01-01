# SIKIDA Androguard service (MVP)

This service provides **static APK metadata parsing** using Androguard. It is a first real analysis engine, not a complete malware detector.

## What it does

- Accepts one APK selected by the user.
- Enforces a 50 MiB upload limit and ZIP-entry / expanded-size / compression-ratio limits.
- Parses the Android manifest and DEX files with Androguard.
- Returns package metadata, version / SDK fields, manifest permissions, component counts, DEX counts, SHA-256, and review-only permission observations.
- Does not execute the APK, inspect runtime behavior, use YARA rules, query reputation services, or issue a clean/malicious verdict.
- Deletes the uploaded sample when the request ends.

## Run locally

Use Python 3.12 and Docker Compose. Generate a high-entropy token; do not commit it:

```bash
export SIKIDA_API_TOKEN="$(python -c 'import secrets; print(secrets.token_urlsafe(48))')"
docker compose up --build
```

The service binds only to `127.0.0.1:8000`. Health check:

```bash
curl http://127.0.0.1:8000/healthz
```

Analyze an APK:

```bash
curl --fail-with-body \
  -H "Authorization: Bearer $SIKIDA_API_TOKEN" \
  -F "file=@sample.apk;type=application/vnd.android.package-archive" \
  http://127.0.0.1:8000/v1/analyze/apk
```

For direct Python use, create a virtual environment and install `requirements.txt`, then run `uvicorn app:app --host 127.0.0.1 --port 8000`.

## Security boundary

- No sample is retained intentionally; temporary storage is deleted when the request finishes.
- The Docker configuration uses a non-root user, a read-only root filesystem, a no-exec temporary filesystem, dropped Linux capabilities, no-new-privileges, and CPU / memory / PID limits.
- The compose file deliberately binds to loopback only. Do not expose this development service to the public internet or connect the Android app to it over plain HTTP.
- A production deployment still needs TLS, an authenticated reverse proxy or API gateway, network egress policy, request-rate limits, monitoring, secret rotation, and a tested retention/deletion policy.
- Androguard parses attacker-controlled APK data. Keep it isolated, keep versions pinned, and treat parser errors as failed analysis rather than a clean result.
- The Android client currently calculates SHA-256 locally only. The upload/API connection remains disabled until a trusted HTTPS endpoint is provisioned and explicitly configured.

## Result semantics

The API returns `overall_assessment: metadata_only` and `verdict: not_assessed`. Sensitive permission declarations are labeled informational review signals only. “No known indicators” is never a guarantee that an APK is safe.
