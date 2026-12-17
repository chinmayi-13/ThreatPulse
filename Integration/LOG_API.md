# ThreatPulse website log ingestion (v1)

Both authorized demo websites use the same contract. No browser session is required.

- POST `/ThreatPulse/api/logs/ingest`, `Content-Type: application/x-www-form-urlencoded`, Content-Length 1–8192 bytes.
- Header `X-Website-Key`: 64 lowercase hex characters, provisioned separately for each website by the ThreatPulse administrator. Store in a server environment variable, never in browser JavaScript or Git.
- Use HTTPS outside localhost. Local HTTP is only for the controlled demo. No third-party monitoring without authorization.

| Form field | Required | Format |
| --- | --- | --- |
| website_id | Yes | Registered integer ID |
| event_id | Yes | UUID generated once per HTTP event, reused on retry |
| timestamp | Yes | UTC ISO 8601 ending Z, e.g. 2026-12-17T12:00:00Z |
| source_ip | Yes | Numeric IPv4 or IPv6, from trusted server-side request metadata |
| endpoint | Yes | Path only, maximum 255 characters; no query string or fragment |
| status_code | Yes | Integer 100–599 |
| user | No | Pseudonymous account label, max 100 |
| user_agent | No | Max 500 |
| request_data | No | Redacted, non-sensitive selected parameters only, max 1000 |

Never send credentials, cookies, tokens, session IDs, payment details, private account information or raw bodies. Only allowlist non-sensitive fields at source; omit `request_data` if uncertain. Path identifiers may also require redaction. Strip control characters. Do not blindly trust X-Forwarded-For.

Responses: 201 stored, 200 previously stored (same website/event UUID), 400 malformed, 401 invalid website/key, 413 body size, 415 media type, 500 temporary server error. Sender keeps a persistent outbox and marks sent only on 200/201. Retry network failures or 5xx with backoff and original UUID; investigate 4xx rather than retry forever. Keep retries separate from the website's request handling. A duplicate UUID never overwrites original data.

Key provisioning: `CreateWebsiteKey <website_id>` using the existing local DB_PASSWORD environment variable. Re-running rotates the key. Only the SHA-256 hash is stored. Each site's key is independent of account login. Do not share raw keys in chat or screenshots.

The API stores logs immediately. Automatic detection runs on Tomcat with a 30-second delay between cycles; the manual Run Detection button still works. Automated response is a later step. Flask ML uses a synthetic baseline and a bounded historical dataset; this is not production-ready monitoring. The local test sender creates one synthetic event, not real visitor traffic. The actual Flask websites must implement server-side logging and outbox forwarding separately.

Automatic detection is enabled by default. To disable it for a local demonstration, set `THREATPULSE_AUTO_DETECTION=false` in the Tomcat environment before startup. The scheduler reuses the existing detectors and database lock; it scans historical logs each cycle and is intended only for a small demonstration. The ML detector still has a 5000-log limit and processes completed minute windows. If Flask is offline or the limit is exceeded, rules continue and ML reports its failure. No automatic blocking is performed.
