# Automated response — decision stage

The rule detector can queue temporary IP restrictions in the existing `blocked_ips` table.
This stage does not call a remote website and never marks an IP as blocked. Pending requests
have NULL `blocked_at` and `expires_at`. The database is the source of truth; the old
Blocked IPs browser-local page is not connected yet.

## Enable only in an authorized local test

- In the Tomcat launch environment, set `THREATPULSE_RESPONSE_WEBSITES=2` (substitute the
  authorized test website ID, or comma-separated IDs). Missing or empty means disabled.
- In Settings, enable automatic blocking and save the policy. This switch only queues requests
  for now. Keep the login threshold at 5 attempts within 60 seconds for the supplied test.
- Run `python3 SampleData/test_response_queue.py` and enter the test site's ingestion key privately.
- Wait for a scheduled rule cycle. Query the database:

```sql
SELECT block_id, website_id, ip_address, reason, duration_minutes, status, blocked_at, expires_at
FROM threatpulse.blocked_ips ORDER BY block_id DESC;
```

Expect a pending record; no network enforcement. Repeated detection must not duplicate it.
Turn automatic blocking off after the test. Disabling the policy stops new requests; it does
not erase records. No pending request is dispatched in this implementation.

## Eligibility

Only newly recorded high-risk brute-force or flooding rule findings, on an explicitly allowed
site, when the Settings switch is enabled. The trigger must be an authenticated ingested event
(not CSV) in the preceding 120 seconds, and the threshold must be supported by live events in
its matched window. Loopback, unspecified, multicast and link-local source addresses are excluded.
ML and payload findings are review-only. Migration 005 permits one unresolved request per site/IP; cancelled, confirmed expired and confirmed unblocked requests remain in history without reserving the slot. A new qualifying incident is still required for automatic reblocking. Request creation
failures are logged and normally do not roll back detection. This is not a validated security policy.

## Later enforcement integration (not yet implemented)

The partner's authorized site must implement authenticated server-to-server block, unblock and
status endpoints; no control API should accept browser or unauthenticated requests. Use a separate
per-site control secret from the ingestion key, server-configured endpoint (never arbitrary website
URL), HTTPS outside local testing, an idempotent block ID, bounded duration and verified acknowledgement.
The website checks its local active block records before serving requests and expires them itself.
Only a successful authenticated acknowledgement may transition pending to active and set the actual
start/expiry times. Handle cancellation, retries, expired requests and reconciliation before dispatching
anything. Do not test real blocking on an unauthorized external website. The local synthetic test
addresses are documentation addresses and don't prove real IP enforcement.
