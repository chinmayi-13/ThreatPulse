# Block requests (administrator API)

`GET api/blocks` lists database entries. `POST api/blocks` accepts form fields:
- `action=request`, `website_id`, `ip_address`, `reason`, `duration_minutes` (1–1440).
- `action=cancel`, `block_id`: cancels an unprocessed pending request only.

Uses existing admin session and same-origin protections. Manual requests require the website ID in `THREATPULSE_RESPONSE_WEBSITES` and a configured ingestion key. Manual requests do not require automatic blocking enabled. Migration 005 reserves one unresolved request per website/IP. Cancelled, expired and unblocked records remain in history and no longer reserve the slot. Reblocking after cancellation works now; expired/unblocked states require the website enforcement integration to confirm them. New automatic requests still require a new qualifying incident.

No actual enforcement occurs here. Pending and cancelled entries have no block/expiration timestamps. Cancellation is not unblocking. The later enforcement integration must atomically claim pending requests before sending them, authenticate each authorized website, and only mark active after confirmed enforcement. Never delete or silently mark an existing active entry as unblocked. Apply migration 005 once. Never mark an active block expired merely from a local guess; confirm the website-side lifecycle.
