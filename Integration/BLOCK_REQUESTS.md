# Block requests (administrator API)

`GET api/blocks` lists database entries. `POST api/blocks` accepts form fields:
- `action=request`, `website_id`, `ip_address`, `reason`, `duration_minutes` (1–1440).
- `action=cancel`, `block_id`: cancels an unprocessed pending request only.

Uses existing admin session and same-origin protections. Manual requests require the website ID in `THREATPULSE_RESPONSE_WEBSITES` and a configured ingestion key. Manual requests do not require automatic blocking enabled. Duplicate website/IP entries are rejected and retained, including cancelled entries, until a later lifecycle design supports repeat requests.

No actual enforcement occurs here. Pending and cancelled entries have no block/expiration timestamps. Cancellation is not unblocking. The later enforcement integration must atomically claim pending requests before sending them, authenticate each authorized website, and only mark active after confirmed enforcement. Never delete or silently mark an existing active entry as unblocked. No migration required for this stage.
