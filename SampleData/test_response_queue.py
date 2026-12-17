"""Create synthetic live log events on the local ThreatPulse API, not attack traffic."""
import datetime
import getpass
import secrets
import uuid
from test_live_ingestion import send


def main():
    site = int(input("Registered test website ID: "))
    key = getpass.getpass("Website API key: ").strip()
    ip = "2001:db8:" + ":".join(secrets.token_hex(2) for _ in range(6))
    tag = "response-test-" + uuid.uuid4().hex[:10]
    # All records have the same fresh timestamp and independent event IDs.
    time = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    for n in range(5):
        data = {"website_id": site, "event_id": str(uuid.uuid4()), "timestamp": time,
                "source_ip": ip, "user": tag, "endpoint": "/login", "status_code": 401,
                "user_agent": "ThreatPulse synthetic response test"}
        status, body = send(data, key)
        if status != 201:
            raise SystemExit(f"Event {n + 1}: HTTP {status} — {body[:150]}")
    print("5 synthetic log events stored. Wait for automatic detection.")
    print("Test source IP:", ip)
    print("Expected: one pending response request if the policy is enabled for this site.")
    print("No actual access is blocked by this test.")


if __name__ == "__main__":
    main()
