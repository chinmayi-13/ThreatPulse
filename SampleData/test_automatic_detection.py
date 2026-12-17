"""Submit five synthetic log records to the local ingestion API, not login requests."""
import datetime
import getpass
import secrets
import uuid
from test_live_ingestion import send


def main():
    site = int(input("Registered website ID: "))
    key = getpass.getpass("Website API key: ").strip()
    tag = uuid.uuid4().hex[:12]
    ip = "198.51.100." + str(secrets.randbelow(254) + 1)
    # One completed minute so both engines can analyze it immediately.
    minute = datetime.datetime.now(datetime.timezone.utc).replace(second=0, microsecond=0)
    minute -= datetime.timedelta(minutes=1)
    for n in range(5):
        fields = {"website_id": site, "event_id": str(uuid.uuid4()),
                  "timestamp": (minute + datetime.timedelta(seconds=n)).strftime("%Y-%m-%dT%H:%M:%SZ"),
                  "source_ip": ip, "user": "auto-test-" + tag,
                  "endpoint": "/login", "status_code": 401,
                  "user_agent": "ThreatPulse synthetic test sender"}
        status, body = send(fields, key)
        if status != 201:
            raise SystemExit(f"Event {n + 1}: HTTP {status} — {body[:150]}")
    print("Five synthetic log events stored. Do NOT click Run Detection.")
    print("Test source IP:", ip)
    print("Test account:", "auto-test-" + tag)
    print("Watch Tomcat for Automatic detection messages, then refresh Incident History.")


if __name__ == "__main__":
    main()
