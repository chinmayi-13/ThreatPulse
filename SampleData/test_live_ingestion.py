"""Local integration smoke test: one synthetic event, retry and invalid key."""
import datetime
import getpass
import urllib.error
import urllib.parse
import urllib.request
import uuid

URL = "http://127.0.0.1:8080/ThreatPulse/api/logs/ingest"


def send(fields, key):
    request = urllib.request.Request(URL, data=urllib.parse.urlencode(fields).encode(),
                                     headers={"X-Website-Key": key,
                                              "Content-Type": "application/x-www-form-urlencoded"})
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            return response.status, response.read().decode()
    except urllib.error.HTTPError as error:
        return error.code, error.read().decode()


def main():
    site = int(input("Registered website ID: "))
    key = getpass.getpass("Website API key: ").strip()
    fields = {"website_id": site, "event_id": str(uuid.uuid4()),
              "timestamp": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
              "source_ip": "192.0.2.150", "user": "integration-test",
              "endpoint": "/home", "status_code": 200, "user_agent": "ThreatPulse test sender"}
    wrong = ("0" if key.startswith("1") else "1") * 64
    for label, credential, expected in [("Invalid key", wrong, 401), ("New event", key, 201), ("Retry", key, 200)]:
        status, body = send(fields, credential)
        print(f"{label}: HTTP {status} — {body[:150]}")
        if status != expected:
            raise SystemExit(f"Expected HTTP {expected}; stop and check Tomcat.")
    print("3 checks passed. Event ID:", fields["event_id"])


if __name__ == "__main__":
    main()
