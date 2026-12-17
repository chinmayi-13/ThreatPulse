"""Standalone ThreatPulse anomaly detector (synthetic baseline, no network)."""
from collections import defaultdict
from datetime import datetime, timezone
from random import Random

from sklearn.ensemble import IsolationForest

FEATURES = ("requests", "failed_logins", "unique_endpoints", "error_rate")


def aggregate_logs(logs):
    """Group logs by website, source IP and fixed one-minute UTC window.

    For this prototype, naive timestamps are assumed to be UTC. The Java
    integration must supply timestamps with explicit timezone information.
    """
    groups = defaultdict(list)
    for log in logs:
        timestamp = datetime.fromisoformat(log["timestamp"])
        if timestamp.tzinfo is None:
            timestamp = timestamp.replace(tzinfo=timezone.utc)
        minute = timestamp.astimezone(timezone.utc).replace(second=0, microsecond=0)
        key = (log["website_id"], log["source_ip"], minute.isoformat())
        groups[key].append(log)

    windows = []
    for (website, ip, minute), rows in groups.items():
        paths = [row["endpoint"].split("?", 1)[0].rstrip("/") for row in rows]
        statuses = [int(row["status_code"]) for row in rows]
        windows.append({
            "website_id": website,
            "source_ip": ip,
            "window_start": minute,
            "requests": len(rows),
            "failed_logins": sum(path.endswith("/login") and status == 401
                                 for path, status in zip(paths, statuses)),
            "unique_endpoints": len(set(paths)),
            "error_rate": sum(status >= 400 for status in statuses) / len(rows),
        })
    return windows


def feature_vector(window):
    return [window[name] for name in FEATURES]


def train_model(normal_windows):
    """Fit only on a separate baseline, never on the traffic being scored."""
    if len(normal_windows) < 20:
        raise ValueError("At least 20 baseline windows are required for this demo.")
    model = IsolationForest(n_estimators=100, contamination=0.05, random_state=42)
    model.fit([feature_vector(window) for window in normal_windows])
    return model


def analyze(model, windows):
    if not windows:
        return []
    vectors = [feature_vector(window) for window in windows]
    predictions = model.predict(vectors)
    scores = model.decision_function(vectors)
    return [dict(window, anomalous=bool(label == -1),
                 anomaly_score=float(score))
            for window, label, score in zip(windows, predictions, scores)]


def synthetic_baseline():
    """Illustrative normal feature windows; not production training data."""
    rng = Random(42)
    windows = []
    for _ in range(400):
        requests = rng.randint(4, 30)
        failed = rng.choices([0, 1, 2], weights=[80, 17, 3])[0]
        errors = min(requests, failed + rng.choices([0, 1], weights=[90, 10])[0])
        windows.append({"requests": requests, "failed_logins": failed,
                        "unique_endpoints": rng.randint(1, min(6, requests)),
                        "error_rate": errors / requests})
    return windows


def demo():
    """Score independent, fabricated feature windows without sending requests."""
    model = train_model(synthetic_baseline())
    examples = [
        {"name": "Normal browsing", "requests": 12, "failed_logins": 0,
         "unique_endpoints": 4, "error_rate": 0.0},
        {"name": "Unusual activity", "requests": 110, "failed_logins": 45,
         "unique_endpoints": 1, "error_rate": 0.95},
    ]
    print("Isolation Forest — synthetic demonstration")
    for result in analyze(model, examples):
        label = "ANOMALY" if result["anomalous"] else "NORMAL"
        print(f'{result["name"]}: {label} (score {result["anomaly_score"]:.4f})')


if __name__ == "__main__":
    demo()
