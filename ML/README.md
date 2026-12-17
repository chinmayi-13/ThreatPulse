# ThreatPulse — anomaly detection prototype

Run from the project root using a virtual environment outside the repository:

```sh
python3 -m venv ~/.threatpulse-ml
source ~/.threatpulse-ml/bin/activate
python -m pip install -r ML/requirements.txt
python ML/anomaly_model.py
python -m unittest discover -s ML -v
```

The model learns from 400 deterministic, synthetic normal feature windows and
scores separate demonstration examples. No requests are sent to any website.
The `aggregate_logs` function converts log dictionaries (`website_id`,
`source_ip`, `timestamp`, `endpoint`, `status_code`) into one-minute feature
windows per website and IP. Error rate is a fraction from 0 to 1.

A negative decision score indicates an anomaly, not a confirmed attack. It is
not a probability or a risk score. The contamination setting is a prototype
threshold assumption, not a measured attack rate. The model may miss attacks
or flag legitimate traffic. Fixed minute windows can split bursts across
boundaries. Production integration needs authorized normal traffic, timestamp
normalization, site-specific baseline calibration and independent evaluation.

This standalone stage does not modify Java, MySQL, the frontend or any
blocking behavior. Flask and Java integration will be a separate stage.

## Local Flask service

Install the updated requirements and run `python ML/app.py` from the root.
The development server listens only at `http://127.0.0.1:5001`.
`GET /health` checks readiness. `POST /analyze` accepts a JSON object with a
`logs` array (up to 5000 entries), with integer website ID and status, IP,
endpoint and timezone-aware ISO timestamp as defined above. Send only endpoint
paths, not query strings or credentials. The response includes all scored
windows, counts and an explicit synthetic baseline label. No database writes
or blocking occur. Run `python -m unittest discover -s ML -v` for all tests.
Do not expose the development server publicly. A deployed integration needs
service authentication and production server configuration. Java integration is implemented for local testing; production service authentication remains pending.

## Java integration (local prototype)

Restart Flask after applying the integration patch and redeploy Tomcat. Admin
Live Logs > Run detection runs the existing rules first, then the ML API.
The local Flask service uses JSON input and supports a fixed-column TSV
response when Java requests it. The JSON response remains the default.
The servlet analyzes all selected stored logs in completed UTC minute windows, using batches of complete feature windows. Import the sample `SampleData/threatpulse_ml_test_logs.csv` once for
controlled normal and anomalous windows. It uses reserved test IPs and sends
no traffic to websites. Choose the website used for the upload. The normal
example is 192.0.2.90 and the unusual example is 192.0.2.91 (25 requests, 80%
errors). Existing data can produce additional anomalies. Repeating detection
without importing more data should not create duplicate ML incidents for the
same website/IP/window. Earlier findings are retained, even if late logs
change the window. ML risk scores are heuristic review priorities, and no ML finding triggers blocking. The explanation contains window-level
features and score, not a claim of feature attribution or a single evidence
request. Matching evidence is reconstructed from stored logs; a real baseline, late-arrival revisions and service authentication remain later work. Rules remain
available when Flask is stopped. No schema changes are needed.

### Batched feature interface
Java now sends up to 250 complete UTC minute feature windows to `/analyze-windows` rather than raw logs. One minute may contain more than 5,000 requests; the raw `/analyze` endpoint retains its per-request cap for legacy callers. No raw endpoints or usernames are sent by the new Java path. Scheduled runs skip unchanged completed input; manual runs reanalyze. Historical anomaly records remain deduplicated by website, IP and minute.
