# ThreatPulse
AI-powered cybersecurity monitoring and incident response — undergraduate proof of concept.

## Architecture
Browser (HTML/CSS/JS + local Chart.js) → Java Servlets on Tomcat → MySQL.
Authorized websites send HTTP event records to the Java ingestion API. The rule engine detects known patterns; Java aggregates complete UTC minute windows and sends batches of up to 250 feature windows to the local Flask/scikit-learn service. Isolation Forest uses a synthetic normal baseline. Heuristic risk scores prioritize review, not attack probabilities. Administrators manage incidents and request temporary IP blocks; pending requests are not enforced blocks.

## Setup (macOS local demo)
Requirements: Java 21, Tomcat 10.1, MySQL 8+, Python 3.9+, Git. The connector jar and Chart.js are included. Never run the test senders against third-party systems.

1. Fresh database only: execute `Database/DbThreatpulse.sql` in Workbench, then `001` through `005` in `Database/migrations/` in order. For an existing database, back up first and run only unapplied migrations once. `002` backfills historical scores; `005` preserves block history. Do not rerun the base schema.
2. In the project directory, set up Python:
   ```sh
   python3 -m venv ~/.threatpulse-ml
   source ~/.threatpulse-ml/bin/activate
   python -m pip install -r ML/requirements.txt
   python ML/app.py
   ```
   Leave Flask running on 127.0.0.1:5001.
3. In another terminal, compile and deploy (stop old Tomcat first):
   ```sh
   APP="$HOME/tomcat/webapps/ThreatPulse"
   mkdir -p "$APP/WEB-INF/classes" "$APP/WEB-INF/lib"
   cp -R Frontend/. "$APP/"
   cp Backend/lib/*.jar "$APP/WEB-INF/lib/"
   javac -cp "$HOME/tomcat/lib/*:Backend/lib/*" -d "$APP/WEB-INF/classes" Backend/src/*.java
   read -s "DB_PASSWORD?Enter MySQL password: "
   export DB_PASSWORD
   ```
   The password prompt uses macOS zsh. Set `DB_USER` to a dedicated application account where configured; default is root for local testing only. For a fresh database, create the administrator with `java -cp "$APP/WEB-INF/classes:Backend/lib/*" CreateAdmin`. Start with `sh ~/tomcat/bin/catalina.sh run`.
4. Open http://localhost:8080/ThreatPulse/login.html. Client accounts can be registered and assigned websites by the administrator. Assign only verified owners; ownership represents access to the website's historical security records when client reports are integrated.

## Tests
With the Python environment activated, run `sh Backend/tests/run_all.sh`. Integration test senders in `SampleData/` require local Tomcat and an authorized website ID/key. See `Integration/LOG_API.md` and `Integration/RESPONSE_POLICY.md`. Keep secrets out of Git. `THREATPULSE_RESPONSE_WEBSITES` is an explicit list of authorized IDs; automatic blocking is disabled by default. Keep it off unless testing authorized integration.

## Current limitations
- Scheduled detection skips unchanged input using log counts/max IDs and rule settings. Changed inputs still trigger full scans. Assumes logs are append-only through application APIs; after manual DB edits use Run Detection or restart. Not a production streaming system.
- ML processes complete per-website/IP/minute feature windows in batches. Invalid historical rows are counted and skipped. The old raw-log endpoint retains its 5,000-record per-request guard. Synthetic baseline, no validated real-world accuracy. Previously recorded incidents remain unchanged.
- Risk policy v2 adds Critical review priority for dense rule-matched bursts. It does not change existing scores or allow ML-only automatic blocking.
- Block history supports new requests after terminal states. Actual website enforcement, acknowledgments and confirmed unblocking/expiry remain integration tasks.
- Client portal, payment flow, reports, notifications, password recovery, real demo website integration and evaluation remain pending. Existing mock helpers required by unfinished reports are retained. No public production deployment is claimed.

For optional large-volume integration testing in a disposable local database, `python SampleData/generate_large_ml_test.py` writes `/tmp/threatpulse_large_ml_test.csv` (9,001 synthetic logs, 251 complete windows). Import it once into a dedicated test website with automatic blocking off. Manual detection should process multiple ML batches and flag the dense test burst; do not mix this data into final evaluation traffic.
