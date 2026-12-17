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
