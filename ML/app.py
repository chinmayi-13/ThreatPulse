"""Local-only HTTP interface for the ThreatPulse anomaly model."""
from datetime import datetime, timezone
from math import isfinite
from ipaddress import ip_address

from flask import Flask, Response, jsonify, request
from anomaly_model import aggregate_logs, analyze, synthetic_baseline, train_model

app = Flask(__name__)
app.config['MAX_CONTENT_LENGTH'] = 2 * 1024 * 1024
MODEL = train_model(synthetic_baseline())


def validate_logs(logs):
    if not isinstance(logs, list) or len(logs) > 5000:
        raise ValueError('logs must be a list of at most 5000 records')
    clean = []
    for index, log in enumerate(logs):
        try:
            website = log['website_id']
            status = log['status_code']
            if type(website) is not int or website <= 0:
                raise ValueError()
            if type(status) is not int or not 100 <= status <= 599:
                raise ValueError()
            ip = str(ip_address(log['source_ip']))
            timestamp = datetime.fromisoformat(log['timestamp'].replace('Z', '+00:00'))
            if timestamp.tzinfo is None:
                raise ValueError()
            endpoint = log['endpoint']
            if not isinstance(endpoint, str) or not endpoint or len(endpoint) > 2048:
                raise ValueError()
            clean.append({'website_id': website, 'source_ip': ip,
                          'timestamp': timestamp.isoformat(),
                          'endpoint': endpoint.split('?', 1)[0], 'status_code': status})
        except (KeyError, TypeError, ValueError, AttributeError, OverflowError):
            raise ValueError(f'Invalid log at index {index}') from None
    return clean


@app.get('/health')
def health():
    return jsonify(status='ok', model='Isolation Forest', baseline='synthetic')


@app.post('/analyze')
def analyze_request():
    body = request.get_json(silent=True)
    if not isinstance(body, dict) or 'logs' not in body:
        return jsonify(error='Expected JSON object containing logs'), 400
    try:
        windows = aggregate_logs(validate_logs(body['logs']))
    except (ValueError, OverflowError) as error:
        return jsonify(error=str(error)), 400
    return respond(windows)


@app.post('/analyze-windows')
def analyze_windows():
    body = request.get_json(silent=True)
    try:
        raw = body['windows']
        if not isinstance(raw, list) or len(raw) > 250:
            raise ValueError()
        windows, seen = [], set()
        for w in raw:
            site, ip, minute = w['website_id'], w['source_ip'], w['window_start']
            if type(site) is not int or site <= 0 or not isinstance(ip, str) or '%' in ip:
                raise ValueError()
            ip_address(ip)  # validate, but preserve the database spelling of the IP
            dt = datetime.fromisoformat(minute.replace('Z', '+00:00'))
            if dt.tzinfo is None or dt.second or dt.microsecond:
                raise ValueError()
            minute = dt.astimezone(timezone.utc).isoformat()
            n, failed, unique, rate = (w[k] for k in ('requests', 'failed_logins', 'unique_endpoints', 'error_rate'))
            if (any(type(v) is not int for v in (n, failed, unique)) or not 1 <= n <= 2147483647
                    or not 0 <= failed <= n or not 1 <= unique <= n or type(rate) not in (int, float)
                    or not isfinite(rate) or not 0 <= rate <= 1):
                raise ValueError()
            key = (site, ip, minute)
            if key in seen:
                raise ValueError()
            seen.add(key)
            windows.append(dict(website_id=site, source_ip=ip, window_start=minute, requests=n,
                                failed_logins=failed, unique_endpoints=unique, error_rate=rate))
    except (KeyError, TypeError, ValueError, AttributeError, OverflowError):
        return jsonify(error='Invalid feature windows (maximum 250)'), 400
    return respond(windows)


def respond(windows):
    results = analyze(MODEL, windows)
    if request.headers.get('Accept') == 'text/tab-separated-values':
        # Fixed numeric fields and validated IP/time; no user-entered text fields.
        fields = ('website_id', 'source_ip', 'window_start', 'requests',
                  'failed_logins', 'unique_endpoints', 'error_rate',
                  'anomalous', 'anomaly_score')
        rows = ['\t'.join(str(int(row[key]) if key == 'anomalous' else row[key])
                          for key in fields) for row in results]
        return Response('\n'.join(rows), mimetype='text/tab-separated-values')
    return jsonify(baseline='synthetic', windows_analyzed=len(results),
                   anomalies=sum(item['anomalous'] for item in results), results=results)


@app.errorhandler(413)
def too_large(_error):
    return jsonify(error='Request too large'), 413


if __name__ == '__main__':
    # Only the local Java backend should call this development service.
    app.run(host='127.0.0.1', port=5001, debug=False)
