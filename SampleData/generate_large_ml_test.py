"""Write a synthetic CSV to /tmp for optional testing in a disposable local database.
No network requests are made. The data includes one 6001-request window and
250 normal windows. Do not import into an evaluation dataset.
"""
import csv
from datetime import datetime, timedelta
from pathlib import Path

path = Path('/tmp/threatpulse_large_ml_test.csv')
start = (datetime.now() - timedelta(days=1)).replace(second=0, microsecond=0)
with path.open('w', newline='') as f:
    writer = csv.writer(f, lineterminator='\n')
    writer.writerow(['timestamp', 'source_ip', 'user', 'endpoint', 'status_code', 'user_agent'])
    for i in range(6001):
        writer.writerow([start, '192.0.2.180', 'audit-demo', '/missing', 404, 'SyntheticLargeTest'])
    for i in range(250):
        for j in range(12):
            writer.writerow([start - timedelta(minutes=i+1), '192.0.2.181', 'audit-demo',
                             ['/home', '/courses', '/profile', '/search'][j % 4], 200, 'SyntheticLargeTest'])
print(f'{path}: 9001 synthetic logs, 251 windows; {path.stat().st_size} bytes')
