import unittest
from app import app


def examples():
    base = {'website_id': 2, 'source_ip': '192.0.2.1',
            'timestamp': '2026-12-17T12:00:05+00:00'}
    normal = [dict(base, endpoint=path, status_code=200)
              for path in ['/home', '/courses', '/profile', '/search'] * 3]
    unusual = [dict(base, website_id=4, endpoint='/login',
                    status_code=401 if i < 45 else 429 if i < 105 else 200)
               for i in range(110)]
    return normal + unusual


class ServiceTests(unittest.TestCase):
    def setUp(self):
        self.client = app.test_client()

    def test_health(self):
        response = self.client.get('/health')
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json()['status'], 'ok')

    def test_analysis(self):
        response = self.client.post('/analyze', json={'logs': examples()})
        self.assertEqual(response.status_code, 200)
        data = response.get_json()
        self.assertEqual(data['windows_analyzed'], 2)
        self.assertEqual(data['anomalies'], 1)
        results = {row['website_id']: row for row in data['results']}
        self.assertFalse(results[2]['anomalous'])
        self.assertTrue(results[4]['anomalous'])

    def test_java_response(self):
        response = self.client.post('/analyze', json={'logs': examples()},
                                    headers={'Accept': 'text/tab-separated-values'})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.mimetype, 'text/tab-separated-values')
        rows = [line.split('\t') for line in response.get_data(as_text=True).splitlines()]
        self.assertEqual(len(rows), 2)
        self.assertTrue(all(len(row) == 9 for row in rows))
        self.assertEqual(sum(int(row[3]) for row in rows), 122)
        self.assertEqual({row[0]: row[7] for row in rows}, {'2': '0', '4': '1'})

    def test_large_complete_window(self):
        w = dict(website_id=2, source_ip='192.0.2.100', window_start='2026-12-17T12:00:00Z',
                 requests=6001, failed_logins=3001, unique_endpoints=2, error_rate=3001/6001)
        response = self.client.post('/analyze-windows', json={'windows': [w]})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json()['results'][0]['requests'], 6001)
        self.assertTrue(response.get_json()['results'][0]['anomalous'])
        self.assertEqual(self.client.post('/analyze-windows', json={'windows': [w, w]}).status_code, 400)
        self.assertEqual(self.client.post('/analyze-windows', json={'windows': [dict(w, failed_logins=6002)]}).status_code, 400)
        self.assertEqual(self.client.post('/analyze-windows', json={'windows': [w]*251}).status_code, 400)

    def test_invalid_input(self):
        for data in ({}, {'logs': None}, {'logs': [None]},
                     {'logs': [dict(examples()[0], timestamp='2026-12-17T12:00:00')]},
                     {'logs': [dict(examples()[0], status_code=999)]}):
            self.assertEqual(self.client.post('/analyze', json=data).status_code, 400)

    def test_empty_input(self):
        response = self.client.post('/analyze', json={'logs': []})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json()['results'], [])


if __name__ == '__main__':
    unittest.main()
