import json
import threading
import unittest
from http.server import ThreadingHTTPServer
from urllib.request import urlopen, Request
from urllib.error import HTTPError
from server import Handler, store


class ApiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.base = f'http://127.0.0.1:{cls.server.server_port}'

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown(); cls.server.server_close()

    def test_summary_and_graph_api(self):
        summary = json.load(urlopen(self.base + '/api/summary'))
        graph = json.load(urlopen(self.base + '/api/graph'))
        self.assertEqual(summary['records'], 198)
        self.assertGreater(len(graph['nodes']), 0)
        self.assertEqual({node['type'] for node in graph['nodes']}, {'device', 'domain', 'ip'})
        self.assertTrue(graph['edges'])
        self.assertTrue(all(edge['weight'] >= 1 for edge in graph['edges']))

    def test_frontend_is_served(self):
        page = urlopen(self.base + '/').read().decode()
        script = urlopen(self.base + '/app.js').read().decode()
        self.assertIn('DNS Guard', page)
        self.assertIn('function graphPage()', script)

    def test_dsa_api_and_settings_recalculation(self):
        req = Request(self.base + '/api/dsa', data=json.dumps({'op':'hash','key':'google.com'}).encode(), headers={'Content-Type':'application/json'})
        self.assertTrue(json.load(urlopen(req))['found'])
        data = json.dumps({'frequency_per_minute':10}).encode()
        req = Request(self.base + '/api/settings', data=data, headers={'Content-Type':'application/json'})
        self.assertEqual(json.load(urlopen(req))['settings']['frequency_per_minute'], 10)
        store.settings['frequency_per_minute'] = 30; store.rebuild()

    def test_csv_upload_rebuilds_dataset(self):
        boundary = 'dns-guard-test-boundary'
        csv_data = 'device_id,timestamp,domain,ip_address,query_type\nWS-1,2026-11-30T10:00:00Z,upload.test,192.0.2.10,A\n'
        payload = (f'--{boundary}\r\nContent-Disposition: form-data; name="file"; filename="tiny.csv"\r\n'
                   f'Content-Type: text/csv\r\n\r\n{csv_data}\r\n--{boundary}--\r\n').encode()
        req = Request(self.base + '/api/upload', data=payload, headers={'Content-Type':f'multipart/form-data; boundary={boundary}'})
        self.assertEqual(json.load(urlopen(req))['records'], 1)
        self.assertEqual(json.load(urlopen(self.base + '/api/summary'))['domains'], 1)
        store.reset()


if __name__ == '__main__': unittest.main()

