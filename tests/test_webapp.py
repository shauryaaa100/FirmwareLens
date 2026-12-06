import json
import sys
import threading
import unittest
from http.server import ThreadingHTTPServer
from pathlib import Path
from urllib.request import Request, urlopen

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from webapp import Handler


class WebAppTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        cls.worker = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.worker.start()
        cls.root = f'http://127.0.0.1:{cls.server.server_port}'

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.worker.join(timeout=2)

    def test_simple_page_and_health(self):
        with urlopen(self.root + '/') as result:
            page = result.read().decode('utf-8')
            self.assertIn('FirmwareLens', page)
            self.assertIn('Analyze firmware', page)
            self.assertIn('Technical details', page)
            self.assertNotIn('radial-gradient', page)
        with urlopen(self.root + '/health') as result:
            self.assertTrue(json.loads(result.read())['ok'])

    def test_upload_and_export_data(self):
        boundary = 'test-boundary'
        blob = bytes(range(256)) * 16
        body = (f'--{boundary}\r\nContent-Disposition: form-data; name="firmware"; filename="sample.bin"\r\n'
                'Content-Type: application/octet-stream\r\n\r\n').encode() + blob + f'\r\n--{boundary}--\r\n'.encode()
        req = Request(self.root + '/api/analyze', data=body, headers={
            'Content-Type': f'multipart/form-data; boundary={boundary}'
        })
        with urlopen(req, timeout=30) as res:
            data = json.loads(res.read())
        self.assertEqual(data['report']['image']['size_bytes'], len(blob))
        self.assertEqual(data['report']['image']['filename'], 'sample.bin')
        self.assertIn('Explicit limitations', data['markdown'])
        self.assertTrue(data['zip_base64'])


if __name__ == '__main__':
    unittest.main()
