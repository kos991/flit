import importlib.util
import io
import json
import pathlib
import subprocess
import threading
import unittest
import urllib.error
import urllib.request
from unittest.mock import patch

spec = importlib.util.spec_from_file_location('trace', pathlib.Path(__file__).parents[1] / 'server' / 'honk_trace.py')
trace = importlib.util.module_from_spec(spec)
spec.loader.exec_module(trace)


def raw(hop=1, ip='203.0.113.1', rtt='12.34'):
    return f'{hop}|{ip}||{rtt}|AS64500|Country||||Owner||'


class ParsingTests(unittest.TestCase):
    def test_targets_reject_injection_and_malformed_addresses(self):
        for value in ['host;id', '-option', 'a..b', 'a.-b', '256.1.2.3', 'https://a', 'user@host', 'a/b', 'a\n', 'a' * 64 + '.com']:
            self.assertFalse(trace.valid_target(value), value)
        for value in ['203.0.113.1', 'node.example.com', 'localhost']:
            self.assertTrue(trace.valid_target(value), value)

    def test_raw_milliseconds_survive_json_response(self):
        hops, _ = trace.parse_raw(raw(rtt='12.345'))
        payload = json.loads(json.dumps(hops))
        self.assertEqual(payload[0]['rtt_ms'], 12.35)
        for value in ['nan', 'inf', '-1', 'not-a-number']:
            self.assertIsNone(trace.parse_raw(raw(rtt=value))[0][0]['rtt_ms'])

    def test_masked_invalid_and_timeout_addresses(self):
        for address in ['public-ip-abc', '::::', '999.1.2.3']:
            hop = trace.parse_raw(raw(ip=address))[0][0]
            self.assertIsNone(hop['ip'])
            self.assertTrue(hop['ip_masked'])
        self.assertIsNone(trace.parse_raw(raw(ip='*'))[0][0]['ip'])

    def result(self, output, target='203.0.113.9', code=0):
        process = subprocess.CompletedProcess([], code, output.encode(), b'')
        with patch.object(trace.subprocess, 'run', return_value=process) as run:
            result = trace.run_trace(target)
            self.assertEqual(run.call_args.kwargs['timeout'], 75)
            self.assertNotIn('shell', run.call_args.kwargs)
            return result

    def test_short_route_is_not_proof_of_destination(self):
        self.assertEqual(self.result(raw())['stop']['reason'], 'unknown')
        self.assertEqual(self.result(raw(), target='example.com')['stop']['reason'], 'unknown')

    def test_destination_even_at_hop_limit_and_duplicate_probes(self):
        self.assertEqual(self.result(raw(15, '203.0.113.9'))['stop']['reason'], 'destination_reached')
        self.assertEqual(self.result(raw(15))['stop']['reason'], 'max_hops')
        self.assertEqual(self.result('\n'.join([raw(1)] * 15))['stop']['reason'], 'unknown')
        self.assertEqual(self.result(raw(), code=1)['stop']['reason'], 'process_failed')

    def test_public_auth_endpoint_fails_closed(self):
        response = io.BytesIO(b'{}')
        with patch.object(trace.urllib.request, 'urlopen', return_value=response) as fetch:
            self.assertFalse(trace.verify_token('test-token'))
            self.assertEqual(fetch.call_count, 1)

    def test_auth_requires_unauthenticated_401_then_authenticated_200(self):
        denied = urllib.error.HTTPError(trace.HONK_API, 401, 'Unauthorized', {}, None)
        response = io.BytesIO(b'{}')
        response.status = 200
        with patch.object(trace.urllib.request, 'urlopen', side_effect=[denied, response]) as fetch:
            self.assertTrue(trace.verify_token('test-token'))
            self.assertEqual(fetch.call_count, 2)
        with patch.object(trace.urllib.request, 'urlopen', side_effect=[denied, denied]):
            self.assertFalse(trace.verify_token('test-token'))

    def test_node_lookup_never_guesses_name_or_returns_credentials(self):
        nodes = {'nodes': [{'id': 'x', 'name': 'guessed.example.com', 'link': 'vmess://secret'}]}
        empty_cfg = {'sources': []}

        def fake_open(req, timeout=8):
            url = req.full_url if hasattr(req, 'full_url') else str(req)
            if url.endswith('/api/v1/config'):
                return io.BytesIO(json.dumps(empty_cfg).encode())
            return io.BytesIO(json.dumps(nodes).encode())

        with patch.object(trace.urllib.request, 'urlopen', side_effect=fake_open):
            self.assertIsNone(trace.node_target('test-token', 'x'))
        nodes['nodes'][0]['address'] = 'real.example.com'
        with patch.object(trace.urllib.request, 'urlopen', side_effect=fake_open):
            self.assertEqual(trace.node_target('test-token', 'x'), 'real.example.com')

    def test_parse_subscription_clash_yaml_and_unicode(self):
        body = (
            'proxies:\n'
            '  - name: "\\U0001F1FA\\U0001F1F8 US ? VLESS"\n'
            '    type: vless\n'
            '    server: 198.51.100.10\n'
            '    port: 443\n'
            '  - {name: "HK Flow", type: trojan, server: hk.example.com, port: 443}\n'
            'proxy-groups:\n'
            '  - name: Auto\n'
            '    server: ignored.example.com\n'
        )
        hosts = trace._parse_subscription_body(body)
        self.assertEqual(hosts['\U0001f1fa\U0001f1f8 US ? VLESS'], '198.51.100.10')
        self.assertEqual(hosts['HK Flow'], 'hk.example.com')
        self.assertNotIn('Auto', hosts)

    def test_parse_subscription_singbox_json(self):
        body = json.dumps({
            'outbounds': [
                {'type': 'vless', 'tag': 'SG-1', 'server': 'sg1.example.com', 'server_port': 443},
                {'type': 'direct', 'tag': 'direct'},
            ]
        })
        hosts = trace._parse_subscription_body(body)
        self.assertEqual(hosts, {'SG-1': 'sg1.example.com'})

    def test_parse_subscription_base64_uris(self):
        import base64
        vmess = base64.b64encode(json.dumps({'ps': 'JP VMess', 'add': 'jp.example.com'}).encode()).decode()
        lines = '\n'.join([
            f'vmess://{vmess}',
            'vless://uuid@us2.example.com:443?security=reality#US%20Reality',
            'trojan://pass@tw.example.com:443#TW-Node',
        ])
        b64_body = base64.b64encode(lines.encode()).decode()
        hosts = trace._parse_subscription_body(b64_body)
        self.assertEqual(hosts['JP VMess'], 'jp.example.com')
        self.assertEqual(hosts['US Reality'], 'us2.example.com')
        self.assertEqual(hosts['TW-Node'], 'tw.example.com')

    def test_fetch_config_node_hosts_isolates_blocks_and_merges_subscriptions(self):
        cfg = {
            'sources': [
                {
                    'path': 'config.dae',
                    'content': (
                        "dns {\n"
                        "  upstream {\n"
                        "    dmit: 'udp://223.5.5.5:53'\n"
                        "  }\n"
                        "}\n"
                        "subscription {\n"
                        "  subA: {\n"
                        "    url: 'https://sub.example.com/a'\n"
                        "    ua: 'mihomo/1.19.9'\n"
                        "  }\n"
                        "  subB: 'https://sub.example.com/b'\n"
                        "}\n"
                    ),
                },
                {
                    'path': 'config.d/10-nodes.dae',
                    'content': (
                        "node {\n"
                        "  dmit: 'vless://id@inline.example.com:443#dmit'\n"
                        "  'trojan://pw@bare.example.com:443#BareNode'\n"
                        "}\n"
                    ),
                },
            ]
        }
        seen_ua = {}

        def fake_open(req, timeout=8):
            url = req.full_url if hasattr(req, 'full_url') else str(req)
            if url.endswith('/api/v1/config'):
                return io.BytesIO(json.dumps(cfg).encode())
            if url == 'https://sub.example.com/a':
                seen_ua['a'] = req.get_header('User-agent')
                return io.BytesIO(b'proxies:\n  - name: "dmit"\n    server: sub-shadow.example.com\n  - name: "SubA1"\n    server: 203.0.113.55\n')
            if url == 'https://sub.example.com/b':
                seen_ua['b'] = req.get_header('User-agent')
                return io.BytesIO(b'vless://id@subb.example.com:443#SubB1\n')
            raise AssertionError('unexpected url: ' + url)

        trace.SUB_CACHE.clear()
        with patch.object(trace.urllib.request, 'urlopen', side_effect=fake_open):
            hosts = trace.fetch_config_node_hosts('tok', force_refresh=True)
        self.assertEqual(hosts['dmit'], 'inline.example.com')
        self.assertEqual(hosts['BareNode'], 'bare.example.com')
        self.assertEqual(hosts['SubA1'], '203.0.113.55')
        self.assertEqual(hosts['SubB1'], 'subb.example.com')
        self.assertEqual(seen_ua['a'], 'mihomo/1.19.9')


class HTTPTests(unittest.TestCase):
    def setUp(self):
        self.server = trace.BoundedHTTPServer(('127.0.0.1', 0), trace.Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.url = 'http://127.0.0.1:' + str(self.server.server_port)

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join()

    def request(self, path='/trace?target=203.0.113.9', origin=trace.ALLOWED_ORIGIN, method='GET'):
        request = urllib.request.Request(self.url + path, headers={'Origin': origin}, method=method)
        try:
            return urllib.request.urlopen(request, timeout=3)
        except urllib.error.HTTPError as error:
            return error

    def test_unauthenticated_request_and_exact_cors(self):
        with self.request() as response:
            self.assertEqual(response.status, 401)
            self.assertEqual(response.headers['Access-Control-Allow-Origin'], trace.ALLOWED_ORIGIN)
        with self.request(origin='http://evil.example') as response:
            self.assertEqual(response.status, 403)
            self.assertIsNone(response.headers.get('Access-Control-Allow-Origin'))
        with self.request(method='OPTIONS') as response:
            self.assertEqual(response.status, 204)

    def test_http_worker_limit_returns_503(self):
        for _ in range(8):
            self.server.slots.acquire()
        try:
            with self.request() as response:
                self.assertEqual(response.status, 503)
        finally:
            for _ in range(8):
                self.server.slots.release()
        with self.request() as response:
            self.assertEqual(response.status, 401)

    def test_overload_and_timeout_release_slot(self):
        with patch.object(trace, 'verify_token', return_value=True):
            trace.TRACE_SLOTS.acquire()
            trace.TRACE_SLOTS.acquire()
            try:
                with self.request() as response:
                    self.assertEqual(response.status, 429)
            finally:
                trace.TRACE_SLOTS.release()
                trace.TRACE_SLOTS.release()
            with patch.object(trace, 'run_trace', side_effect=subprocess.TimeoutExpired('nexttrace', 75)):
                with self.request() as response:
                    self.assertEqual(response.status, 504)
            with patch.object(trace, 'run_trace', return_value={'hops': []}):
                with self.request() as response:
                    self.assertEqual(response.status, 200)

    def test_internal_errors_do_not_expose_details(self):
        with patch.object(trace, 'verify_token', return_value=True), patch.object(trace, 'run_trace', side_effect=RuntimeError('private-token')):
            with self.request() as response:
                self.assertEqual(response.status, 500)
                self.assertNotIn(b'private-token', response.read())


if __name__ == '__main__':
    unittest.main()
