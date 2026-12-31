import contextlib
import base64
import io
import json
import os
import tempfile
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit
from urllib.parse import urlencode
from urllib.request import Request, urlopen

from cryptography.fernet import Fernet

from siem.cli import main
from siem.http import Client, protected_routes
from siem.model import Error, parse_target
from siem.store import Store


SECRET = "fixture-credential-value"
ROTATED = "fixture-credential-refresh"
API_KEY = base64.b64encode(b"fixture-id:fixture-api-secret").decode("ascii")
VIEWS = "/gateway/s/triage/api/data_views"
SEARCH = "/gateway/s/triage/api/console/proxy"
BUILDER = "/gateway/s/triage/api/agent_builder/tools/_execute"
FLEET = "/gateway/s/triage/api/fleet/data_streams"
SIGNALS = "/gateway/s/triage/api/detection_engine/signals/search"
RULES = "/gateway/s/triage/api/detection_engine/rules"
RULE_UUID = "70bd0476-571a-4f1d-b458-9fd58569e15b"
RULE_STABLE_ID = "fixture&team=triage"


class LoginDashboardTests(unittest.TestCase):
    def test_dashboard_escapes_target_and_has_mobile_viewport(self):
        from siem.login_page import dashboard

        target = type("Target", (), {"id": "<script>alert(1)</script>",
                                      "origin": "https://example.org/?a=<b>"})()
        page = dashboard(target, "choose", "fixture-nonce")
        self.assertIn("name='viewport'", page)
        self.assertIn("@media(max-width:680px)", page)
        self.assertNotIn("<script>", page)
        self.assertIn("&lt;script&gt;", page)
        self.assertIn("&lt;b&gt;", page)

    def test_local_form_accepts_key_without_echoing_it(self):
        from siem.login_ui import select

        responses = []
        def open_window(url, channel, state, deadline):
            self.assertEqual(channel, "msedge")
            with urlopen(url, timeout=3) as response:
                page = response.read().decode()
                self.assertNotIn(API_KEY, page)
                self.assertIn("Tài khoản Kibana", page)
                self.assertIn("API key", page)
            parts = urlsplit(url)
            body = urlencode({"nonce": parts.path[1:], "method": "api-key", "key": API_KEY}).encode()
            request = Request(url, data=body, method="POST", headers={
                "Origin": f"{parts.scheme}://{parts.netloc}",
                "Content-Type": "application/x-www-form-urlencoded",
            })
            with urlopen(request, timeout=3) as response:
                reply = response.read().decode()
                self.assertNotIn(API_KEY, reply)
                responses.append(response.status)
            self.assertEqual(state["choice"], "api-key")

        with patch("siem.login_ui.open_browser", side_effect=open_window):
            method, key = select(parse_target("https://siem.example.org/s/soc/", "fixture"), "choose", 5)
        self.assertEqual((method, key, responses), ("api-key", API_KEY, [200]))

    def test_api_key_only_form_rejects_browser_choice(self):
        from siem.login_ui import select

        def open_window(url, channel, state, deadline):
            with urlopen(url, timeout=3) as response:
                page = response.read().decode()
            self.assertNotIn("Tài khoản Kibana", page)
            parts = urlsplit(url)
            body = urlencode({"nonce": parts.path[1:], "method": "browser"}).encode()
            request = Request(url, data=body, method="POST", headers={
                "Origin": f"{parts.scheme}://{parts.netloc}",
                "Content-Type": "application/x-www-form-urlencoded",
            })
            with self.assertRaises(Exception) as caught:
                urlopen(request, timeout=3)
            self.assertIn("HTTP Error 400", str(caught.exception))
            self.assertIsNone(state["choice"])

        with patch("siem.login_ui.open_browser", side_effect=open_window):
            with self.assertRaises(Error) as caught:
                select(parse_target("https://siem.example.org/s/soc/", "fixture"), "api-key", 1)
        self.assertEqual(caught.exception.code, "login_timeout")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def reply(self, status, payload, headers=None):
        raw = payload if isinstance(payload, bytes) else json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        for name, value in (headers or {}).items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        split = urlsplit(self.path)
        path = split.path
        if path == "/gateway/api/status":
            unavailable = self.server.mode == "health_unavailable"
            self.reply(503 if unavailable else 200, {"version": {"number": "8.14.3"},
                       "status": {"overall": {"level": "unavailable" if unavailable else "available"}}})
            return
        if path == "/gateway/api/security/me":
            self.reply(404, {})
            return
        if path == VIEWS and self.server.mode == "public":
            self.reply(200, {"data_view": []})
            return
        cookie = self.headers.get("Cookie")
        if self.server.mode == "rotating":
            self.server.observed.append(cookie)
            if cookie == "sid=" + SECRET:
                time.sleep(0.1)
                self.reply(200, {"data_view": []},
                           {"Set-Cookie": "sid=" + ROTATED + "; Path=/gateway; HttpOnly"})
                return
            self.reply(200 if cookie == "sid=" + ROTATED else 401, {"data_view": []})
            return
        if (cookie != "sid=" + SECRET and self.headers.get("Authorization") != "ApiKey " + API_KEY) or self.server.mode == "expired":
            self.reply(401, {"message": SECRET})
        elif self.server.mode == "denied":
            self.reply(403, {"message": SECRET})
        elif path == VIEWS or path == VIEWS + "/data_view/example-id":
            view = {"id": "example-id", "name": "Friendly logs", "title": "raw-events-*"}
            if path == VIEWS:
                self.reply(200, {"data_view": [view]})
            else:
                self.reply(200, {"data_view": {**view, "timeFieldName": "event.created"}})
        elif path == "/gateway/api/spaces/space":
            self.reply(200, [{"id": "triage", "name": "Triage", "imageUrl": SECRET}])
        elif path == FLEET:
            self.reply(200, {"data_streams": [{"index": "logs-fleet-example", "ignored": SECRET}]})
        elif path in {RULES, RULES + "/_find"}:
            rule = {"id": RULE_UUID, "rule_id": RULE_STABLE_ID, "name": "Example rule",
                    "enabled": True, "severity": "medium", "query": "event.kind:alert",
                    "description": SECRET, "actions": [{"credentials": SECRET}],
                    "threat": [{"tactic": {"id": "TA0001", "name": "Initial Access"}}]}
            params = parse_qs(split.query)
            self.server.observed.append((path, params, None))
            self.reply(200, {"data": [rule], "total": 2} if path.endswith("/_find") else rule)
        else:
            self.reply(404, {})

    def do_POST(self):
        parts = urlsplit(self.path)
        raw = self.rfile.read(int(self.headers["Content-Length"]))
        body = json.loads(raw) if raw else None
        params = parse_qs(parts.query)
        self.server.observed.append((parts.path, params, body))
        if parts.path == SIGNALS:
            mode = self.server.mode
            if mode == "signals":
                if "timeout" in body or ("aggs" not in body and "track_total_hits" in body):
                    self.reply(400, {"message": "Bad request"})
                    return
                if "aggs" in body:
                    self.reply(200, {"_shards": {"total": 1, "successful": 1, "failed": 0},
                                     "hits": {"total": {"value": 1, "relation": "eq"}, "hits": []},
                                     "aggregations": {name: {"buckets": [{"key": "high", "doc_count": 1}]}
                                                      for name in body["aggs"]}})
                    return
                self.reply(200, {"_shards": {"total": 1, "successful": 1, "failed": 0}, "hits": {
                    "total": {"value": 1, "relation": "eq"}, "hits": [{
                        "_id": "alert-one", "_index": ".internal.alerts-security.alerts-triage-000001",
                        "_source": {"kibana.alert.rule.name": "Example alert", "ignored": SECRET},
                        "fields": {"kibana.alert.rule.name": ["Example alert"], "unrequested": [SECRET]},
                    }]}})
            elif mode == "signals_denied":
                self.reply(403, {"message": SECRET})
            elif mode == "signals_invalid":
                self.reply(400, {"message": "Bad request"})
            elif mode == "signals_unavailable":
                self.reply(400, {"message": "This API is not available in the current configuration."})
            elif mode == "signals_old_offset":
                self.reply(400, {"message": '[request body]: invalid keys "from"'})
            else:
                self.reply(404, {})
            return
        if parts.path == BUILDER:
            if self.server.mode != "builder":
                self.reply(403, {"message": SECRET})
            else:
                table = self.esql_response(body["tool_params"]["query"])
                self.reply(200, {"results": [{"type": "query", "data": {"query": SECRET}},
                                             {"type": "esql_results", "data": table}]})
            return
        if parts.path != SEARCH:
            self.reply(404, {})
            return
        self.server.console_headers.append({
            "internal": self.headers.get("x-elastic-internal-origin"),
            "xsrf": self.headers.get("kbn-xsrf"),
        })
        if self.server.mode == "console_internal" and self.headers.get("x-elastic-internal-origin") != "kibana":
            self.reply(400, {"message": "uri [/api/console/proxy] with method [post] exists but is not available with the current configuration"})
            return
        if self.server.mode in {"builder", "no_alert_rest"}:
            self.reply(400, {"message": SECRET})
            return
        path = params["path"][0]
        if path == "_data_stream":
            self.reply(200, {"data_streams": [{"name": "logs-fixture", "ignored": SECRET}]})
            return
        if self.server.mode == "upstream_denied" and "FROM" in json.dumps(body):
            self.reply(200, {"error": {"reason": SECRET}}, {"x-console-proxy-status-code": "403"})
            return
        if path == "_query?format=json":
            self.reply(200, self.esql_response(body["query"]))
            return
        if self.server.mode == "upstream_denied":
            self.reply(200, {"error": {"reason": SECRET}}, {"x-console-proxy-status-code": "403"})
            return
        if self.server.mode == "old_engine" and '"kql"' in json.dumps(body):
            self.reply(200, {"error": {"root_cause": [{"reason": "unknown query [kql]"}]}},
                       {"x-console-proxy-status-code": "400"})
            return
        if self.server.mode == "redirect":
            self.reply(302, {}, {"Location": "http://127.0.0.1:1/other"})
            return
        if self.server.mode == "invalid_json":
            self.reply(200, b'{"x":1e999}')
            return
        details = {"shard": 1, "index": "raw-events-1",
                   "reason": {"type": "query_shard_exception", "reason": SECRET}}
        if self.server.mode == "all_failed":
            self.reply(503, {"error": {"failed_shards": [details]}})
            return
        partial = self.server.mode == "partial"
        no_shards = self.server.mode == "no_shards"
        self.reply(200, {
            "timed_out": partial,
            "_shards": {"total": 0 if no_shards else 2, "successful": 0 if no_shards else 2 - partial,
                        "failed": int(partial), "failures": [details] if partial else []},
            "hits": {"total": {"value": 0 if no_shards else 500,
                               "relation": "gte" if partial else "eq"},
                     "hits": [] if no_shards else [{
                         "_index": "raw-events-1", "_id": "one",
                         "_source": {"unrequested": SECRET, "event": {"created": "sample", "extra": "hidden"}},
                         "fields": {"event.created": [SECRET], "private.note": ["unexpected"]},
                     }]},
        })

    @staticmethod
    def esql_response(query):
        if "siem_probe" in query:
            return {"columns": [{"name": "siem_probe"}], "values": [[1 if query.startswith("ROW") else 0]]}
        return {"columns": [{"name": "events"}, {"name": "unsolicited"}],
                "values": [[12, SECRET]], "is_partial": True}


class ElasticHandler(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def reply(self, status, body):
        raw = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("X-Elastic-Product", "Elasticsearch")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def authorized(self):
        self.server.seen.append({"path": urlsplit(self.path).path,
                                 "authorization": self.headers.get("Authorization"),
                                 "cookie": self.headers.get("Cookie")})
        return self.headers.get("Authorization") in {"ApiKey " + API_KEY, "Bearer fixture-bearer-token"}

    def do_GET(self):
        if self.path != "/":
            self.reply(404, {"error": {"type": "resource_not_found_exception"}})
        elif not self.authorized():
            self.reply(401, {"error": {"type": "security_exception"}})
        else:
            self.reply(200, {"cluster_name": "fixture", "version": {"number": "9.4.3"}})

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length", "0")))
        if not self.authorized():
            self.reply(401, {"error": {"type": "security_exception"}})
        elif urlsplit(self.path).path == "/raw-events-*/_search":
            self.reply(200, {"_shards": {"total": 1, "successful": 1, "failed": 0},
                             "hits": {"total": {"value": 1, "relation": "eq"}, "hits": [
                                 {"_id": "one", "_index": "raw-events-1",
                                  "fields": {"event.created": ["2026-11-28T00:00:00Z"]}}]}})
        elif urlsplit(self.path).path == "/_query":
            self.reply(200, {"columns": [{"name": "events"}], "values": [[1]]})
        else:
            self.reply(404, {"error": {"type": "resource_not_found_exception"}})


class CliTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.url = f"http://127.0.0.1:{cls.server.server_port}/gateway/s/triage/app/home"
        cls.elastic_server = ThreadingHTTPServer(("127.0.0.1", 0), ElasticHandler)
        cls.elastic_thread = threading.Thread(target=cls.elastic_server.serve_forever, daemon=True)
        cls.elastic_thread.start()
        cls.elastic_url = f"http://127.0.0.1:{cls.elastic_server.server_port}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.thread.join()
        cls.server.server_close()
        cls.elastic_server.shutdown()
        cls.elastic_thread.join()
        cls.elastic_server.server_close()

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        env = patch.dict(os.environ, {"SIEM_DATA_DIR": self.tmp.name})
        env.start()
        self.addCleanup(env.stop)
        cipher = patch.object(Store, "cipher", return_value=Fernet(Fernet.generate_key()))
        cipher.start()
        self.addCleanup(cipher.stop)
        self.server.mode = "normal"
        self.server.observed = []
        self.server.console_headers = []
        self.elastic_server.seen = []
        self.store = Store()
        self.target = self.store.register(parse_target(self.url, "fixture", allow_http=True))
        self.session = {"space": "triage", "probes": ["views"], "cookies": [{
            "domain": "127.0.0.1", "host_only": True, "path": "/gateway", "expires": None,
            "name": "sid", "value": SECRET, "secure": False,
        }]}
        self.store.save(self.target, 0, self.session, replace=True)

    def cli(self, *args):
        stdout = io.StringIO()
        with patch("sys.argv", ["siem", *args]), contextlib.redirect_stdout(stdout):
            status = main()
        self.assertNotIn(SECRET, stdout.getvalue())
        self.assertNotIn(ROTATED, stdout.getvalue())
        output = json.loads(stdout.getvalue())
        self.assertEqual(bool(status), not output["ok"])
        return output

    def query(self, *args):
        return self.cli("query", "--siem", "fixture", "--data-view-id", "example-id",
                        "--last-minutes", "5", "--limit", "1", *args)

    def test_parse_and_registration(self):
        self.assertEqual(self.target.space, "triage")
        self.assertEqual(self.target.base_path, "/gateway")
        self.assertEqual(self.target.origin, f"http://127.0.0.1:{self.server.server_port}")
        for bad in ("/gateway/%2e%2e/app/home", "/gateway//app/home", "/gateway/../app/home"):
            with self.assertRaises(Error):
                parse_target(self.target.origin + bad)
        basic = self.store.register(parse_target(self.url, "basic", context="another"))
        self.assertFalse(basic.allow_http)
        upgraded = self.store.register(parse_target(self.url, "basic", context="another", allow_http=True))
        self.assertTrue(upgraded.allow_http)
        self.assertEqual(len(self.cli("list-siems")["data"]["siems"]), 2)

    def test_metadata_and_protected_status(self):
        status = self.cli("status", "--siem", "fixture")["data"]
        self.assertEqual((status["probe"], status["kibanaVersion"]), ("views", "8.14.3"))
        row = self.cli("list-data-views", "--siem", "fixture")["data"]["dataViews"][0]
        self.assertEqual((row["id"], row["name"], row["indexPattern"]), ("example-id", "Friendly logs", "raw-events-*"))
        spaces = self.cli("list-spaces", "--siem", "fixture")["data"]["spaces"]
        self.assertEqual(spaces, [{"id": "triage", "name": "Triage"}])

    def test_api_key_login_uses_protected_probe_and_preserves_browser_cookie(self):
        with patch("siem.login_ui.select", return_value=("api-key", API_KEY)):
            result = self.cli("login", "--siem", "fixture", "--method", "api-key")
        self.assertEqual(result["data"]["authMethod"], "api_key")
        self.assertTrue(result["data"]["discoverAvailable"])
        self.assertEqual(self.cli("status", "--siem", "fixture")["data"]["authMethod"], "api_key")
        self.assertEqual(self.cli("list-rules", "--siem", "fixture")["data"]["total"], 2)
        _, session = self.store.load(self.target)
        self.assertEqual(session["api_key"], API_KEY)
        self.assertEqual(session["cookies"], self.session["cookies"])

    def test_api_key_login_auto_detects_same_host_elasticsearch(self):
        endpoint = {"origin": self.elastic_url, "allow_http": True,
                    "skip_tls_verify": False, "registered": False}
        with (patch("siem.login_ui.select", return_value=("api-key", API_KEY)),
              patch("siem.elastic.default_endpoint", return_value=endpoint)):
            result = self.cli("login", "--siem", "fixture", "--method", "api-key")
        self.assertTrue(result["data"]["elasticsearch"]["authenticated"])
        self.assertEqual(self.store.elastic_endpoint("fixture")["origin"], self.elastic_url)
        checked = self.cli("check-query", "--siem", "fixture", "--index", "raw-events-*")
        self.assertEqual(checked["data"]["directElasticsearch"]["indexRead"], "verified")
        self.assertTrue(self.elastic_server.seen)

    def test_api_key_login_rejects_bad_key_without_replacing_session(self):
        with patch("siem.login_ui.select", return_value=("api-key", "not-a-valid-key")):
            result = self.cli("login", "--siem", "fixture", "--method", "api-key")
        self.assertEqual(result["code"], "invalid_input")
        _, session = self.store.load(self.target)
        self.assertEqual(session, self.session)

    def test_direct_elasticsearch_reuses_explicitly_bound_api_key(self):
        self.assertEqual(self.cli("elastic-register", "--siem", "fixture", "--url", self.elastic_url,
                                  "--allow-http")["data"]["origin"], self.elastic_url)
        with patch("siem.login_ui.select", return_value=("api-key", API_KEY)):
            login = self.cli("login", "--siem", "fixture", "--method", "api-key")
            self.assertTrue(login["ok"])
            self.assertTrue(login["data"]["elasticsearch"]["authenticated"])
            self.assertTrue(self.cli("status", "--siem", "fixture")["data"]["elasticsearch"]["authenticated"])
        verified = self.cli("elastic-login", "--siem", "fixture", "--index", "raw-events-*",
                            "--method", "reuse-api-key")["data"]
        self.assertEqual((verified["indexRead"], verified["authMethod"]), ("verified", "api_key"))
        checked = self.cli("elastic-check", "--siem", "fixture", "--index", "raw-events-*")["data"]
        self.assertEqual(checked["indexRead"], "verified")
        dsl = Path(self.tmp.name) / "elastic.json"
        dsl.write_text('{"query":{"match_all":{}}}', encoding="utf-8")
        result = self.cli("query", "--siem", "fixture", "--index", "raw-events-*",
                          "--backend", "elasticsearch", "--language", "dsl", "--dsl-file", str(dsl),
                          "--last-minutes", "5", "--limit", "1", "--fields", "event.created")
        self.assertEqual(result["data"]["adapter"], "elasticsearch")
        self.assertEqual(result["data"]["shards"]["failed"], 0)
        self.assertEqual(result["data"]["hits"][0]["fields"], {"event.created": ["2026-11-28T00:00:00Z"]})
        self.assertTrue(all(item["cookie"] is None for item in self.elastic_server.seen))
        self.assertEqual(self.cli("query", "--siem", "fixture", "--index", "raw-events-*",
                                  "--backend", "elasticsearch", "--expression", "event.kind: alert",
                                  "--last-minutes", "5")["code"], "unsupported_language")
        self.assertTrue(self.cli("elastic-logout", "--siem", "fixture")["data"]
                        ["localElasticsearchCredentialRemoved"])
        self.assertEqual(self.cli("query", "--siem", "fixture", "--index", "raw-events-*",
                                  "--backend", "elasticsearch", "--language", "dsl",
                                  "--last-minutes", "5")["code"], "login_required")

    def test_direct_elasticsearch_accepts_bearer_from_local_form(self):
        self.cli("elastic-register", "--siem", "fixture", "--url", self.elastic_url, "--allow-http")
        with patch("siem.login_ui.select", return_value=("elastic-bearer", "fixture-bearer-token")):
            result = self.cli("elastic-login", "--siem", "fixture", "--index", "raw-events-*",
                              "--method", "bearer")
        self.assertEqual(result["data"]["authMethod"], "bearer")
        self.assertTrue(any(item["authorization"] == "Bearer fixture-bearer-token"
                            for item in self.elastic_server.seen))

    def test_direct_elasticsearch_does_not_forward_credentials_to_new_origin(self):
        self.cli("elastic-register", "--siem", "fixture", "--url", self.elastic_url, "--allow-http")
        with patch("siem.login_ui.select", return_value=("elastic-bearer", "fixture-bearer-token")):
            self.assertTrue(self.cli("elastic-login", "--siem", "fixture", "--index", "raw-events-*",
                                     "--method", "bearer")["ok"])
        before = len(self.elastic_server.seen)
        self.cli("elastic-register", "--siem", "fixture", "--url", "http://127.0.0.1:1", "--allow-http")
        denied = self.cli("query", "--siem", "fixture", "--index", "raw-events-*",
                          "--backend", "elasticsearch", "--language", "dsl", "--last-minutes", "5")
        self.assertEqual(denied["code"], "login_required")
        self.assertEqual(len(self.elastic_server.seen), before)

    def test_direct_elasticsearch_blocks_mutating_routes(self):
        from siem.elastic import ElasticClient, endpoint_url

        endpoint = endpoint_url(self.elastic_url, allow_http=True)
        with ElasticClient(endpoint, ("Bearer", "fixture-bearer-token")) as client:
            for method, path in (("POST", "/_bulk"), ("DELETE", "/raw-events-*/_doc/1"),
                                 ("POST", "/raw-events-*/_update"), ("POST", "/_query/../_bulk")):
                with self.assertRaises(Error):
                    client.request(method, path)
        self.assertFalse(self.elastic_server.seen)

    def test_auto_query_prefers_bound_elasticsearch(self):
        self.cli("elastic-register", "--siem", "fixture", "--url", self.elastic_url, "--allow-http")
        with patch("siem.login_ui.select", return_value=("api-key", API_KEY)):
            self.cli("login", "--siem", "fixture", "--method", "api-key")
        self.cli("elastic-login", "--siem", "fixture", "--index", "raw-events-*",
                 "--method", "reuse-api-key")
        self.server.mode = "builder"
        dsl = Path(self.tmp.name) / "auto.json"
        dsl.write_text('{"query":{"match_all":{}}}', encoding="utf-8")
        result = self.cli("query", "--siem", "fixture", "--index", "raw-events-*",
                          "--backend", "auto", "--language", "dsl", "--dsl-file", str(dsl),
                          "--last-minutes", "5", "--limit", "1")
        self.assertEqual(result["data"]["adapter"], "elasticsearch")
        self.assertNotIn("apiFallback", result["data"])
        self.assertTrue(self.elastic_server.seen)
        self.assertEqual(self.server.observed, [])

    def test_auto_query_falls_back_to_kibana_when_elasticsearch_unreachable(self):
        self.cli("elastic-register", "--siem", "fixture", "--url", self.elastic_url, "--allow-http")
        with patch("siem.login_ui.select", return_value=("api-key", API_KEY)):
            self.cli("login", "--siem", "fixture", "--method", "api-key")
        with patch("siem.elastic.ElasticClient.search", side_effect=Error(
                "network_unreachable", "Direct endpoint unavailable.")):
            result = self.cli("query", "--siem", "fixture", "--index", "raw-events-*",
                              "--backend", "auto", "--language", "dsl", "--last-minutes", "5", "--limit", "1")
        self.assertEqual(result["data"]["adapter"], "console")
        self.assertEqual(result["data"]["elasticsearchFallback"], "network_unreachable")

    def test_public_version_and_views_do_not_verify_login(self):
        self.server.mode = "public"
        with Client(self.target) as client, self.assertRaisesRegex(Error, "anonymous-access denial"):
            protected_routes(client, "triage")

    def test_query_applies_time_projection_and_retains_partial(self):
        self.server.mode = "partial"
        output = self.query("--fields", "event.created", "--source", "event.created",
                            "--coverage-note", "subset")
        self.assertEqual(output["code"], "partial_results")
        data = output["data"]
        self.assertTrue(data["coverageRestricted"])
        self.assertTrue(data["timedOut"])
        self.assertEqual(data["total"]["relation"], "gte")
        self.assertEqual(data["shards"]["failed"], 1)
        self.assertEqual(data["shardFailures"][0]["type"], "query_shard_exception")
        self.assertEqual(data["hits"][0]["fields"], {"event.created": []})
        self.assertEqual(data["hits"][0]["_source"], {"event": {"created": "sample"}})
        path, params, body = self.server.observed[-1]
        self.assertEqual(path, SEARCH)
        self.assertEqual(params["path"], ["raw-events-*/_search?allow_partial_search_results=true"])
        self.assertIn("event.created", body["query"]["bool"]["filter"][0]["range"])
        self.assertEqual(body["size"], 1)

    def test_query_without_fields_discards_unrequested_data(self):
        raw = self.query()["data"]["hits"][0]
        self.assertEqual(set(raw), {"_id", "_index"})

    def test_console_internal_header_retries_only_after_matching_gate(self):
        self.server.mode = "console_internal"
        result = self.query("--backend", "api", "--api", "console")
        self.assertTrue(result["ok"])
        self.assertEqual(result["data"]["adapter"], "console")
        self.assertTrue(result["data"]["consoleInternalOriginUsed"])
        self.assertEqual(len(self.server.observed), 2)
        self.assertEqual(self.server.observed[0], self.server.observed[1])
        self.assertEqual(self.server.console_headers, [
            {"internal": None, "xsrf": "siem"},
            {"internal": "kibana", "xsrf": "true"},
        ])

    def test_normal_console_request_does_not_send_internal_header(self):
        result = self.query("--backend", "api", "--api", "console")
        self.assertFalse(result["data"]["consoleInternalOriginUsed"])
        self.assertEqual(self.server.console_headers, [{"internal": None, "xsrf": "siem"}])

    def test_url_query_reuses_registered_session_without_browser(self):
        with patch("siem.cli.browser_login") as login:
            result = self.cli("query", "--url", self.url, "--interactive", "--index", "raw-events-*",
                              "--last-minutes", "5")
        self.assertEqual(result["data"]["siem"], "fixture")
        login.assert_not_called()

    def test_query_language_defaults_and_override(self):
        result = self.query("--expression", "event.kind:alert")
        self.assertEqual(result["data"]["language"], "kql")
        body = self.server.observed[-1][2]
        self.assertIn({"kql": {"query": "event.kind:alert"}}, body["query"]["bool"]["filter"])
        result = self.query("--intent", "stats", "--language", "lucene", "--expression", "event.kind:alert")
        self.assertEqual(result["data"]["language"], "lucene")
        body = self.server.observed[-1][2]
        self.assertIn("query_string", body["query"]["bool"]["filter"][-1])
        path = Path(self.tmp.name) / "match.json"
        path.write_text('{"query":{"match_all":{}}}', encoding="utf-8")
        self.assertEqual(self.query("--dsl-file", str(path))["data"]["language"], "dsl")

    def test_esql_stats_preserves_time_projection_limit_and_partial(self):
        result = self.query("--intent", "stats", "--expression",
                            'WHERE agent.name == "a|b" | STATS events=COUNT(*)', "--fields", "events")
        self.assertEqual(result["code"], "partial_results")
        self.assertEqual(result["data"]["rows"], [[12]])
        self.assertEqual(result["data"]["columns"], ["events"])
        path, params, body = self.server.observed[-1]
        self.assertEqual(path, SEARCH)
        self.assertEqual(params["path"], ["_query?format=json"])
        self.assertTrue(body["query"].startswith("FROM raw-events-* METADATA _index | WHERE `event.created` >= "))
        self.assertIn('WHERE agent.name == "a|b"', body["query"])
        self.assertTrue(body["query"].endswith("| KEEP `events` | LIMIT 1"))

    def test_reject_esql_commands_outside_bounded_pipeline(self):
        for expression in ("FROM test", "WHERE true | LOOKUP JOIN other ON user", "STATS x=COUNT(*); ROW x=1",
                           'WHERE name == """raw"""', "WHERE true /* comment */", "WHERE true | LIMIT 2000"):
            self.assertEqual(self.query("--language", "esql", "--expression", expression,
                                        "--fields", "events")["code"], "invalid_input")
        self.assertEqual(self.server.observed, [])

    def test_capabilities_distinguish_missing_kql_from_missing_access(self):
        self.server.mode = "old_engine"
        data = self.cli("check-query", "--siem", "fixture", "--index", "raw-events-*")["data"]
        self.assertEqual(data["verifiedChoices"], {"filter": "dsl", "stats": "esql"})
        self.assertEqual(data["languages"]["kql"]["checks"]["console"]["state"], "unsupported")
        self.assertEqual(data["languages"]["esql"]["checks"]["agent-builder"]["indexRead"], "unverified")
        probes = [item[2] for item in self.server.observed if "_search?" in str(item[1])]
        self.assertTrue(probes)
        self.assertTrue(all(p["size"] == 0 and p["_source"] is False for p in probes))
        self.server.mode = "upstream_denied"
        data = self.cli("check-query", "--siem", "fixture", "--index", "raw-events-*")["data"]
        self.assertEqual(data["languages"]["dsl"]["checks"]["console"]["indexRead"], "denied")
        self.assertEqual(data["languages"]["esql"]["checks"]["console"]["engineProbe"], "verified")
        self.assertEqual(data["languages"]["esql"]["checks"]["console"]["indexRead"], "denied")

    def test_capabilities_without_source_only_probe_esql_engine(self):
        result = self.cli("check-query", "--siem", "fixture")["data"]
        self.assertEqual(result["scope"], "engine_only")
        self.assertEqual(result["verifiedChoices"], {"filter": None, "stats": None})
        self.assertEqual(result["languages"]["esql"]["checks"]["console"]["indexRead"], "not_checked")
        self.assertEqual(len(self.server.observed), 2)
        self.assertEqual(self.server.observed[0][2]["query"], "ROW siem_probe = 1")

    def test_esql_uses_fixed_builder_tool_on_kibana_rejection_only(self):
        self.server.mode = "builder"
        result = self.query("--intent", "stats")
        self.assertEqual(result["data"]["adapter"], "agent-builder")
        path, _, body = self.server.observed[-1]
        self.assertEqual(path, BUILDER)
        self.assertEqual(body["tool_id"], "platform.core.execute_esql")
        self.assertEqual(set(body["tool_params"]), {"query"})
        self.server.mode = "upstream_denied"
        self.server.observed = []
        result = self.query("--intent", "stats")
        self.assertEqual(result["code"], "permission_denied")
        self.assertEqual([entry[0] for entry in self.server.observed], [SEARCH])

    def test_auto_query_falls_back_only_for_compatible_inputs(self):
        self.server.mode = "builder"
        with patch("siem.discover.discover_query", return_value={"adapter": "discover"}) as discover:
            result = self.query("--backend", "auto", "--expression", "event.kind:alert")
            self.assertEqual(result["data"]["adapter"], "discover")
            self.assertEqual(result["data"]["apiFallback"], "request_rejected")
            discover.assert_called_once()
            discover.reset_mock()
            for flags in (("--backend", "api"), ("--backend", "auto", "--language", "dsl"),
                          ("--backend", "auto", "--api", "console")):
                self.assertEqual(self.query(*flags)["code"], "request_rejected")
            self.assertEqual(self.query("--backend", "discover", "--language", "dsl")["code"], "invalid_input")
            self.server.mode = "upstream_denied"
            self.assertEqual(self.query("--backend", "auto")["details"]["layer"], "elasticsearch")
            discover.assert_not_called()

    def test_alerts_use_discover_only_after_rest_routes_unavailable(self):
        args = ("list-alerts", "--siem", "fixture", "--last-minutes", "5", "--backend", "auto")
        with patch("siem.discover.discover_query", return_value={"adapter": "discover"}) as discover:
            self.server.mode = "signals_denied"
            self.assertEqual(self.cli(*args)["code"], "permission_denied")
            discover.assert_not_called()
            self.server.mode = "signals"
            self.assertEqual(self.cli(*args)["data"]["adapter"], "detection-engine")
            discover.assert_not_called()
            self.server.mode = "no_alert_rest"
            self.assertEqual(self.cli(*args)["data"]["adapter"], "discover")
            discover.assert_called_once()

    def test_data_stream_inventory_reports_source_coverage(self):
        args = ("list-data-streams", "--siem", "fixture")
        result = self.cli(*args)["data"]
        self.assertEqual(result["dataStreams"], ["logs-fixture"])
        self.assertEqual(self.server.observed[-1][1]["method"], ["GET"])
        self.server.mode = "builder"
        result = self.cli(*args)["data"]
        self.assertEqual(result["coverage"], "fleet_managed")
        self.assertEqual(result["dataStreams"], ["logs-fleet-example"])

    def test_alert_request_uses_security_alias_and_filters(self):
        output = self.cli("list-alerts", "--siem", "fixture", "--last-minutes", "5",
                          "--limit", "1", "--severity", "high", "--workflow-status", "open",
                          "--rule-name", "Example alert", "--host-name", "fixture-host")
        self.assertTrue(output["ok"])
        self.assertEqual(output["data"]["apiFallback"], "route_not_found")
        _, params, body = self.server.observed[-1]
        self.assertTrue(params["path"][0].startswith(".alerts-security.alerts-triage/_search"))
        self.assertIn({"terms": {"kibana.alert.workflow_status": ["open"]}}, body["query"]["bool"]["filter"])
        self.assertIn({"terms": {"kibana.alert.severity": ["high"]}}, body["query"]["bool"]["filter"])
        self.assertIn({"term": {"kibana.alert.rule.name": "Example alert"}}, body["query"]["bool"]["filter"])
        self.assertIn({"term": {"host.name": "fixture-host"}}, body["query"]["bool"]["filter"])
        self.assertIn({"bool": {"must_not": [{"exists": {"field": "kibana.alert.building_block_type"}}]}},
                      body["query"]["bool"]["filter"])

    def test_detection_engine_preserves_filters_projection_and_alert_id(self):
        self.server.mode = "signals"
        result = self.cli("list-alerts", "--siem", "fixture", "--last-minutes", "5", "--alert-id", "alert-one",
                          "--severity", "high", "--workflow-status", "open", "--limit", "1")
        self.assertEqual(result["data"]["adapter"], "detection-engine")
        self.assertEqual(result["data"]["hits"][0]["fields"], {"kibana.alert.rule.name": ["Example alert"]})
        [(path, params, body)] = self.server.observed
        self.assertEqual((path, params), (SIGNALS, {}))
        self.assertIn({"ids": {"values": ["alert-one"]}}, body["query"]["bool"]["filter"])
        self.assertIn({"terms": {"kibana.alert.severity": ["high"]}}, body["query"]["bool"]["filter"])
        self.assertIn({"bool": {"must_not": [{"exists": {"field": "kibana.alert.building_block_type"}}]}},
                      body["query"]["bool"]["filter"])
        self.assertNotIn("track_total_hits", body)
        self.assertNotIn("timeout", body)
        self.assertNotIn("from", body)

    def test_alert_detail_source_projection_keeps_flat_fields(self):
        self.server.mode = "signals"
        result = self.cli("list-alerts", "--siem", "fixture", "--last-minutes", "5",
                          "--alert-id", "alert-one", "--limit", "1",
                          "--source", "kibana.alert.rule.name")
        self.assertEqual(result["data"]["hits"][0]["_source"],
                         {"kibana.alert.rule.name": "Example alert"})
        self.assertNotIn("ignored", result["data"]["hits"][0]["_source"])

    def test_alerts_can_include_building_blocks_explicitly(self):
        self.server.mode = "signals"
        result = self.cli("list-alerts", "--siem", "fixture", "--last-minutes", "5",
                          "--include-building-block", "--rule-name", "Example alert",
                          "--host-name", "fixture-host", "--limit", "1")
        self.assertTrue(result["ok"])
        filters = self.server.observed[-1][2]["query"]["bool"]["filter"]
        self.assertNotIn({"bool": {"must_not": [{"exists": {"field": "kibana.alert.building_block_type"}}]}}, filters)
        self.assertIn({"term": {"kibana.alert.rule.name": "Example alert"}}, filters)
        self.assertIn({"term": {"host.name": "fixture-host"}}, filters)

    def test_alert_statistics_uses_detection_engine_and_excludes_building_blocks(self):
        self.server.mode = "signals"
        result = self.cli("alert-stats", "--siem", "fixture", "--last-minutes", "60",
                          "--group-by", "severity", "--group-by", "timeline",
                          "--workflow-status", "open")
        self.assertTrue(result["ok"], result)
        data = result["data"]
        self.assertEqual(data["adapter"], "detection-engine")
        self.assertEqual(data["total"], {"value": 1, "relation": "eq"})
        self.assertEqual(data["groups"]["severity"][0]["doc_count"], 1)
        body = self.server.observed[-1][2]
        self.assertEqual(body["size"], 0)
        self.assertIs(body["track_total_hits"], True)
        self.assertEqual(set(body["aggs"]), {"severity", "timeline"})
        self.assertIn({"bool": {"must_not": [{"exists": {"field": "kibana.alert.building_block_type"}}]}},
                      body["query"]["bool"]["filter"])
        self.assertIn({"terms": {"kibana.alert.workflow_status": ["open"]}},
                      body["query"]["bool"]["filter"])

    def test_detection_engine_fallback_respects_permissions_and_bad_requests(self):
        args = ("list-alerts", "--siem", "fixture", "--last-minutes", "5", "--limit", "1")
        for state, code in (("signals_denied", "permission_denied"), ("signals_invalid", "request_rejected")):
            self.server.mode = state
            self.server.observed = []
            self.assertEqual(self.cli(*args)["code"], code)
            self.assertEqual([entry[0] for entry in self.server.observed], [SIGNALS])
        self.server.mode = "signals_unavailable"
        self.server.observed = []
        result = self.cli(*args)
        self.assertEqual(result["data"]["apiFallback"], "unsupported_capability")
        self.assertEqual([entry[0] for entry in self.server.observed], [SIGNALS, SEARCH])
        self.server.observed = []
        self.assertEqual(self.cli(*args, "--api", "detection-engine")["code"], "unsupported_capability")
        self.assertEqual([entry[0] for entry in self.server.observed], [SIGNALS])
        self.server.mode = "signals_old_offset"
        self.server.observed = []
        result = self.cli(*args, "--offset", "1")
        self.assertEqual(result["data"]["adapter"], "console")
        self.assertEqual(self.server.observed[0][2]["from"], 1)
        self.assertEqual(self.server.observed[1][2]["from"], 1)

    def test_detection_engine_custom_index_requires_console(self):
        args = ("list-alerts", "--siem", "fixture", "--last-minutes", "5", "--alert-index", "test-alerts")
        self.assertEqual(self.cli(*args, "--api", "detection-engine")["code"], "invalid_input")
        self.assertEqual(self.server.observed, [])
        self.assertEqual(self.cli(*args)["data"]["adapter"], "console")
        self.assertEqual([entry[0] for entry in self.server.observed], [SEARCH])

    def test_rule_list_and_detail_are_scoped_and_bounded(self):
        listed = self.cli("list-rules", "--siem", "fixture", "--limit", "1")["data"]
        self.assertEqual(listed["nextPage"], 2)
        self.assertEqual(listed["rules"][0]["id"], RULE_UUID)
        self.assertNotIn("query", listed["rules"][0])
        self.cli("list-rules", "--siem", "fixture", "--search", "Example rule")
        self.assertEqual(self.server.observed[-1][1]["filter"], ['alert.attributes.name:"Example rule"'])
        self.cli("list-rules", "--siem", "fixture", "--severity", "high", "--disabled")
        self.assertEqual(self.server.observed[-1][1]["filter"],
                         ["alert.attributes.enabled:false"])
        result = self.cli("get-rule", "--siem", "fixture", "--rule-id", RULE_STABLE_ID, "--include-query")["data"]
        self.assertEqual(result["rule"]["query"], "event.kind:alert")
        self.assertNotIn("description", result["rule"])
        self.assertEqual(result["rule"]["threat"][0]["tactic"]["id"], "TA0001")
        self.assertNotIn("actions", result["rule"])
        self.assertEqual(self.server.observed[-1], (RULES, {"rule_id": [RULE_STABLE_ID]}, None))
        default = self.cli("get-rule", "--siem", "fixture", "--id", RULE_UUID)["data"]
        self.assertNotIn("query", default["rule"])

    def test_health_does_not_require_a_session_and_reports_503(self):
        self.store.logout(self.target)
        self.assertEqual(self.cli("status", "--siem", "fixture")["code"], "login_required")
        self.assertEqual(self.cli("health", "--siem", "fixture")["data"]["kibanaStatus"], "available")
        self.assertEqual(self.cli("health", "--siem", "fixture")["data"]["kibanaVersion"], "8.14.3")
        self.server.mode = "health_unavailable"
        self.assertEqual(self.cli("health", "--siem", "fixture")["data"]["httpStatus"], 503)

    def test_error_and_no_coverage_diagnostics(self):
        for mode, code in (("redirect", "redirect_blocked"), ("invalid_json", "invalid_response"),
                           ("no_shards", "no_shards"), ("all_failed", "search_failed")):
            self.server.mode = mode
            output = self.query()
            self.assertEqual(output["code"], code)
            if mode == "all_failed":
                self.assertEqual(output["details"]["reportedShardFailureGroups"], 1)
        self.assertEqual(len(self.server.observed), 4)

    def test_unauthorized_and_denied_session(self):
        self.server.mode = "expired"
        self.assertEqual(self.cli("status", "--siem", "fixture")["code"], "login_required")
        self.server.mode = "denied"
        self.assertEqual(self.cli("status", "--siem", "fixture")["code"], "permission_denied")

    def test_block_encoding_mutation_and_sensitive_projection(self):
        for index in ("logs%2f_update", "x/../_bulk", "cluster:logs", "https://example.org"):
            result = self.cli("query", "--siem", "fixture", "--index", index, "--last-minutes", "5")
            self.assertEqual(result["code"], "invalid_input")
        self.assertEqual(self.query("--fields", "headers.authorization")["code"], "invalid_input")
        path = Path(self.tmp.name) / "dsl.json"
        path.write_text(json.dumps({"query": {"script": {"script": "return true"}}}), encoding="utf-8")
        self.assertEqual(self.query("--dsl-file", str(path))["code"], "invalid_input")
        self.assertEqual(self.server.observed, [])

    def test_atomic_isolation_and_logout(self):
        other = self.store.register(parse_target(self.url, "other", context="other", allow_http=True))
        self.store.save(other, 0, self.session, replace=True)
        with self.store.db() as db:
            self.assertTrue(all(SECRET.encode() not in row[0] for row in db.execute("SELECT encrypted FROM targets")))
        generation = self.store.generation(self.target)
        result = self.cli("logout", "--siem", "fixture")["data"]
        self.assertEqual(result, {"siem": "fixture", "localSessionRemoved": True, "serverRevoked": False})
        self.assertEqual(self.cli("status", "--siem", "fixture")["code"], "login_required")
        self.assertEqual(self.store.load(other)[1], self.session)
        with self.assertRaisesRegex(Error, "Another login or logout"):
            self.store.save(self.target, generation, self.session, replace=True)

    def test_concurrent_refresh_reuses_latest_cookie(self):
        from argparse import Namespace
        from siem.cli import execute

        self.server.mode = "rotating"
        args = Namespace(command="list-data-views", siem="fixture", space=None, limit=10, offset=0)
        with ThreadPoolExecutor(max_workers=2) as workers:
            work = [workers.submit(execute, args, Store()) for _ in range(2)]
            self.assertEqual([item.result()["total"] for item in work], [0, 0])
        self.assertEqual(self.server.observed, ["sid=" + SECRET, "sid=" + ROTATED])
        self.assertEqual(self.store.load(self.target)[1]["cookies"][0]["value"], ROTATED)

    def test_cookie_scope(self):
        for overrides in ({"secure": True}, {"path": "/other"}, {"domain": "example.org"},
                          {"expires": int(time.time()) - 1}):
            with Client(self.target, [{**self.session["cookies"][0], **overrides}]) as client:
                with self.assertRaisesRegex(Error, "rejected"):
                    client.call("views", "triage")

    def test_early_browser_close_retains_session(self):
        try:
            import playwright.sync_api
        except ImportError:
            self.skipTest("Install the optional [login] extra for the browser lifecycle test.")
        with patch.object(playwright.sync_api, "sync_playwright") as launch:
            browser = launch.return_value.__enter__.return_value.chromium.launch.return_value
            browser.new_context.return_value.pages = []
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(self.cli("login", "--siem", "fixture", "--method", "browser")["code"], "browser_closed")
            browser.close.assert_called_once()
        self.assertEqual(self.store.load(self.target)[1], self.session)

    def test_login_opens_window_before_probe_failure(self):
        import playwright.sync_api
        with patch.object(playwright.sync_api, "sync_playwright") as launch:
            browser = launch.return_value.__enter__.return_value.chromium.launch.return_value
            context = browser.new_context.return_value
            context.cookies.return_value = []
            context.new_page.return_value.goto.side_effect = playwright.sync_api.TimeoutError("slow VPN")
            def failed_probe(*args):
                context.new_page.return_value.goto.assert_called_once()
                context.pages = []
                raise Error("unsupported_capability", "No protected probe")
            with patch("siem.browser.protected_routes", side_effect=failed_probe), \
                    patch("siem.browser.time.sleep"), contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(self.cli("login", "--siem", "fixture", "--method", "browser")["code"], "browser_closed")
            browser.close.assert_called_once()
        self.assertEqual(self.store.load(self.target)[1], self.session)


if __name__ == "__main__":
    unittest.main()
