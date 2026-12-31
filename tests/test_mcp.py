import os
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

try:
    from mcp import ClientSession, StdioServerParameters
    from mcp.client.stdio import stdio_client
except ImportError:
    ClientSession = None

from siem.mcp_server import arguments
from siem.discover import alert_expression, hit_matches_source, responses, rison_string
from siem.search import search_options


class ToolArgumentsTests(unittest.TestCase):
    def test_builtin_data_view_id_and_short_cookie_do_not_hide_alerts(self):
        from siem.model import view_segment
        from siem.search import compact

        self.assertEqual(view_segment("logs-*"), "logs-*")
        self.assertEqual(compact({"kibana.alert.rule.name": "Open Port Scan", "status": "open"}, ["open"]),
                         {"kibana.alert.rule.name": "Open Port Scan", "status": "open"})
        self.assertIsNone(compact("prefix-secret-value", ["secret-value"]))

    def test_inline_dsl_uses_shared_query_validation(self):
        body = {"query": {"term": {"event.kind": "alert"}}}
        args = arguments("query", {"siem": "demo", "index": "logs-*", "last_minutes": 5}, body)
        _, clause, language = search_options(args)
        self.assertEqual(clause, body["query"])
        self.assertEqual(language, "dsl")

    def test_query_text_remains_one_argument(self):
        expression = '-field: "value" | test'
        args = arguments("query", {"siem": "demo", "index": "logs-*", "last_minutes": 5,
                                  "expression": expression, "fields": ["@timestamp", "event.kind"]})
        self.assertEqual(args.expression, expression)
        self.assertEqual(args.fields, ["@timestamp", "event.kind"])

    def test_discover_state_and_alert_id_encode_literals(self):
        self.assertEqual(rison_string("name:'a!b'"), "'name:!'a!!b!''")
        self.assertEqual(alert_expression([
            {"terms": {"kibana.alert.severity": ["high", "critical"]}},
            {"ids": {"values": ["example-id"]}},
        ]), 'kibana.alert.severity: ("high" OR "critical") AND _id: "example-id"')

    def test_discover_collects_async_followups_arriving_during_processing(self):
        first, followup = Mock(), Mock()
        queued = [(first, True)]

        def read(response):
            if response is first:
                queued.append((followup, False))
                return [{"stage": "pending"}]
            return [{"stage": "done"}]

        with patch("siem.discover.response_json", side_effect=read):
            messages = responses(Mock(), queued, 1)
            self.assertEqual(next(messages), {"stage": "pending"})
            self.assertEqual(next(messages), {"stage": "done"})

    def test_discover_checks_source_with_data_stream_and_alert_backing_indices(self):
        self.assertTrue(hit_matches_source({"_index": ".ds-logs-firewall-2026.01.01-000001"}, "logs-firewall"))
        self.assertTrue(hit_matches_source({"_index": ".internal.alerts-security.alerts-demo-000002"},
                                           ".alerts-security.alerts-demo"))
        self.assertFalse(hit_matches_source({"_index": "logs-other-default"}, "logs-firewall"))
        self.assertFalse(hit_matches_source({"_index": ".ds-logs-firewall-test-2026.01.01-000001"},
                                            "logs-*,-logs-*-test"))

@unittest.skipIf(ClientSession is None, "The MCP extra is optional.")
class MCPProtocolTests(unittest.IsolatedAsyncioTestCase):
    async def test_tool_discovery_and_typed_calls_over_stdio(self):
        with tempfile.TemporaryDirectory() as state:
            params = StdioServerParameters(command=sys.executable, args=["-m", "siem.mcp_server"],
                                           env={**os.environ, "SIEM_DATA_DIR": state})
            async with stdio_client(params) as (reader, writer), ClientSession(reader, writer) as session:
                await session.initialize()
                tools = {item.name: item for item in (await session.list_tools()).tools}
                self.assertEqual(set(tools), {
                    "query", "check_alerts", "alert_detail", "alert_statistics", "check_query", "list_siems",
                    "status", "health", "list_rules", "get_rule",
                    "list_spaces", "list_data_views", "list_data_streams",
                    "register_siem", "login", "logout",
                })
                self.assertIn("query", tools["query"].inputSchema["properties"])
                self.assertEqual(tools["query"].inputSchema["properties"]["backend"]["default"], "auto")
                self.assertEqual(tools["login"].inputSchema["properties"]["method"]["enum"],
                                 ["choose", "browser", "api-key"])
                self.assertEqual(tools["query"].inputSchema["properties"]["backend"]["enum"], ["auto", "api", "discover"])
                self.assertTrue(tools["query"].annotations.readOnlyHint)
                props = tools["check_alerts"].inputSchema["properties"]
                self.assertEqual(props["api"]["enum"], ["auto", "detection-engine", "console"])
                self.assertEqual(props["backend"]["enum"], ["auto", "api"])
                self.assertIn("rule_name", props)
                self.assertIn("host_name", props)
                self.assertIn("include_building_block", props)
                self.assertIn("search", tools["list_rules"].inputSchema["properties"])
                self.assertIn("enabled", tools["list_rules"].inputSchema["properties"])
                self.assertIn("group_by", tools["alert_statistics"].inputSchema["properties"])
                self.assertTrue(tools["alert_detail"].annotations.readOnlyHint)
                result = await session.call_tool("register_siem", {"url": "https://siem.example.org/s/soc/", "siem": "demo"})
                self.assertTrue(result.structuredContent["ok"])
                self.assertEqual(result.structuredContent["data"]["space"], "soc")
                result = await session.call_tool("list_siems", {})
                self.assertEqual(result.structuredContent["data"]["siems"][0]["id"], "demo")
                registration = {"url": "https://siem.example.org/s/soc/", "siem": "demo"}
                for options, expected in (({"skip_tls_verify": True}, True), ({}, True),
                                          ({"skip_tls_verify": False}, False)):
                    result = await session.call_tool("register_siem", {**registration, **options})
                    self.assertIs(result.structuredContent["data"]["skip_tls_verify"], expected)
                result = await session.call_tool("query", {"siem": "demo", "index": "logs-*",
                                                            "query": {"query": {"match_all": {}}}})
                self.assertEqual(result.structuredContent["code"], "login_required")
                result = await session.call_tool("check_alerts", {"siem": "demo", "alert_id": "bad/id"})
                self.assertEqual(result.structuredContent["code"], "invalid_input")
                result = await session.call_tool("alert_detail", {"siem": "demo", "alert_id": "bad/id"})
                self.assertEqual(result.structuredContent["code"], "invalid_input")
                result = await session.call_tool("alert_statistics", {"siem": "demo"})
                self.assertEqual(result.structuredContent["code"], "login_required")
                for name, params in (("list_rules", {}), ("get_rule", {"rule_id": "example"})):
                    result = await session.call_tool(name, {"siem": "demo", **params})
                    self.assertEqual(result.structuredContent["code"], "login_required")
